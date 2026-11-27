#!/usr/bin/env python3
"""KEV -> konsumencki IoT / siec domowa. Czyta JSON jako dane."""
import json, sys, re
from collections import Counter

data = json.load(open(sys.argv[1], encoding="utf-8"))
vulns = data["vulnerabilities"]

# Producenci sprzetu domowego / SOHO: routery, kamery, NVR/DVR, NAS, AP, chipsety
CONSUMER_VENDORS = {
    "d-link","dlink","tp-link","tp link","netgear","zyxel","draytek","tenda",
    "totolink","netis","linksys","asus","arcadyan","edimax","wavlink","tbk",
    "vonets","zavio","dasan","hikvision","dahua","axis","geovision","avtech",
    "nuuo","qnap","synology","western digital","terramaster","seagate","buffalo",
    "ruijie","hongdian","telesquare","reolink","amcrest","mikrotik","lg",
    "sierra wireless",
}

# Chipsety: wpuszczamy TYLKO gdy w tekscie jest slowo-klucz urzadzenia,
# inaczej wlasne produkty enterprise (np. Broadcom->VMware) zasmiecaja wynik.
CHIPSET_VENDORS = {"realtek","broadcom","mediatek"}

# Produkty jawnie NIE-urzadzeniowe, wpadajace przez vendora.
NON_DEVICE = re.compile(r"\b(vmware|vcenter|\besx\b|aria operations|brocade|"
    r"fabric os|media server|looking glass|live update|juniper|session smart)\b", re.I)

# Mocne slowa-klucze urzadzenia domowego
DEVICE_KW = re.compile(r"\b(router|camera|ip cam|webcam|nvr|dvr|\bnas\b|"
    r"access point|wi-?fi|wireless|range extender|repeater|modem|"
    r"surveillance|network video recorder|network camera|home router|"
    r"ip camera|broadband)\b", re.I)

# Twarde wykluczenia: enterprise/edge/przemysl/desktop/soft
EXCLUDE_VENDOR = {
    "fortinet","ivanti","citrix","sonicwall","palo alto networks","f5","juniper",
    "cisco","sophos","barracuda","watchguard","array networks","pulse secure",
    "sangfor","aruba networks","mitel","avaya","polycom",
    "siemens","schneider electric","rockwell automation","delta electronics",
    "advantech","wago","unitronics","moxa","contec","mitsubishi",
    "microsoft","adobe","apple","google","mozilla","oracle","sap","atlassian",
    "vmware","synacor","roundcube","apache","ibm","qualcomm","samsung","android",
}

IOT_CWES = {"CWE-78","CWE-77","CWE-89","CWE-79","CWE-22","CWE-23","CWE-36",
    "CWE-798","CWE-306","CWE-287","CWE-288","CWE-294","CWE-863","CWE-862",
    "CWE-434","CWE-918"}

def classify(v):
    vendor = v.get("vendorProject","").lower()
    text = " ".join([v.get("product",""), v.get("vulnerabilityName",""),
                     v.get("shortDescription","")]).lower()
    cwes = set(v.get("cwes") or [])

    vendor_hit  = any(x in vendor for x in CONSUMER_VENDORS)
    chipset_hit = any(x in vendor for x in CHIPSET_VENDORS)
    excluded    = any(x == vendor or x in vendor for x in EXCLUDE_VENDOR)
    device_hit  = bool(DEVICE_KW.search(text))

    # Produkt jawnie nie-urzadzeniowy -> odrzuc (np. Broadcom/VMware, HPE/Juniper)
    if NON_DEVICE.search(text):
        return None
    # Chipset liczy sie tylko razem ze slowem-kluczem urzadzenia
    if chipset_hit and device_hit:
        vendor_hit = True
    if excluded and not vendor_hit:
        return None
    if not (vendor_hit or device_hit):
        return None

    cwe_hit = bool(cwes & IOT_CWES)
    # Kategoria urzadzenia
    cat = "inne"
    if re.search(r"camera|nvr|dvr|surveillance|webcam", text, re.I): cat = "kamera/monitoring"
    elif re.search(r"router|access point|wi-?fi|modem|repeater|extender|broadband", text, re.I): cat = "router/siec"
    elif re.search(r"\bnas\b|storage", text, re.I): cat = "nas/storage"

    conf = "wysoka" if (vendor_hit and device_hit) else ("srednia" if vendor_hit else "srednia")
    return {
        "cveID": v["cveID"], "vendorProject": v["vendorProject"],
        "product": v["product"], "vulnerabilityName": v.get("vulnerabilityName",""),
        "dateAdded": v.get("dateAdded",""),
        "knownRansomwareCampaignUse": v.get("knownRansomwareCampaignUse",""),
        "cwes": v.get("cwes") or [], "requiredAction": v.get("requiredAction",""),
        "_category": cat, "_confidence": conf, "_cwe_web": cwe_hit,
    }

kept = [c for c in (classify(v) for v in vulns) if c]
print(f"KEV razem: {len(vulns)}  ->  konsumencki IoT: {len(kept)}")
print("Pewnosc:", dict(Counter(k['_confidence'] for k in kept)))
print("Kategorie:", dict(Counter(k['_category'] for k in kept)))
print("\nVendorzy w podzbiorze:")
for name,n in Counter(k['vendorProject'] for k in kept).most_common():
    print(f"  {n:3d}  {name}")

out = sys.argv[2]
json.dump({"source_catalogVersion": data.get("catalogVersion"),
           "scope": "consumer-iot-home-network", "count": len(kept),
           "vulnerabilities": kept}, open(out,"w",encoding="utf-8"),
          indent=2, ensure_ascii=False)
print(f"\nZapisano: {out}")

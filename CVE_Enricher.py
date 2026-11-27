#!/usr/bin/env python3
# =============================================================================
#  CVE_Enricher - dopasowanie znanych, aktywnie wykorzystywanych luk (CISA KEV)
#  do wynikow skanu.
# =============================================================================
#  Zrodlo: data/kev/kev_iot_subset.json - podzbior katalogu CISA KEV zawezony
#  do konsumenckiego IoT / sprzetu sieci domowej (patrz tools/kev_filter.py).
#
#  Na IoT banner nmap zwykle pokazuje tylko generyczny serwer webowy
#  (GoAhead/Boa/RomPager), bez marki urzadzenia. Dlatego glownym sygnalem
#  dopasowania jest MARKA wskazana przez uzytkownika (dropdown w GUI / --vendor
#  w CLI). CPE i banner z nmapa sa sygnalem dodatkowym, podbijajacym pewnosc.
#
#  Ten modul NICZEGO nie wola po sieci - czyta wylacznie lokalny plik KEV.
# =============================================================================

import json
import os
import re

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_KEV = os.path.join(BASE_DIR, "data", "kev", "kev_iot_subset.json")

# Scalanie wariantow nazw vendora z KEV do jednej marki wyswietlanej.
VENDOR_ALIASES = {
    "qnap systems": "QNAP",
    "ruckus wireless": "Ruckus",
}


def _canonical_brand(vendor_project):
    """Normalizuje nazwe vendora z KEV do jednej marki."""
    v = (vendor_project or "").strip()
    return VENDOR_ALIASES.get(v.lower(), v)


def _entry_brands(entry):
    """Zwraca zbior marek dla wpisu KEV (obsluguje 'D-Link and TRENDnet')."""
    vp = (entry.get("vendorProject") or "").strip()
    if vp == "D-Link and TRENDnet":
        return {"D-Link", "TRENDnet"}
    return {_canonical_brand(vp)}


def _slug(s):
    """Do porownan 'luznych': tylko male litery i cyfry (D-Link -> dlink)."""
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def load_kev(kev_path=DEFAULT_KEV):
    """Wczytuje podzbior KEV. Zwraca pusta strukture, gdy pliku brak/uszkodzony."""
    try:
        with open(kev_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {"vulnerabilities": [], "source_catalogVersion": None, "count": 0}


def list_brands(kev_path=DEFAULT_KEV):
    """
    Lista marek do dropdownu GUI (wariant a: tylko marki obecne w KEV).
    Zwraca posortowana alfabetycznie liste unikalnych nazw marek.
    """
    kev = load_kev(kev_path)
    brands = set()
    for entry in kev.get("vulnerabilities", []):
        brands |= _entry_brands(entry)
    return sorted(brands, key=lambda s: s.lower())


def _recon_signals(recon):
    """Z wynikow nmap buduje tekst bannerow i zbior slugow z CPE."""
    banner_terms = []
    cpe_slugs = set()
    for port in (recon or {}).get("open_ports", []):
        name = port.get("product_name") or ""
        if name:
            banner_terms.append(name)
        cpe = port.get("cpe") or ""
        if cpe:
            # cpe:/h:dlink:dir-823x -> bierzemy pole producenta (i produktu)
            parts = re.split(r"[:/]", cpe.lower())
            for p in parts:
                if len(p) >= 3:
                    cpe_slugs.add(_slug(p))
    return " ".join(banner_terms).lower(), cpe_slugs


def enrich_with_kev(recon, vendor_hint=None, kev_path=DEFAULT_KEV, verbose=False):
    """
    Dopasowuje wpisy KEV do skanu.

    recon        - slownik z Port_Scanner (open_ports z polami product_name/cpe)
    vendor_hint  - marka wskazana przez uzytkownika (np. 'TP-Link') lub None

    Zwraca:
        { "source_catalogVersion": ..., "vendor_hint": ..., "matches": [ ... ] }
    gdzie kazdy match ma: cveID, brand, product, vulnerabilityName, dateAdded,
    requiredAction, cwes, knownRansomwareCampaignUse, match, confidence.
    """
    kev = load_kev(kev_path)
    banner_text, cpe_slugs = _recon_signals(recon)
    hint_slug = _slug(vendor_hint) if vendor_hint else None

    matches = []
    for entry in kev.get("vulnerabilities", []):
        brands = _entry_brands(entry)
        brand_slugs = {_slug(b) for b in brands}

        # --- sygnaly ---
        vendor_match = bool(hint_slug) and hint_slug in brand_slugs
        cpe_match = bool(cpe_slugs & brand_slugs)
        # banner: marka wprost w bannerze (np. kamera zwracajaca "Hikvision")
        banner_match = any(len(bs) >= 4 and bs in _slug(banner_text)
                           for bs in brand_slugs)

        # --- regula wlaczenia ---
        # Z marka od uzytkownika: pokazujemy wszystkie CVE tej marki.
        # Bez marki: tylko twarde dopasowanie (CPE / marka w bannerze),
        # zeby nie zalewac uzytkownika falszywymi alarmami.
        if not (vendor_match or cpe_match or banner_match):
            continue

        if vendor_match and (cpe_match or banner_match):
            confidence, how = "wysoka", "marka+skan"
        elif vendor_match:
            confidence, how = "srednia", "marka"
        elif cpe_match:
            confidence, how = "srednia", "cpe"
        else:
            confidence, how = "niska", "banner"

        matches.append({
            "cveID": entry.get("cveID"),
            "brand": sorted(brands)[0] if brands else "",
            "product": entry.get("product", ""),
            "vulnerabilityName": entry.get("vulnerabilityName", ""),
            "dateAdded": entry.get("dateAdded", ""),
            "requiredAction": entry.get("requiredAction", ""),
            "cwes": entry.get("cwes") or [],
            "knownRansomwareCampaignUse": entry.get("knownRansomwareCampaignUse", ""),
            "match": how,
            "confidence": confidence,
        })

    # Najnowsze luki na gorze.
    matches.sort(key=lambda m: m.get("dateAdded", ""), reverse=True)

    if verbose:
        print("\n[KEV - znane, aktywnie wykorzystywane luki]")
        print("-" * 60)
        if vendor_hint:
            print(f"Wskazana marka: {vendor_hint}")
        if not matches:
            print("Brak dopasowan w katalogu KEV.")
        for m in matches:
            print(f"[{m['confidence']:7}] {m['cveID']:16} {m['brand']} - {m['product']}")
        print("-" * 60)

    return {
        "source_catalogVersion": kev.get("source_catalogVersion"),
        "vendor_hint": vendor_hint,
        "matches": matches,
    }

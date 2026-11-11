import json
import os

# Sciezka do bazy wiedzy Blue Team - lezy obok tego modulu, wiec znajdziemy ja
# niezaleznie od katalogu, z ktorego uruchomiono skaner.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_KB = os.path.join(BASE_DIR, "recommendations.json")

# Kolejnosc sortowania rekomendacji - od najgrozniejszych do informacyjnych.
SEVERITY_ORDER = {"KRYTYCZNY": 0, "WYSOKI": 1, "SREDNI": 2, "NISKI": 3, "INFO": 4}


def _load_kb(kb_path):
    """Wczytuje baze wiedzy z pliku JSON. Zwraca pusta strukture, gdy pliku brak."""
    try:
        with open(kb_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {"services": {}, "findings": {}, "keywords": {}}


def _make_item(key, entry, trigger):
    """Buduje pojedynczy wpis rekomendacji na podstawie wpisu z bazy wiedzy."""
    return {
        "id": key,
        "severity": entry.get("severity", "INFO"),
        "label": entry.get("label", key),
        "trigger": trigger,                       # CO u klienta wywolalo te rekomendacje
        "ryzyko": entry.get("ryzyko", ""),
        "recommendations": entry.get("recommendations", []),
    }


def build_recommendations(final_report, kb_path=DEFAULT_KB, verbose=False):
    """
    Analizuje gotowy raport skanera i zwraca sekcje Blue Team z rekomendacjami.

    Wejscie: slownik w ksztalcie final_report z Main.py / odpowiedzi app.py:
        { "recon": ..., "fuzzing": ..., "auth_bypass": ... }

    Wyjscie:
        { "ip": "<ip>", "items": [ {id, severity, label, trigger, ryzyko,
                                    recommendations[]}, ... ] }
    Wpisy sa posortowane wg waznosci (KRYTYCZNY -> INFO) i odfiltrowane z duplikatow.
    """
    kb = _load_kb(kb_path)
    services_kb = kb.get("services", {})
    findings_kb = kb.get("findings", {})
    keywords_kb = kb.get("keywords", {})

    recon = final_report.get("recon") or {}
    fuzzing = final_report.get("fuzzing") or {}
    auth = final_report.get("auth_bypass") or {}

    ip = recon.get("ip") or fuzzing.get("ip") or (auth or {}).get("ip") \
        or (final_report.get("injection") or {}).get("ip")

    # Slownik id -> item, zeby nie powtarzac tej samej rekomendacji wiele razy.
    items = {}

    # --- 1. Uslugi z Nmap (np. rtsp, http, telnet...) ------------------------
    for port_data in recon.get("open_ports", []):
        service = str(port_data.get("service", "")).lower()
        port = port_data.get("port")
        # Rozbijamy nazwe uslugi na tokeny (np. "ssl/http" -> ["ssl", "http"]),
        # zeby dopasowanie bylo dokladne. Dzieki temu "http" nie wpada
        # bledne w "https" i panel HTTPS nie dostaje rekomendacji dla HTTP.
        service_tokens = service.replace("/", " ").split()
        for key, entry in services_kb.items():
            if key in service_tokens and key not in items:
                trigger = f"Usluga '{service}' na porcie {port}"
                items[key] = _make_item(key, entry, trigger)

    # --- 2. Znalezione sciezki (fuzzing) -------------------------------------
    for path_data in fuzzing.get("discovered_paths", []):
        url = str(path_data.get("url", "")).lower()
        status = path_data.get("status")

        for finding_key, words in keywords_kb.items():
            if finding_key in items:
                continue
            if any(word in url for word in words) and finding_key in findings_kb:
                trigger = f"Znaleziono sciezke: {path_data.get('url')}"
                items[finding_key] = _make_item(finding_key, findings_kb[finding_key], trigger)

        if status == 401 and "auth_protected_endpoint" not in items \
                and "auth_protected_endpoint" in findings_kb:
            trigger = f"Endpoint zwrocil HTTP 401: {path_data.get('url')}"
            items["auth_protected_endpoint"] = _make_item(
                "auth_protected_endpoint", findings_kb["auth_protected_endpoint"], trigger
            )

    # --- 2b. Podatnosci wstrzykniec (XSS / SQLi / CMDi) ----------------------
    injection = final_report.get("injection") or {}
    vuln_map = {"XSS": "xss_reflected", "SQLi": "sql_injection", "CMDi": "command_injection"}
    for vuln in injection.get("vulnerabilities", []):
        key = vuln_map.get(vuln.get("type"))
        if key and key not in items and key in findings_kb:
            trigger = (f"{vuln.get('type')} w polu '{vuln.get('field')}' "
                       f"({vuln.get('method')}) @ {vuln.get('form_action')}")
            items[key] = _make_item(key, findings_kb[key], trigger)

    # --- 3. Zlamane loginy (najwazniejsze) -----------------------------------
    logins = auth.get("successful_logins", []) if auth else []
    if logins and "default_credentials" in findings_kb:
        przyklad = logins[0]
        trigger = (f"Zlamano logowanie ({len(logins)} szt.), np. "
                   f"{przyklad.get('username')}:{przyklad.get('password')} na {przyklad.get('url')}")
        items["default_credentials"] = _make_item(
            "default_credentials", findings_kb["default_credentials"], trigger
        )

    # --- Sortowanie wg waznosci ----------------------------------------------
    ordered = sorted(items.values(),
                     key=lambda it: SEVERITY_ORDER.get(it["severity"], 99))

    if verbose:
        print("\n[REKOMENDACJE BLUE TEAM]")
        print("-" * 60)
        if not ordered:
            print("Brak rekomendacji - nic nie wymaga uwagi (lub brak danych).")
        for it in ordered:
            print(f"[{it['severity']}] {it['label']}")
            print(f"    Powod: {it['trigger']}")
            for rec in it["recommendations"]:
                print(f"      -> {rec}")
        print("-" * 60)

    return {"ip": ip, "items": ordered}

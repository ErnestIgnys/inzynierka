#!/usr/bin/env python3
# =============================================================================
#  IoT Web Security Tester - interfejs webowy (Flask)
# =============================================================================
#  Cienka nakladka na istniejace moduly. NIE zmienia ich logiki - importuje
#  i wola te same funkcje co Main.py:
#      scan_web_ports() -> run_directory_fuzzing() -> run_auth_bruteforce()
#
#  JAK ODPALIC:
#      1) Zainstaluj Flask (reszta zaleznosci - nmap/requests/bs4 - jest juz
#         uzywana przez Twoje moduly):
#             pip3 install flask
#      2) Uruchom jednym z dwoch sposobow:
#             python3 app.py
#         albo:
#             flask run            (lub: flask --app app run)
#
#  PORT: domyslnie nasluchuje na http://127.0.0.1:5000
#        (zmienisz przez zmienna srodowiskowa PORT, np. PORT=8000 python3 app.py)
# =============================================================================

import ipaddress
import os
import traceback

from flask import Flask, jsonify, render_template, request

# Te same importy co w Main.py - logika modulow pozostaje nietknieta.
from Port_Scanner import scan_web_ports
from Path_Fuzzer import run_directory_fuzzing
from Injection_Tester import run_injection_tests
from Auth_Bruteforcer import run_auth_bruteforce
from CVE_Enricher import enrich_with_kev, list_brands
from Recommender import build_recommendations

app = Flask(__name__)

# Domyslne sciezki do slownikow - identyczne jak w Main.py.
DEFAULT_WORDLIST = "common.txt"
DEFAULT_PASSWORDS = "kredki.txt"

# Katalog tego pliku - zeby slowniki znalezc niezaleznie od CWD, z ktorego
# uruchomiono serwer.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))


@app.route("/", methods=["GET"])
def index():
    """Serwuje strone glowna. Lista marek do dropdownu pochodzi z podzbioru KEV."""
    return render_template("index.html", brands=list_brands())


@app.route("/scan", methods=["POST"])
def scan():
    """
    Synchroniczny endpoint skanowania.

    Przyjmuje JSON: { "target": "<IP>", "vendor": "<marka|puste>" }
    Blokuje sie do konca calego skanu i zwraca na koncu caly wynik w ksztalcie
    identycznym jak final_report w Main.py:
        { "recon": ..., "fuzzing": ..., "injection": ..., "kev": ..., "auth_bypass": ... }
    """
    # --- 1. Walidacja wejscia -------------------------------------------------
    data = request.get_json(silent=True)
    if not data or "target" not in data:
        return jsonify({"error": "Brak pola 'target' w zadaniu JSON."}), 400

    target = str(data["target"]).strip()
    if not target:
        return jsonify({"error": "Pole 'target' jest puste."}), 400

    # Opcjonalna marka urzadzenia. Uzywana wylacznie do dopasowania CVE z KEV
    # (string vs lokalny JSON) - nigdy nie trafia do nmap/ffuf/shella.
    # Walidacja biala lista: przyjmujemy tylko marke obecna w podzbiorze KEV,
    # inaczej traktujemy jak brak wyboru (None).
    vendor = str(data.get("vendor") or "").strip()
    valid_brands = {b.lower(): b for b in list_brands()}
    vendor = valid_brands.get(vendor.lower())  # kanoniczna nazwa albo None

    # Nie przepuszczamy surowego stringa od usera do nmap/ffuf - najpierw
    # sprawdzamy, ze to poprawny adres IP.
    try:
        ipaddress.ip_address(target)
    except ValueError:
        return jsonify({"error": f"Niepoprawny adres IP: '{target}'."}), 400

    # --- 2. Slowniki musza istniec na dysku (jak zabezpieczenia w Main.py) ----
    wordlist_path = os.path.join(BASE_DIR, DEFAULT_WORDLIST)
    passwords_path = os.path.join(BASE_DIR, DEFAULT_PASSWORDS)

    if not os.path.exists(wordlist_path):
        return jsonify({"error": f"Brak pliku slownika sciezek '{DEFAULT_WORDLIST}'."}), 500
    if not os.path.exists(passwords_path):
        return jsonify({"error": f"Brak pliku slownika hasel '{DEFAULT_PASSWORDS}'."}), 500

    # --- 3. Pelny lancuch skanu (dokladnie jak w Main.py) --------------------
    try:
        # KROK 1: Nmap
        nmap_results = scan_web_ports(target)

        if not nmap_results or not nmap_results.get("open_ports"):
            # Brak otwartych portow - zwracamy spojny raport (HTTP 200),
            # front pokaze "Brak otwartych portow HTTP/HTTPS".
            recon = nmap_results or {"ip": target, "open_ports": []}
            empty_report = {
                "recon": recon,
                "fuzzing": None,
                "injection": None,
                # Marka moze pasowac do KEV nawet bez otwartych portow web.
                "kev": enrich_with_kev(recon, vendor_hint=vendor),
                "auth_bypass": None,
            }
            empty_report["recommendations"] = build_recommendations(empty_report)
            return jsonify(empty_report), 200

        # KROK 2: Ffuf
        fuzz_results = run_directory_fuzzing(nmap_results, wordlist_path)

        # KROK 2b: Testy wstrzykniec (XSS / SQLi / CMDi) na znalezionych formularzach
        injection_results = run_injection_tests(fuzz_results)

        # KROK 2c: Znane, aktywnie wykorzystywane luki (CISA KEV)
        kev_results = enrich_with_kev(nmap_results, vendor_hint=vendor)

        # KROK 3: Bruteforce logowan
        auth_results = run_auth_bruteforce(fuzz_results, pass_wordlist=passwords_path)

        # KROK 4: Rekomendacje Blue Team na podstawie wszystkich wynikow.
        report_data = {
            "recon": nmap_results,
            "fuzzing": fuzz_results,
            "injection": injection_results,
            "kev": kev_results,
            "auth_bypass": auth_results,
        }
        report_data["recommendations"] = build_recommendations(report_data)

        # KROK 5: Zwrot calego raportu (ten sam ksztalt co final_report).
        return jsonify(report_data), 200

    except Exception as e:
        # Sensowny kod + komunikat JSON zamiast golego 500 bez tresci.
        traceback.print_exc()
        return jsonify({"error": f"Blad podczas skanowania: {e}"}), 500


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    # debug=False - to narzedzie pentestowe, nie chcemy wystawiac debuggera.
    app.run(host="127.0.0.1", port=port, debug=False)

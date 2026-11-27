#!/usr/bin/env python3

import argparse
import ipaddress
import json
import os

from Port_Scanner import scan_web_ports
from Path_Fuzzer import run_directory_fuzzing
from Injection_Tester import run_injection_tests
from Auth_Bruteforcer import run_auth_bruteforce
from CVE_Enricher import enrich_with_kev
from Recommender import build_recommendations

def main():
    parser = argparse.ArgumentParser(description="IoT Web Security Tester")
    
    parser.add_argument("-t", "--target", required=True, help="IP urządzenia")
    parser.add_argument("-w", "--wordlist", default="common.txt", help="Słownik ścieżek (domyślnie: common.txt)")
    # ZMIANA: Skrypt domyślnie ładuje teraz Twój fizyczny plik kredki.txt
    parser.add_argument("-pw", "--passwords", default="kredki.txt", help="Słownik z hasłami (domyślnie: kredki.txt)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Wyświetla wyniki na bieżąco w terminalu")
    parser.add_argument("-sa", "--save-all", action="store_true", help="Zachowuje pliki pośrednie")
    parser.add_argument("--no-injection", action="store_true", help="Pomija etap testów wstrzyknięć (XSS/SQLi/CMDi)")
    parser.add_argument("--vendor", default=None, help="Marka urządzenia (np. TP-Link) - zawęża dopasowanie znanych CVE z CISA KEV")
    
    args = parser.parse_args()

    # Walidacja celu: przepuszczamy do nmap tylko poprawny adres IP (jak w app.py).
    try:
        ipaddress.ip_address(args.target)
    except ValueError:
        print(f"[!] BŁĄD: Niepoprawny adres IP: '{args.target}'.")
        return

    # Zabezpieczenia: czy pliki fizycznie istnieją na dysku przed startem?
    if not os.path.exists(args.wordlist):
        print(f"[!] BŁĄD: Plik słownika ścieżek '{args.wordlist}' nie istnieje!")
        return

    if not os.path.exists(args.passwords):
        print(f"[!] BŁĄD: Plik słownika haseł '{args.passwords}' nie istnieje w tym folderze!")
        return

    if args.verbose: print("") 
    print(f">>> Rozpoczynam automatyczny test dla: {args.target}")
    
    # 1. Nmap
    nmap_results = scan_web_ports(args.target, verbose=args.verbose, save_all=args.save_all)
    
    if not nmap_results or not nmap_results.get("open_ports"):
        if args.verbose: print("[-] Nie znaleziono otwartych portów HTTP/HTTPS. Koniec.")
        return

    # 2. Ffuf
    fuzz_results = run_directory_fuzzing(nmap_results, args.wordlist, verbose=args.verbose, save_all=args.save_all)

    # 2b. Testy wstrzykniec (XSS / SQLi / CMDi) na znalezionych formularzach
    if args.no_injection:
        if args.verbose: print("\n[i] Pomijam etap testów wstrzyknięć (--no-injection).")
        injection_results = None
    else:
        injection_results = run_injection_tests(fuzz_results, verbose=args.verbose, save_all=args.save_all)

    # 2c. Znane, aktywnie wykorzystywane luki (CISA KEV) - po marce i/lub bannerze
    kev_results = enrich_with_kev(nmap_results, vendor_hint=args.vendor, verbose=args.verbose)

    # 3. Bruteforce Logowań (używamy args.passwords)
    auth_results = run_auth_bruteforce(fuzz_results, pass_wordlist=args.passwords, verbose=args.verbose)

    # 4. Rekomendacje Blue Team (na podstawie wyników powyżej)
    report_data = {
        "recon": nmap_results,
        "fuzzing": fuzz_results,
        "injection": injection_results,
        "kev": kev_results,
        "auth_bypass": auth_results,
    }
    recommendations = build_recommendations(report_data, verbose=args.verbose)

    # 5. Zapis Raportu
    final_report = f"final_report_{args.target}.json"
    with open(final_report, "w", encoding="utf-8") as f:
        json.dump({
            "recon": nmap_results,
            "fuzzing": fuzz_results,
            "injection": injection_results,
            "kev": kev_results,
            "auth_bypass": auth_results,
            "recommendations": recommendations
        }, f, indent=4)
        
    print(f"\n[DONE] Pełne wyniki zapisano w: {final_report}\n")
    

if __name__ == "__main__":
    main()

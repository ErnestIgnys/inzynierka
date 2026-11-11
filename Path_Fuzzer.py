import subprocess
import json
import os

def run_directory_fuzzing(nmap_results, wordlist_path, verbose=False, save_all=False):
    target_ip = nmap_results.get("ip")
    open_ports = nmap_results.get("open_ports", [])
    all_fuzz_results = {"ip": target_ip, "discovered_paths": []}

    if verbose and open_ports:
        print(f"\n[FFUF ENUMERATION]")
        print(f"{'PORT':<10} {'STATUS':<10} {'URL'}")
        print("-" * 60)

    for port_data in open_ports:
        port = port_data['port']
        protocol = "https" if "ssl" in port_data['service'] or port in [443, 8443] else "http"
        target_url = f"{protocol}://{target_ip}:{port}/FUZZ"
        output_file = f"ffuf_{target_ip}_{port}.json"
        
        ffuf_cmd = [
            "ffuf", "-w", wordlist_path, "-u", target_url,
            "-t", "10", "-mc", "200,204,301,302,307,401",
            "-ac", # Flaga automatycznej kalibracji
            "-timeout", "10", # Limit na pojedyncze zadanie (sek.) - nie wisimy na gluchym porcie
            "-o", output_file, "-of", "json"
        ]

        try:
            # timeout na caly skan portu - gdy cel nie odpowiada, przerywamy po 5 min
            # zamiast wisiec w nieskonczonosc.
            subprocess.run(ffuf_cmd, check=False, timeout=300,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            
            if os.path.exists(output_file):
                with open(output_file, 'r') as f:
                    ffuf_data = json.load(f)
                    for result in ffuf_data.get('results', []):
                        path = result.get('input', {}).get('FUZZ')
                        status = result.get('status')
                        found_url = f"{protocol}://{target_ip}:{port}/{path}"
                        
                        if verbose:
                            print(f"{port:<10} {status:<10} {found_url}")
                        
                        all_fuzz_results["discovered_paths"].append({"port": port, "url": found_url, "status": status})
                
                # AUTOMATYCZNE SPRZĄTANIE (chyba że użytkownik chce zachować logi)
                if not save_all:
                    os.remove(output_file)
                    
        except Exception as e:
            if verbose: print(f"[!] Błąd Ffuf na porcie {port}: {e}")

    if verbose and open_ports:
        print("-" * 60)
        
    return all_fuzz_results

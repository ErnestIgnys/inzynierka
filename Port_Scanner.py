import nmap
import os

def scan_web_ports(target_ip, verbose=False, save_all=False):
    scanner = nmap.PortScanner()
    
    try:
        scanner.scan(hosts=target_ip, arguments='-p 80,81,443,3000,8000,8080,8081,8443 -sV -T3')
        
        # Zapis XML tylko jeśli flaga -sa jest aktywna
        if save_all:
            xml_output = scanner.get_nmap_last_output()
            xml_data = xml_output if isinstance(xml_output, str) else xml_output.decode('utf-8')
            with open(f"nmap_{target_ip}.xml", "w", encoding="utf-8") as f:
                f.write(xml_data)

        results = {"ip": target_ip, "open_ports": []}
        
        if scanner.all_hosts():
            for host in scanner.all_hosts():
                if 'tcp' in scanner[host]:
                    if verbose:
                        print(f"\n[NMAP REPORT FOR {target_ip}]")
                        print(f"{'PORT':<10} {'STATE':<10} {'SERVICE':<15} {'VERSION'}")
                        print("-" * 60)
                    
                    for port in scanner[host]['tcp']:
                        port_data = scanner[host]['tcp'][port]
                        if port_data['state'] == 'open':
                            service = port_data['name']
                            # Rozdzielone pola - potrzebne do dopasowania CVE (KEV).
                            # nmap -sV zwraca je osobno; wczesniej sklejalismy je
                            # w jeden string i gubilismy CPE.
                            product_name = (port_data.get('product', '') or '').strip()
                            version = (port_data.get('version', '') or '').strip()
                            cpe = port_data.get('cpe', '') or ''
                            # Zachowujemy stare pole 'product' (sklejone) dla zgodnosci
                            # z dotychczasowym frontendem i Recommenderem.
                            full_version = f"{product_name} {version}".strip() or "Unknown"

                            if verbose:
                                print(f"{port:<10} {'open':<10} {service:<15} {full_version}")

                            results["open_ports"].append({
                                "port": port,
                                "service": service,
                                "product": full_version,
                                "product_name": product_name,
                                "version": version,
                                "cpe": cpe,
                            })
                            
                    if verbose:
                        print("-" * 60)
        return results

    except Exception as e:
        if verbose: print(f"[!] Błąd Nmap: {e}")
        return None

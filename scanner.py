import port_scanner, header_checker, vuln_checker
import socket
from urllib.parse import urlparse
from colorama import Fore, Style, init

init(autoreset=True)

def run_scanner():
    print(f"{Fore.CYAN}=== AUTO SECURITY SCANNER (FULL AUTO) ==={Style.RESET_ALL}")
    
    # Meminta input URL satu kali saja
    raw_input = input("Masukkan URL Target (cth: https://google.com): ").strip()
    
    # Menambah http jika user lupa memasukkannya
    if not raw_input.startswith(('http://', 'https://')):
        url = "http://" + raw_input
    else:
        url = raw_input

    # Ekstraksi Domain secara otomatis
    domain = urlparse(url).netloc
    
    if not domain:
        print(f"{Fore.RED}[!] URL tidak valid.")
        return

    print(f"\n{Fore.YELLOW}[*] Target terdeteksi: {domain}")
    
    try:
        # Mendapatkan IP otomatis
        ip_address = socket.gethostbyname(domain)
        print(f"[*] Resolving IP... {ip_address}")
    except:
        print(f"{Fore.RED}[!] Gagal mendapatkan IP. Periksa koneksi/domain.")
        return

    # Menjalankan semua modul
    print(f"{Fore.BLUE}[+] Memindai Port...")
    ports = port_scanner.scan_ports(domain)
    
    print(f"{Fore.BLUE}[+] Memeriksa Header & HTTPS...")
    headers = header_checker.check_headers(url)
    
    print(f"{Fore.BLUE}[+] Mencari Celah Keamanan...")
    vulns = vuln_checker.check_vulns(url)

    # Menyusun Laporan
    report = f"\n--- SCAN REPORT FOR {url} ---\n"
    report += f"Target IP: {ip_address}\n"
    report += f"Open Ports: {', '.join(map(str, ports)) if ports else 'None'}\n"
    report += f"HTTPS Enabled: {headers.get('https')}\n"
    report += "Security Headers:\n"
    for h, v in headers.get('headers', {}).items():
        report += f"  - {h}: {v}\n"
    report += "Vulnerabilities Found:\n"
    if vulns:
        for v in vulns: report += f"  [!] {v}\n"
    else:
        report += "  - Tidak ada celah dasar ditemukan.\n"

    # Print & Save
    print(f"\n{Fore.GREEN}{report}")
    with open("report.txt", "w") as f:
        f.write(report)
    print(f"{Fore.YELLOW}Laporan disimpan di report.txt")

if __name__ == "__main__":
    run_scanner()
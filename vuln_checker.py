import requests

def check_vulns(url):
    findings = []
    # Bersihkan URL agar tidak ada double slash di akhir
    base_url = url.rstrip("/")
    
    # 1. TEST DIRECTORY EXPOSURE (Akurasi Tinggi)
    # Kita mengecek file sensitif tanpa mengikuti pengalihan (redirect)
    paths = {
        "/.env": "File lingkungan (berisi password/API keys)",
        "/.git/": "Repositori kode sumber terekspos",
        "/config.php": "File konfigurasi server",
        "/admin/": "Halaman login administrator",
        "/wp-config.php": "Konfigurasi WordPress (Sangat Sensitif)"
    }

    print(f"[*] Mengecek {len(paths)} jalur sensitif...")
    
    for path, description in paths.items():
        try:
            target = base_url + path
            # allow_redirects=False mencegah False Positive dari halaman Home
            response = requests.get(target, timeout=5, allow_redirects=False)
            
            if response.status_code == 200:
                findings.append(f"DITEMUKAN: {path} ({description})")
            elif response.status_code == 403:
                findings.append(f"DILARANG (403): {path} - Folder ada tapi akses ditolak.")
        except Exception:
            pass

    # 2. TEST SQL INJECTION RINGAN (Error-Based)
    # Mengirimkan tanda petik tunggal untuk memancing error database
    sqli_payloads = ["'", '"', "';--"]
    sqli_detected = False
    
    for payload in sqli_payloads:
        if sqli_detected: break
        try:
            # Menguji parameter id
            test_url = f"{base_url}/index.php?id=1{payload}"
            res = requests.get(test_url, timeout=5)
            
            # Daftar pesan error database umum
            errors = [
                "sql syntax", "mysql_fetch", "native client", 
                "ora-", "sqlite3", "postgresql error"
            ]
            
            if any(error in res.text.lower() for error in errors):
                findings.append(f"POTENSI SQLi: Terdeteksi error database dengan payload {payload}")
                sqli_detected = True
        except Exception:
            pass

    return findings
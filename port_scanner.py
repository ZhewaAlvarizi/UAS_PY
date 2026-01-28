import socket

def scan_ports(target):
    print(f"[*] Scanning ports on {target}...")
    common_ports = [21, 22, 23, 25, 53, 80, 443, 3306, 8080]
    open_ports = []
    
    for port in common_ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        result = s.connect_ex((target, port))
        if result == 0:
            open_ports.append(port)
        s.close()
    return open_ports
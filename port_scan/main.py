import socket
from concurrent.futures import ThreadPoolExecutor, as_completed


WORKERS = 300

heading = """
------------------------------------
            PORT SCAN
------------------------------------

a tool by Edoardo Sorgentone
"""
print(heading)

target = input("INDIRIZZO IP(v4) TARGET:")

print("\n")

def get_banner(s):
    """Tenta di identificare il servizio ascoltando o inviando una sonda."""
    # 1. Prova prima ad ascoltare: molti servizi (SSH, FTP, SMTP) si presentano subito
    try:
        s.settimeout(0.5)
        banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
        if banner:
            return banner.splitlines()[0]
    except socket.timeout:
        pass  # Il server non ha parlato per primo, passiamo al punto 2
    except Exception:
        return ""

    # 2. Se il server è rimasto muto, inviamo una sonda generica (es. richiesta HTTP)
    try:
        s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
        if banner:
            return banner.splitlines()[0]
    except Exception:
        pass

    return ""

def scan_port(target, port, timeout=0.5):
    try:
        # creo un socket: AF_INET per ipv4, SOCK_STREAM/SOCK_DGRAM per TCP/UDP
        # su UDP non ha senso visto che è connectionless
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)

            # tenta di stabilire una connessione TCP
            result = s.connect_ex((target, port)) # SYN -> SYN-ACK -> SYN
            
            if result == 0:
                # 1. Identifica il servizio standard associato alla porta
                try:
                    service = socket.getservbyport(port, "tcp")
                except OSError:
                    service = "unknown"
                
                # 2. Tenta il banner grabbing per conferma/versione
                banner = get_banner(s)

                s.close()
                return (port, service, banner)

            s.close()
                

    except OSError as e:
        print(f"Errore sulla porta {port}: {e}")


print(f"Scanning {target}...\n")
print("-"*60)

open_ports = []

# esecuzione in threads
with ThreadPoolExecutor(max_workers=WORKERS) as executor: 
    futures = [executor.submit(scan_port,target,port) for port in range(0,65535)]

    for fut in as_completed(futures):
        curr = fut.result()
        if curr != None:
            port, service, banner = curr

            # Rimuove caratteri non stampabili (es. \x01\x00) che rovinano l'allineamento
            clean_banner = "".join(c for c in banner if c.isprintable())
            
            # :<8 riserva 8 spazi allineati a sinistra, :<18 ne riserva 18, ecc.
            print(f"{port:<8} {'OPEN':<8} {service:<18} {clean_banner}")

            open_ports.append(curr)

    print("-"*60)
    print("Open Ports(Total): ", len(open_ports) )


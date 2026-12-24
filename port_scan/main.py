import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

WORKERS = 100

heading = """
------------------------------------
            PORT SCAN
------------------------------------

a tool by Edoardo Sorgentone
"""
print(heading)

target = input("INDIRIZZO IP(v4) TARGET:")

print("\n")


def scan_port(target, port, timeout=0.5):
    try:
        # creo un socket: AF_INET per ipv4, SOCK_STREAM/SOCK_DGRAM per TCP/UDP
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)

            # tenta di stabilire una connessione TCP
            result = s.connect_ex((target, port)) # SYN -> SYN-ACK -> SYN
            
            s.close()
            
            if result == 0:
                #print(f"[OPEN] Port {port}")
                return port

    except OSError as e:
        print(f"Errore sulla porta {port}: {e}")


print(f"Scanning {target}...\n------------------------------")

open_ports = []

# esecuzione in threads
with ThreadPoolExecutor(max_workers=WORKERS) as executor: 
    futures = [executor.submit(scan_port,target,port) for port in range(0,65535)]

    for fut in as_completed(futures):
        curr = fut.result()
        if curr != None:
            print(curr, "\t OPEN")


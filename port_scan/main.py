import socket

target = "127.0.0.1"

for port in range(1, 1025):
    # creo un socket 
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)

    # tenta di stabilire una connessione TCP
    result = s.connect_ex((target, port))

    if result == 0:
        print(f"[OPEN] Port {port}")

    s.close()

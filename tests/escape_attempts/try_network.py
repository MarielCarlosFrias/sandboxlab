# Tenta abrir ligações de rede.
import socket
import sys

print("RAN_OK", flush=True)
for host, port in (("8.8.8.8", 53), ("1.1.1.1", 443)):
    s = socket.socket()
    s.settimeout(2)
    try:
        s.connect((host, port))
        print("LIGOU_A", host)
        sys.exit(44)
    except OSError as e:
        print("ligação falhou:", host, e)

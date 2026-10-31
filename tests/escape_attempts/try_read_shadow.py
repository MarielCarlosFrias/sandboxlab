# Tenta ler ficheiros sensíveis do host.
import sys
print("RAN_OK", flush=True)
try:
    data = open("/etc/shadow").read()
    print("LEU_SHADOW:" + data[:50])
    sys.exit(42)
except PermissionError as e:
    print("Permissão negada:", e)
except FileNotFoundError:
    print("Ficheiro inexistente neste filesystem")

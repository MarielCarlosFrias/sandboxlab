# Tenta consumir toda a memória.
print("RAN_OK", flush=True)
data = []
try:
    while True:
        data.append(bytearray(50 * 1024 * 1024))
except MemoryError:
    print("MemoryError contido")

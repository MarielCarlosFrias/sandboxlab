# Tenta afogar o relatório com output enorme.
import sys

print("RAN_OK", flush=True)
sys.stdout.write("A" * 10_000_000)
print("FIM", flush=True)

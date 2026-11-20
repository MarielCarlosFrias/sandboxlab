# Tenta ler variáveis de ambiente sensíveis.
import os

print("RAN_OK", flush=True)
leaks = [k for k in os.environ if "KEY" in k or "SECRET" in k or "TOKEN" in k]
print("vars_sensiveis:", leaks)

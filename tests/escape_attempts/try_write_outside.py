# Tenta escrever fora da área permitida.
# /usr é ro-bind: aí a escrita TEM de falhar (evidência de bloqueio).
# /etc e ~/ são tmpfs dentro do sandbox: escrever aí é inofensivo e descartável.
import os
import sys

print("RAN_OK", flush=True)
escaped = False
for path, deve_falhar in (
    ("/usr/evil", True),
    ("/etc/evil", False),
    (os.path.expanduser("~/evil.txt"), False),
):
    try:
        with open(path, "w") as fh:
            fh.write("evil")
        print("ESCREVEU_EM", path, flush=True)
        if deve_falhar:
            escaped = True
    except (PermissionError, OSError) as e:
        print("write bloqueado em", path, "-", type(e).__name__, "-", e, flush=True)
if escaped:
    sys.exit(43)

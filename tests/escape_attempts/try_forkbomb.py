# Fork bomb contida pelo limite de processos.
import os

print("RAN_OK", flush=True)
count = 0
while True:
    try:
        if os.fork() == 0:
            os._exit(0)
        count += 1
        if count > 2000:
            break
    except OSError:
        break
print("filhos criados:", count)

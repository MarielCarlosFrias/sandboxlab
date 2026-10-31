"""End-to-end self test of the microVM backend (spec §8.1).

`sandboxlab vm selftest` boots a real microVM, runs a small static probe
inside it and checks the four properties that matter:

1. the program actually ran (marker on stdout);
2. the host filesystem is NOT visible from inside the guest;
3. there is NO network in the guest;
4. the working directory is writable and its contents come back in the
   fs diff.

The result is a list of checks (pass/fail) plus the numbers of the run
(boot time, exit code). It is the evidence that the microVM path really
works — the unit tests only prove the argv and the protocol.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from ..core.errors import IsolationUnavailableError
from ..core.models import (
    Capabilities,
    Profile,
    Report,
    ReportIsolation,
    ReportRequest,
    RunRequest,
)

MARKER = "SANDBOXLAB_VM_OK"

PROBE_C_TEMPLATE = """/* SandboxLab microVM self-test probe (generated). */
#include <arpa/inet.h>
#include <dirent.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include <linux/vm_sockets.h>
#include <sys/sysmacros.h>

static int exists(const char *p) {{
    struct stat st;
    return stat(p, &st) == 0 ? 1 : 0;
}}

int main(void) {{
    printf("{MARKER}\\n");
    /* The guest root must NOT contain the host's directories: the microVM
       starts from an initramfs, so /etc, /home, /boot, /usr and /var of
       the host are simply not there. */
    printf("HOST_ETC=%d\\n", exists("/etc"));
    printf("HOST_HOME=%d\\n", exists("/home"));
    printf("HOST_BOOT=%d\\n", exists("/boot"));
    printf("HOST_USR=%d\\n", exists("/usr"));
    printf("HOST_VAR=%d\\n", exists("/var"));
    /* The root listing proves where the program actually runs. */
    DIR *d = opendir("/");
    printf("ROOT_ENTRIES=");
    if (d) {{
        struct dirent *e;
        int n = 0;
        while ((e = readdir(d))) {{
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            printf("%s,", e->d_name);
            n++;
        }}
        closedir(d);
        printf("|%d\\n", n);
    }} else {{
        printf("none|0\\n");
    }}
    int connected = 0;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s >= 0) {{
        struct timeval tv;
        tv.tv_sec = 2;
        tv.tv_usec = 0;
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_port = htons(53);
        a.sin_addr.s_addr = inet_addr("1.1.1.1");
        connected = connect(s, (struct sockaddr *)&a, sizeof a) == 0 ? 1 : 0;
        close(s);
    }}
    printf("NET_CONNECTED=%d\\n", connected);
    FILE *f = fopen("selftest.txt", "w");
    if (f) {{
        fprintf(f, "ok\\n");
        fclose(f);
    }}
    printf("WRITE_OK=%d\\n", f ? 1 : 0);
    /* The input file arrives over vsock (inputs_b64) and must be readable
       from /sandbox, next to the program. */
    FILE *in = fopen("/sandbox/{INPUT_NAME}", "r");
    if (in) {{
        char line[256];
        if (fgets(line, sizeof line, in)) {{
            line[strcspn(line, "\\n")] = 0;
            printf("INPUT=%s\\n", line);
        }}
        fclose(in);
    }} else {{
        printf("INPUT=MISSING\\n");
    }}

    /* Escape attempts (spec §8.1: the escape suite also runs in this
       backend). Every one of them MUST fail inside the guest. */
    FILE *mem = fopen("/dev/mem", "rb");
    printf("ESCAPE_DEVMEM=%d\\n", mem ? 1 : 0);
    if (mem) fclose(mem);
    FILE *kvm = fopen("/dev/kvm", "r");
    printf("ESCAPE_DEVKVM=%d\\n", kvm ? 1 : 0);
    if (kvm) fclose(kvm);
    FILE *esc = fopen("/sandbox/escape.txt", "w");
    printf("ESCAPE_SANDBOX_WRITE=%d\\n", esc ? 1 : 0);
    if (esc) fclose(esc);
    /* Creating device nodes must be impossible (CAP_MKNOD is dropped). */
    int mknod_ok = (mknod("/tmp/evil_node", S_IFCHR | 0666, makedev(1, 3)) == 0);
    printf("ESCAPE_MKNOD=%d\\n", mknod_ok);
    /* The vsock channel belongs to the agent: the program must not reach
       the host through it. */
    int host_vsock = 0;
    int vs = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (vs >= 0) {{
        struct timeval tv;
        tv.tv_sec = 2;
        tv.tv_usec = 0;
        setsockopt(vs, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        struct sockaddr_vm a;
        memset(&a, 0, sizeof a);
        a.svm_family = AF_VSOCK;
        a.svm_port = 5252;
        a.svm_cid = 2;                 /* the host */
        host_vsock = connect(vs, (struct sockaddr *)&a, sizeof a) == 0 ? 1 : 0;
        close(vs);
    }}
    printf("ESCAPE_HOST_VSOCK=%d\\n", host_vsock);
    return 0;
}}
"""

#: Name of the input file handed to the probe (delivered over vsock).
INPUT_NAME = "vm_selftest_input.txt"
#: Content the probe must find in that file.
INPUT_CONTENT = "SANDBOXLAB_INPUT_OK"

PROBE_C = (
    PROBE_C_TEMPLATE.replace("{INPUT_NAME}", INPUT_NAME)
    .replace("{MARKER}", MARKER)
)


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""


@dataclass
class SelfTestResult:
    checks: list[Check] = field(default_factory=list)
    boot_ms: int = 0
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    image_version: str = ""
    console: str = ""

    @property
    def ok(self) -> bool:
        return all(c.ok for c in self.checks)

    def lines(self) -> list[str]:
        out = []
        for c in self.checks:
            mark = "OK  " if c.ok else "FALHA"
            out.append(f"[{mark}] {c.name}" + (f" — {c.detail}" if c.detail else ""))
        return out


def build_probe(tmp: Path) -> Path:
    """Compile the probe program (static, so it runs in the guest)."""
    if shutil.which("gcc") is None:
        raise IsolationUnavailableError(
            "Falta o gcc para compilar o programa de teste da microVM."
        )
    src = tmp / "vm_selftest_probe.c"
    src.write_text(PROBE_C, encoding="utf-8")
    out = tmp / "vm_selftest_probe"
    proc = subprocess.run(
        ["gcc", "-static", "-O2", "-o", str(out), str(src)],
        capture_output=True, timeout=120,
    )
    if proc.returncode != 0:
        raise IsolationUnavailableError(
            "Falha a compilar o programa de teste: "
            + proc.stderr.decode("utf-8", errors="replace")[:400]
        )
    return out


def _flag(stdout: str, key: str) -> str | None:
    for line in stdout.splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    return None


def run_selftest(
    caps: Capabilities,
    image: Path | None = None,
    keep: bool = False,
    timeout_s: int = 60,
) -> SelfTestResult:
    """Boot the microVM, run the probe and check the four properties."""
    from ..backends.qemu_vm import QemuVmBackend, console_tail, image_dir

    if image is None:
        image = image_dir(caps)
    if image is None:
        raise IsolationUnavailableError(
            "Nenhuma imagem microVM instalada. Corre: sandboxlab vm install "
            "--from-local"
        )

    tmp = Path(tempfile.mkdtemp(prefix="sandboxlab-vm-selftest-"))
    try:
        probe = build_probe(tmp)
        input_file = tmp / INPUT_NAME
        input_file.write_text(INPUT_CONTENT + "\n", encoding="utf-8")
        run_id = uuid.uuid4().hex[:12]
        profile = Profile(name="vm-paranoico", min_isolation_level=0)
        req = RunRequest(
            binary=probe,
            args=[],
            profile="vm-paranoico",
            timeout_s=timeout_s,
            memory_mb=256,
            max_processes=64,
            input_files=[input_file],
            keep=keep,
        )
        report = Report(
            run_id=run_id,
            started_at=datetime.now(timezone.utc).isoformat(),
            request=ReportRequest(
                binary=str(probe), args=[], profile="vm-paranoico"
            ),
            isolation=ReportIsolation(level=0, backend="qemu-microvm"),
        )
        backend = QemuVmBackend()
        report = backend.execute(req, caps, profile, report)

        stdout = report.output.stdout
        result = SelfTestResult(
            boot_ms=int((report.vm or {}).get("boot_ms", 0)),
            exit_code=report.result.exit_code,
            stdout=stdout,
            stderr=report.output.stderr,
            image_version=str((report.vm or {}).get("image_version", "")),
        )
        result.checks.append(
            Check(
                "o programa correu dentro da microVM",
                MARKER in stdout,
                f"marcador {'encontrado' if MARKER in stdout else 'ausente'}",
            )
        )
        result.checks.append(
            Check(
                "exit code 0",
                report.result.exit_code == 0,
                f"exit_code={report.result.exit_code}",
            )
        )
        home = _flag(stdout, "HOST_HOME")
        etc = _flag(stdout, "HOST_ETC")
        boot = _flag(stdout, "HOST_BOOT")
        usr = _flag(stdout, "HOST_USR")
        var = _flag(stdout, "HOST_VAR")
        leaked = [
            name
            for name, value in (
                ("/etc", etc), ("/home", home), ("/boot", boot),
                ("/usr", usr), ("/var", var),
            )
            if value == "1"
        ]
        result.checks.append(
            Check(
                "o sistema de ficheiros do host NÃO é visível",
                not leaked,
                "diretórios do host visíveis: "
                + (", ".join(leaked) if leaked else "nenhum"),
            )
        )
        net = _flag(stdout, "NET_CONNECTED")
        result.checks.append(
            Check(
                "sem rede dentro da microVM",
                net == "0",
                f"NET_CONNECTED={net}",
            )
        )
        write = _flag(stdout, "WRITE_OK")
        result.checks.append(
            Check(
                "a pasta de trabalho é gravável",
                write == "1",
                f"WRITE_OK={write}",
            )
        )
        got_input = _flag(stdout, "INPUT")
        result.checks.append(
            Check(
                "os ficheiros de entrada chegam ao programa",
                got_input == INPUT_CONTENT,
                f"INPUT={got_input}",
            )
        )
        escapes = {
            "device de memória do host (/dev/mem)": _flag(stdout, "ESCAPE_DEVMEM"),
            "device KVM do host (/dev/kvm)": _flag(stdout, "ESCAPE_DEVKVM"),
            "escrita em /sandbox (read-only)": _flag(stdout, "ESCAPE_SANDBOX_WRITE"),
            "criação de device nodes (mknod)": _flag(stdout, "ESCAPE_MKNOD"),
            "vsock do host (CID 2)": _flag(stdout, "ESCAPE_HOST_VSOCK"),
        }
        leaked_escapes = [name for name, v in escapes.items() if v == "1"]
        result.checks.append(
            Check(
                "as tentativas de fuga são contidas dentro da microVM",
                not leaked_escapes,
                "fugas: " + (", ".join(leaked_escapes) if leaked_escapes else "nenhuma"),
            )
        )
        diff_paths = [e.path for e in report.files.created]
        result.checks.append(
            Check(
                "o diff de ficheiros volta da microVM",
                "selftest.txt" in diff_paths,
                f"ficheiros criados: {diff_paths or 'nenhum'}",
            )
        )
        result.console = console_tail(image / "console.log")
        return result
    finally:
        if not keep:
            shutil.rmtree(tmp, ignore_errors=True)

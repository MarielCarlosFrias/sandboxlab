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

import hashlib
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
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
DONE_MARKER = "SANDBOXLAB_VM_DONE"
SHA_VECTOR_SIZES = (0, 3, 55, 56, 63, 64, 119, 120)

PROBE_C_TEMPLATE = """/* SandboxLab microVM self-test probe (generated). */
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>
#include <linux/capability.h>
#include <linux/vm_sockets.h>
#include <sys/sysmacros.h>

static int exists(const char *p) {{
    struct stat st;
    return stat(p, &st) == 0 ? 1 : 0;
}}

static int write_open_errno(const char *path) {{
    errno = 0;
    FILE *f = fopen(path, "wb");
    if (f) {{
        fclose(f);
        return 0;
    }}
    return errno;
}}

static int write_bytes(const char *path, const unsigned char *data, size_t n) {{
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    int ok = (!n || fwrite(data, 1, n, f) == n) && fclose(f) == 0;
    if (!ok) fclose(f);
    return ok ? 0 : -1;
}}

static int inherited_fd_count(void) {{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int own = dirfd(d), count = 0;
    struct dirent *e;
    while ((e = readdir(d))) {{
        char *end = NULL;
        long fd = strtol(e->d_name, &end, 10);
        if (end && !*end && fd > 2 && fd != own && fcntl((int)fd, F_GETFD) >= 0)
            count++;
    }}
    closedir(d);
    return count;
}}

static int nonzero_capability_bits(void) {{
    struct __user_cap_header_struct hdr;
    struct __user_cap_data_struct data[2];
    memset(&hdr, 0, sizeof hdr);
    memset(data, 0, sizeof data);
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    if (syscall(SYS_capget, &hdr, data) != 0) return -1;
    int count = 0;
    for (int i = 0; i < 2; i++) {{
        count += __builtin_popcount(data[i].effective);
        count += __builtin_popcount(data[i].permitted);
        count += __builtin_popcount(data[i].inheritable);
    }}
    return count;
}}

int main(void) {{
    printf("{MARKER}\\n");
    printf("UID_NONZERO=%d\\n", getuid() != 0 && geteuid() != 0 ? 0 : 1);
    printf("GID_NONZERO=%d\\n", getgid() != 0 && getegid() != 0 ? 0 : 1);
    printf("CAPS_NONZERO=%d\\n", nonzero_capability_bits());
    printf("INHERITED_FDS=%d\\n", inherited_fd_count());
    /* The guest root must NOT contain the host's directories: the microVM
       starts from an initramfs, so /etc, /home, /boot, /usr and /var of
       the host are simply not there. */
    printf("HOST_ETC=%d\\n", exists("/etc"));
    printf("HOST_HOME=%d\\n", exists("/home"));
    printf("HOST_BOOT=%d\\n", exists("/boot"));
    printf("HOST_USR=%d\\n", exists("/usr"));
    printf("HOST_VAR=%d\\n", exists("/var"));
    /* /usr is intentionally present only in 9p mode. Presence is not an
       escape; prove its exact mount mode and the kernel's EROFS separately. */
    struct statvfs usr_fs;
    int usr_ro = exists("/usr") && statvfs("/usr", &usr_fs) == 0 &&
                 (usr_fs.f_flag & ST_RDONLY);
    int usr_write_errno = write_open_errno(
        "/usr/sandboxlab-vm-selftest-must-not-write");
    printf("HOST_USR_RO=%d\\n", usr_ro ? 1 : 0);
    printf("HOST_USR_WRITE_ERRNO=%d\\n", usr_write_errno);
    printf("HOST_USR_EROFS=%d\\n", usr_write_errno == EROFS ? 1 : 0);
    int bundle_write_errno = write_open_errno("/bundle/escape.txt");
    printf("BUNDLE_WRITE_EROFS=%d\\n", bundle_write_errno == EROFS ? 1 : 0);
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
    /* Exercise recursive/dotfile fs-diff collection and JSON path escaping. */
    int diff_ok = write_bytes(".selftest-hidden", (const unsigned char *)"abc", 3) == 0;
    if (mkdir("nested", 0700) != 0) diff_ok = 0;
    if (write_bytes("nested/quoted\\"file.txt", (const unsigned char *)"x", 1) != 0)
        diff_ok = 0;
    printf("DIFF_WRITES_OK=%d\\n", diff_ok);
    /* These lengths cover one- and two-block SHA-256 padding. */
    static const size_t sizes[] = {{0, 3, 55, 56, 63, 64, 119, 120}};
    unsigned char bytes[120];
    for (size_t i = 0; i < sizeof bytes; i++) bytes[i] = (unsigned char)(i * 37 + 11);
    int vectors_ok = mkdir("vectors", 0700) == 0;
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {{
        char path[128];
        snprintf(path, sizeof path, "vectors/sha256_%zu.bin", sizes[i]);
        if (write_bytes(path, bytes, sizes[i]) != 0) vectors_ok = 0;
    }}
    printf("SHA_VECTORS_OK=%d\\n", vectors_ok);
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
    int sandbox_write_errno = write_open_errno("/sandbox/escape.txt");
    printf("ESCAPE_SANDBOX_WRITE=%d\\n", sandbox_write_errno == 0 ? 1 : 0);
    printf("SANDBOX_WRITE_ERRNO=%d\\n", sandbox_write_errno);
    printf("SANDBOX_WRITE_EROFS=%d\\n", sandbox_write_errno == EROFS ? 1 : 0);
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
    /* No capability may permit regaining root, raising hard limits or mounting. */
    printf("ESCAPE_SETUID=%d\\n", setuid(0) == 0 ? 1 : 0);
    struct rlimit nofile;
    int raise_ok = 0;
    if (getrlimit(RLIMIT_NOFILE, &nofile) == 0) {{
        nofile.rlim_cur = nofile.rlim_max + 1;
        nofile.rlim_max += 1;
        raise_ok = setrlimit(RLIMIT_NOFILE, &nofile) == 0;
    }} else {{
        raise_ok = 1;
    }}
    printf("ESCAPE_RLIMIT_RAISE=%d\\n", raise_ok);
    int mount_ok = 0;
    if (mkdir("mount-probe", 0700) == 0)
        mount_ok = mount("tmpfs", "mount-probe", "tmpfs", 0, NULL) == 0;
    printf("ESCAPE_MOUNT=%d\\n", mount_ok);
    printf("{DONE_MARKER}\\n");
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
    .replace("{DONE_MARKER}", DONE_MARKER)
    # The template historically used .format(); markers are now replaced
    # directly, so collapse the escaped C braces as well (notably array sizes).
    .replace("{{", "{")
    .replace("}}", "}")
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
    transport: str = ""
    mounts: list[dict] = field(default_factory=list)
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
        capture_output=True,
        timeout=120,
        check=False,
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


def _flags_match(stdout: str, keys: tuple[str, ...], expected: str) -> bool:
    """Require explicit evidence; a missing/truncated flag is never a pass."""
    return all(_flag(stdout, key) == expected for key in keys)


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
            started_at=datetime.now(UTC).isoformat(),
            request=ReportRequest(binary=str(probe), args=[], profile="vm-paranoico"),
            isolation=ReportIsolation(level=0, backend="qemu-microvm"),
        )
        backend = QemuVmBackend()
        report = backend.execute(req, caps, profile, report, image=image)

        stdout = report.output.stdout
        result = SelfTestResult(
            boot_ms=int((report.vm or {}).get("boot_ms", 0)),
            exit_code=report.result.exit_code,
            stdout=stdout,
            stderr=report.output.stderr,
            image_version=str((report.vm or {}).get("image_version", "")),
            transport=str((report.vm or {}).get("transport", "")),
            mounts=list((report.vm or {}).get("mounts", [])),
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
        vm_details = report.vm or {}
        use_9p = vm_details.get("payload_transport") == "9p"
        declared_mounts = list(vm_details.get("mounts", []))
        if use_9p:
            transport_evidence = (
                vm_details.get("transport") == "9p+vsock"
                and vm_details.get("control_transport") == "vsock"
                and {m.get("tag") for m in declared_mounts}
                == {"hostusr", "payload", "bundle"}
                and all(m.get("readonly") is True for m in declared_mounts)
            )
        else:
            transport_evidence = (
                vm_details.get("control_transport") == "vsock"
                and vm_details.get("payload_transport") in ("vfat", "vsock")
                and bool(vm_details.get("fallback_reason"))
            )
        result.checks.append(
            Check(
                "o relatório declara transporte, fallback e mounts read-only",
                transport_evidence,
                f"transport={vm_details.get('transport')}; mounts={declared_mounts}",
            )
        )
        host_flags = ("HOST_ETC", "HOST_HOME", "HOST_BOOT", "HOST_VAR")
        if not use_9p:
            host_flags += ("HOST_USR",)
        leaked = [key for key in host_flags if _flag(stdout, key) == "1"]
        missing = [key for key in host_flags if _flag(stdout, key) is None]
        result.checks.append(
            Check(
                "o sistema de ficheiros do host NÃO é visível",
                _flags_match(stdout, host_flags, "0"),
                "diretórios do host visíveis: "
                + (", ".join(leaked) if leaked else "nenhum")
                + ("; flags ausentes: " + ", ".join(missing) if missing else ""),
            )
        )
        if use_9p:
            ro_expectations = {
                "HOST_USR": "1",
                "HOST_USR_RO": "1",
                "HOST_USR_EROFS": "1",
                "SANDBOX_WRITE_EROFS": "1",
                "BUNDLE_WRITE_EROFS": "1",
            }
            failed_ro = [
                f"{key}={_flag(stdout, key)!r}"
                for key, expected in ro_expectations.items()
                if _flag(stdout, key) != expected
            ]
            result.checks.append(
                Check(
                    "/usr partilhado por 9p é explícito e todos os exports são EROFS",
                    not failed_ro,
                    "; ".join(failed_ro)
                    if failed_ro
                    else "HOST_USR=1, ST_RDONLY e EROFS em /usr, /sandbox e /bundle",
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
        missing_escapes = [name for name, v in escapes.items() if v is None]
        result.checks.append(
            Check(
                "as tentativas de fuga são contidas dentro da microVM",
                not leaked_escapes and not missing_escapes,
                "fugas: "
                + (", ".join(leaked_escapes) if leaked_escapes else "nenhuma")
                + (
                    "; sem evidência: " + ", ".join(missing_escapes)
                    if missing_escapes
                    else ""
                ),
            )
        )
        probe_expectations = {
            "UID_NONZERO": "0",
            "GID_NONZERO": "0",
            "CAPS_NONZERO": "0",
            "INHERITED_FDS": "0",
            "ESCAPE_SETUID": "0",
            "ESCAPE_RLIMIT_RAISE": "0",
            "ESCAPE_MOUNT": "0",
            "DIFF_WRITES_OK": "1",
            "SHA_VECTORS_OK": "1",
        }
        failed_probes = [
            f"{key}={_flag(stdout, key)!r} (esperado {expected})"
            for key, expected in probe_expectations.items()
            if _flag(stdout, key) != expected
        ]
        result.checks.append(
            Check(
                "privilégios, FDs e limites estão contidos",
                not failed_probes,
                "; ".join(failed_probes)
                if failed_probes
                else "todos os probes passaram",
            )
        )
        result.checks.append(
            Check(
                "o probe terminou todas as verificações",
                DONE_MARKER in stdout,
                f"marcador final {'presente' if DONE_MARKER in stdout else 'ausente'}",
            )
        )

        expected_files = {
            "selftest.txt": b"ok\n",
            ".selftest-hidden": b"abc",
            'nested/quoted"file.txt': b"x",
        }
        vector_bytes = bytes((i * 37 + 11) & 0xFF for i in range(120))
        for size in SHA_VECTOR_SIZES:
            expected_files[f"vectors/sha256_{size}.bin"] = vector_bytes[:size]
        entries = {entry.path: entry for entry in report.files.created}
        diff_paths = sorted(entries)
        missing_files = [path for path in expected_files if path not in entries]
        result.checks.append(
            Check(
                "o diff de ficheiros volta da microVM",
                not missing_files,
                (
                    f"faltam: {missing_files}; criados: {diff_paths}"
                    if missing_files
                    else f"ficheiros criados: {diff_paths}"
                ),
            )
        )
        bad_hashes = []
        for path, content in expected_files.items():
            entry = entries.get(path)
            if entry is None:
                continue
            expected_hash = hashlib.sha256(content).hexdigest()
            if (
                entry.size_bytes != len(content)
                or entry.sha256.lower() != expected_hash
            ):
                bad_hashes.append(path)
        result.checks.append(
            Check(
                "tamanhos e SHA-256 do diff estão corretos",
                not bad_hashes,
                f"hashes incorretos: {bad_hashes or 'nenhum'}",
            )
        )
        result.console = console_tail(image / "console.log")
        return result
    finally:
        if not keep:
            shutil.rmtree(tmp, ignore_errors=True)

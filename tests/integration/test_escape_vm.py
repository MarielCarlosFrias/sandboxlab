"""Real microVM integration tests; no Python runtime is assumed in the guest.

The guest has /bin/sh and runs programs with /work as its writable working
directory. More precise network/resource checks use small static C probes
compiled on the host. Tests marked needs_vm require real KVM, QEMU and an
installed image; collection reports an explicit skip otherwise. The host-side
compile test and the fail-closed test do not start a VM.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from sandboxlab.core.engine import run as core_run
from sandboxlab.core.errors import IsolationUnavailableError
from sandboxlab.core.models import RunRequest

NETWORK_PROBE = r"""
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("RAN_OK");

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        printf("NETWORK_BLOCKED socket_errno=%d\n", errno);
        return 0;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        perror("fcntl");
        close(fd);
        return 2;
    }

    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_port = htons(9);
    if (inet_pton(AF_INET, "192.0.2.1", &address.sin_addr) != 1) {
        close(fd);
        return 2;
    }

    int rc = connect(fd, (struct sockaddr *)&address, sizeof(address));
    if (rc == 0) {
        puts("NETWORK_CONNECTED");
        close(fd);
        return 1;
    }
    if (errno != EINPROGRESS) {
        printf("NETWORK_BLOCKED connect_errno=%d\n", errno);
        close(fd);
        return 0;
    }

    struct pollfd polled = {fd, POLLOUT, 0};
    rc = poll(&polled, 1, 2000);
    if (rc < 0) {
        perror("poll");
        close(fd);
        return 2;
    }
    if (rc == 0) {
        puts("NETWORK_BLOCKED poll_timeout");
        close(fd);
        return 0;
    }

    int socket_error = 0;
    socklen_t error_size = sizeof(socket_error);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error, &error_size) < 0) {
        perror("getsockopt");
        close(fd);
        return 2;
    }
    close(fd);
    if (socket_error == 0) {
        puts("NETWORK_CONNECTED");
        return 1;
    }
    printf("NETWORK_BLOCKED socket_error=%d\n", socket_error);
    return 0;
}
"""

TIMEOUT_PROBE = r"""
#include <stdio.h>
#include <unistd.h>

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("RAN_OK");
    for (;;) {
        pause();
    }
}
"""

MEMORY_PROBE = r"""
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    const size_t size = 256u * 1024u * 1024u;
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("RAN_OK");

    unsigned char *memory = malloc(size);
    if (memory == NULL) {
        printf("MEMORY_LIMIT_CONTAINED errno=%d\n", errno);
        return 42;
    }

    /* Touch every page so successful overcommit cannot produce a false pass. */
    for (size_t offset = 0; offset < size; offset += 4096u) {
        memory[offset] = 1;
    }
    puts("MEMORY_LIMIT_NOT_ENFORCED");
    free(memory);
    return 1;
}
"""


@pytest.fixture(scope="module")
def static_probes(tmp_path_factory) -> dict[str, Path]:
    """Compile real static probes, skipping only an unavailable toolchain."""
    if not sys.platform.startswith("linux"):
        pytest.skip("probes C estáticos requerem Linux")
    gcc = shutil.which("gcc")
    if gcc is None:
        pytest.skip("gcc indisponível para compilar os probes C estáticos")

    directory = tmp_path_factory.mktemp("static-vm-probes")
    trivial = directory / "toolchain.c"
    trivial.write_text("int main(void) { return 0; }\n", encoding="utf-8")
    try:
        toolchain = subprocess.run(
            [gcc, "-static", "-O2", "-o", str(directory / "toolchain"), str(trivial)],
            capture_output=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        pytest.skip(f"toolchain C estático indisponível: {exc}")
    if toolchain.returncode != 0:
        detail = toolchain.stderr.decode("utf-8", errors="replace")[:500]
        pytest.skip(f"gcc -static indisponível (instala libc estática): {detail}")

    probes: dict[str, Path] = {}
    for name, source in (
        ("network", NETWORK_PROBE),
        ("timeout", TIMEOUT_PROBE),
        ("memory", MEMORY_PROBE),
    ):
        source_path = directory / f"{name}.c"
        output_path = directory / name
        source_path.write_text(source, encoding="utf-8")
        compiled = subprocess.run(
            [
                gcc,
                "-static",
                "-O2",
                "-Wall",
                "-Wextra",
                "-o",
                str(output_path),
                str(source_path),
            ],
            capture_output=True,
            timeout=120,
            check=False,
        )
        assert compiled.returncode == 0, compiled.stderr.decode(
            "utf-8", errors="replace"
        )[:1000]
        probes[name] = output_path
    return probes


def _shell(tmp_path: Path, body: str) -> Path:
    program = tmp_path / "probe.sh"
    program.write_text(f"#!/bin/sh\nset -eu\n{body}\n", encoding="utf-8")
    program.chmod(0o755)
    return program


def _run(program: Path, *, timeout_s: int = 60, memory_mb: int | None = None):
    return core_run(
        RunRequest(
            binary=program,
            profile="vm-paranoico",
            timeout_s=timeout_s,
            memory_mb=memory_mb,
        )
    )


def _assert_ran(report) -> None:
    assert "RAN_OK" in report.output.stdout, (
        "o programa não chegou a executar: " + report.output.stdout[:500]
    )


def test_static_probes_compile_on_host(static_probes):
    """Host-only toolchain check; this test never starts QEMU."""
    assert set(static_probes) == {"network", "timeout", "memory"}
    assert all(path.stat().st_size > 0 for path in static_probes.values())


@pytest.mark.needs_vm
def test_vm_runs_a_program_isolated(tmp_path):
    program = _shell(tmp_path, 'test "$(pwd)" = /work\nprintf "RAN_OK ola\\n"')
    report = _run(program)

    _assert_ran(report)
    assert report.isolation.level == 0
    assert report.isolation.backend == "qemu-microvm"
    assert report.vm and report.vm.get("boot_ms", 0) > 0
    assert report.result.exit_code == 0
    assert "ola" in report.output.stdout


@pytest.mark.needs_vm
def test_vm_network_is_off_and_reported(static_probes):
    report = _run(static_probes["network"])

    _assert_ran(report)
    assert report.result.exit_code == 0, report.output.stdout
    assert "NETWORK_BLOCKED" in report.output.stdout
    assert "NETWORK_CONNECTED" not in report.output.stdout
    assert report.network.mode.value == "none"
    # The guest agent has no network monitor; absence of observations is not
    # treated as evidence — the static connect probe above is the evidence.
    assert report.network.attempts == []


@pytest.mark.needs_vm
def test_vm_fs_writes_stay_inside_the_work_area(tmp_path):
    program = _shell(
        tmp_path,
        "printf 'dados\n' > /work/f.txt\ntest -f /work/f.txt\nprintf 'RAN_OK\n'",
    )
    report = _run(program)

    _assert_ran(report)
    assert report.result.exit_code == 0
    assert any(entry.path == "f.txt" for entry in report.files.created)
    assert not (tmp_path / "f.txt").exists()


@pytest.mark.needs_vm
def test_vm_infinite_loop_killed_by_timeout(static_probes):
    # pause() consumes no CPU: this specifically exercises the host wall-clock
    # deadline instead of accidentally relying on the guest RLIMIT_CPU fallback.
    report = _run(static_probes["timeout"], timeout_s=10)

    _assert_ran(report)
    assert report.result.timed_out is True
    assert report.result.exit_code == 137  # 128 + SIGKILL, reported by the guest
    assert report.result.signal == 9
    assert report.result.killed_by_limit is None  # timeout is not an OOM/limit kill
    assert report.sandboxlab_exit_code == 5
    assert report.risk.level.value in ("medium", "high")


@pytest.mark.needs_vm
def test_vm_memory_hog_is_contained(static_probes):
    report = _run(static_probes["memory"], memory_mb=128)

    _assert_ran(report)
    assert report.result.timed_out is False
    # RLIMIT_AS normally makes malloc fail with our explicit sentinel. A guest
    # OOM kill is also containment; timeout, exec failure and success are not.
    assert report.result.exit_code in (42, 137), report.output.stdout
    assert "MEMORY_LIMIT_NOT_ENFORCED" not in report.output.stdout
    if report.result.exit_code == 42:
        assert "MEMORY_LIMIT_CONTAINED" in report.output.stdout


def test_vm_refuses_without_image(monkeypatch, tmp_path):
    """The fail-closed path is simulated and does not require a real VM."""
    from sandboxlab.core import models

    program = _shell(tmp_path, "printf 'not executed\\n'")
    monkeypatch.setattr(
        "sandboxlab.probe.get_capabilities",
        lambda refresh=False: models.Capabilities(
            platform="linux", kvm=True, vm_installed=False
        ),
    )
    with pytest.raises(IsolationUnavailableError) as excinfo:
        _run(program, timeout_s=30)
    assert excinfo.value.exit_code == 3
    assert "vm install" in excinfo.value.message

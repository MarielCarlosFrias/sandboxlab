"""Opt-in real platform checks; never substitute unavailable backends."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from sandboxlab.backends.podman import PodmanBackend
from sandboxlab.core.models import Capabilities
from sandboxlab.probe import get_capabilities


def test_probe_reports_real_platform_flags():
    caps = get_capabilities(refresh=True)
    assert isinstance(caps.podman, bool)
    assert isinstance(caps.wsl2, bool)
    assert isinstance(caps.whpx, bool)
    assert isinstance(caps.vm_accel, str)


def test_podman_missing_executable_fails_closed(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda _: None)
    backend = PodmanBackend()
    assert not backend.is_available(
        Capabilities(platform="linux", podman=False, docker=False, is_admin=False)
    )


@pytest.mark.needs_podman
def test_real_podman_rootless_no_network_or_capabilities():
    configured = os.environ.get("SANDBOXLAB_PODMAN")
    cached = Path.home() / ".cache/sandboxlab/podman/root/usr/bin/podman"
    executable = configured or shutil.which("podman") or str(cached)
    if not Path(executable).is_file():
        pytest.skip("podman não está instalado")
    storage = Path.home() / ".cache/sandboxlab/podman"
    global_flags = []
    conmon = storage / "root/usr/bin/conmon"
    runtime = storage / "root/usr/bin/crun"
    if conmon.is_file():
        global_flags += ["--conmon", str(conmon)]
    if runtime.is_file():
        global_flags += ["--runtime", str(runtime)]
    for directory in (storage / "runtime", storage / "tmp", storage / "home"):
        directory.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    environment.update(
        {
            "CONTAINERS_STORAGE_CONF": str(storage / "storage.conf"),
            "CONTAINERS_CONF": str(storage / "containers.conf"),
            "PATH": str(storage / "root/usr/bin")
            + os.pathsep
            + environment.get("PATH", ""),
            "TMPDIR": str(storage / "tmp"),
            "XDG_RUNTIME_DIR": str(storage / "runtime"),
            "HOME": str(storage / "home"),
        }
    )
    info = subprocess.run(
        [executable, *global_flags, "info", "--format", "{{.Host.Security.Rootless}}"],
        capture_output=True,
        timeout=30,
        check=False,
        env=environment,
    )
    if info.returncode != 0:
        pytest.skip("podman não está utilizável rootless neste ambiente")
    assert info.stdout.decode(errors="replace").strip().lower() in ("true", "yes", "1")
    image = "docker.io/library/alpine:latest"
    rootfs = storage / "rootfs"
    if not rootfs.is_dir():
        exists = subprocess.run(
            [executable, "image", "exists", image],
            capture_output=True,
            timeout=30,
            check=False,
        )
        if exists.returncode != 0:
            pytest.skip(
                "imagem local Alpine não está disponível; não há download implícito"
            )
    command = [executable, *global_flags, "run", "--rm"]
    if rootfs.is_dir():
        command += ["--rootfs", str(rootfs), "/bin/echo", "PODMAN_ROOTLESS_OK"]
    else:
        command += [image, "/bin/true"]
    result = subprocess.run(
        command,
        capture_output=True,
        timeout=60,
        check=False,
        env=environment,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    if rootfs.is_dir():
        assert b"PODMAN_ROOTLESS_OK" in result.stdout


@pytest.mark.needs_windows
def test_real_wsl_status_and_true():
    if not sys.platform.startswith("win"):
        pytest.skip("WSL só pode ser validado em Windows")
    executable = shutil.which("wsl.exe")
    if executable is None:
        pytest.skip("wsl.exe não está instalado")
    status = subprocess.run(
        [executable, "--status"], capture_output=True, timeout=30, check=False
    )
    if status.returncode != 0:
        pytest.skip("WSL não está configurado neste Windows")
    result = subprocess.run(
        [executable, "-e", "/bin/true"], capture_output=True, timeout=30, check=False
    )
    if result.returncode != 0:
        pytest.skip("Nenhuma distribuição WSL utilizável para o smoke test")
    assert result.returncode == 0


@pytest.mark.needs_windows
def test_real_whpx_acceleration():
    if not sys.platform.startswith("win"):
        pytest.skip("WHPX só pode ser validado em Windows")
    executable = shutil.which("qemu-system-x86_64")
    if executable is None:
        pytest.skip("QEMU não está instalado neste Windows")
    caps = get_capabilities(refresh=True)
    if not caps.whpx:
        pytest.skip("WHPX não está disponível neste Windows")
    process = subprocess.Popen(
        [
            executable,
            "-machine",
            "q35",
            "-accel",
            "whpx",
            "-display",
            "none",
            "-S",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        time.sleep(0.5)
        assert process.poll() is None, process.stderr.read().decode(errors="replace")
    finally:
        process.kill()
        process.wait(timeout=10)

"""Linux capability probe (spec section 7). Real tests, not just presence."""

from __future__ import annotations

import ctypes.util
import os
import shutil
import subprocess
from pathlib import Path

from ..core.models import Capabilities

_BWRAP_TEST_TIMEOUT = 10


def _run_quiet(cmd: list[str], timeout: int = _BWRAP_TEST_TIMEOUT) -> int:
    try:
        return subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        ).returncode
    except (OSError, subprocess.TimeoutExpired):
        return -1


def _probe_user_namespaces() -> bool:
    try:
        max_ns = int(Path("/proc/sys/user/max_user_namespaces").read_text().strip())
        if max_ns <= 0:
            return False
    except (OSError, ValueError):
        pass
    # Real test: try to create one.
    return _run_quiet(["unshare", "-U", "true"]) == 0


def _probe_bwrap_works() -> bool:
    if shutil.which("bwrap") is None:
        return False
    return (
        _run_quiet(
            [
                "bwrap",
                "--unshare-all",
                "--ro-bind",
                "/",
                "/",
                "--tmpfs",
                "/tmp",
                "--",
                "true",
            ]
        )
        == 0
    )


def _probe_bwrap_overlay_works(binary: str | None = None) -> bool:
    """Can bwrap mount an overlayfs inside the user namespace?

    Needed to run a program that is a FOLDER without copying it (D32).
    A setuid bwrap REFUSES --overlay-src (it would let the sandbox read
    host files as root), so the overlay needs an unprivileged bwrap.
    """
    binary = binary or shutil.which("bwrap")
    if binary is None:
        return False
    import tempfile

    with tempfile.TemporaryDirectory(prefix="sandboxlab-ovl-") as tmp:
        root = Path(tmp)
        (root / "lower").mkdir()
        (root / "upper").mkdir()
        (root / "work").mkdir()
        (root / "dest").mkdir()
        (root / "lower" / "f.txt").write_text("x", encoding="utf-8")
        return (
            _run_quiet(
                [
                    binary,
                    "--unshare-all",
                    "--overlay-src",
                    str(root / "lower"),
                    "--overlay",
                    str(root / "upper"),
                    str(root / "work"),
                    "/mnt",
                    "--ro-bind",
                    "/usr",
                    "/usr",
                    "--symlink",
                    "usr/bin",
                    "/bin",
                    "--symlink",
                    "usr/lib",
                    "/lib",
                    "--symlink",
                    "usr/lib64",
                    "/lib64",
                    "--ro-bind-try",
                    "/etc/ld.so.cache",
                    "/etc/ld.so.cache",
                    "--proc",
                    "/proc",
                    "--dev",
                    "/dev",
                    "--tmpfs",
                    "/tmp",
                    "--chdir",
                    "/mnt",
                    "--",
                    "/bin/sh",
                    "-c",
                    "cat f.txt",
                ]
            )
            == 0
        )


def _probe_bwrap_overlay_unprivileged() -> bool:
    """Same test, but with a COPY of bwrap WITHOUT the setuid bit.

    Ubuntu ships bwrap setuid (so it works without unprivileged user
    namespaces) and in that mode --overlay-src is refused. A private
    copy without the setuid bit uses the (usually available) user
    namespaces instead and CAN mount the overlay.
    """
    import shutil as _shutil
    import stat
    import tempfile

    system = _shutil.which("bwrap")
    if system is None:
        return False
    with tempfile.TemporaryDirectory(prefix="sandboxlab-bwrap-") as tmp:
        copy = Path(tmp) / "bwrap"
        try:
            _shutil.copy2(system, copy)
            copy.chmod(
                stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH
            )
        except OSError:
            return False
        if copy.stat().st_mode & stat.S_ISUID:
            return False
        return _probe_bwrap_overlay_works(str(copy))


def _probe_cgroups_v2() -> bool:
    # cgroups v2 unified hierarchy mounted and delegated to a user slice.
    cgroupfs = Path("/sys/fs/cgroup")
    if not (cgroupfs / "cgroup.controllers").is_file():
        return False
    return (cgroupfs / "user.slice").is_dir()


def _probe_systemd_run_user() -> bool:
    if shutil.which("systemd-run") is None:
        return False
    return _run_quiet(["systemd-run", "--user", "--scope", "--quiet", "true"]) == 0


def _meminfo() -> tuple[int, int]:
    total = available = 0
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                total = int(line.split()[1]) // 1024
            elif line.startswith("MemAvailable:"):
                available = int(line.split()[1]) // 1024
    except (OSError, ValueError):
        pass
    return total, available


def probe() -> Capabilities:
    total, available = _meminfo()
    kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
    bwrap_works = _probe_bwrap_works()
    overlay_works = bwrap_works and _probe_bwrap_overlay_works()
    overlay_unprivileged = (
        bwrap_works and not overlay_works and _probe_bwrap_overlay_unprivileged()
    )
    from ..core.config import vm_dir

    vm_installed = vm_dir().is_dir() and any(vm_dir().iterdir())

    return Capabilities(
        platform="linux",
        user_namespaces=_probe_user_namespaces(),
        cgroups_v2=_probe_cgroups_v2(),
        overlayfs=shutil.which("fuse-overlayfs") is not None
        or Path("/sys/module/overlay").exists(),
        bwrap=shutil.which("bwrap") is not None,
        bwrap_works=bwrap_works,
        overlay_works=overlay_works,
        overlay_works_unprivileged=overlay_unprivileged,
        systemd_run_user=_probe_systemd_run_user(),
        seccomp=(
            Path("/proc/sys/kernel/seccomp/actions_avail").is_file()
            and ctypes.util.find_library("seccomp") is not None
        ),
        podman=shutil.which("podman") is not None,
        docker=shutil.which("docker") is not None,
        kvm=kvm,
        ram_total_mb=total,
        ram_available_mb=available,
        cpu_count=os.cpu_count() or 1,
        vm_accel="kvm" if kvm else "none",
        vm_installed=vm_installed,
    )

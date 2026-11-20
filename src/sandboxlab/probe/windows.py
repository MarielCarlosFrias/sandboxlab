"""Windows capability probe (spec sections 7, 8.2).

Runs only on Windows; imported lazily by probe/__init__.py.
"""

from __future__ import annotations

import ctypes
import os
import platform
import shutil
import subprocess

from ..core.models import Capabilities


def _run_quiet(cmd: list[str], timeout: int = 15) -> int:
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


def _wsl2_available() -> bool:
    if shutil.which("wsl.exe") is None:
        return False
    return _run_quiet(["wsl.exe", "--status"]) == 0


def _windows_sandbox_available() -> bool:
    # WindowsSandbox.exe exists when the optional feature is enabled.
    sysroot = os.environ.get("SystemRoot", r"C:\Windows")
    return os.path.isfile(os.path.join(sysroot, "System32", "WindowsSandbox.exe"))


def _whpx_available() -> bool:
    # VM Platform feature = WHPX.
    out = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            (
                "(Get-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform)"
                ".State"
            ),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return out.returncode == 0 and "Enabled" in out.stdout


def _edition() -> str:
    try:
        return platform.win32_edition() or "unknown"
    except AttributeError:
        return "unknown"


def _ram_mb() -> tuple[int, int]:
    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong),
            ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    stat = MEMORYSTATUSEX()
    stat.dwLength = ctypes.sizeof(stat)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))
    return stat.ullTotalPhys // (1024 * 1024), stat.ullAvailPhys // (1024 * 1024)


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError, TypeError, ValueError):
        return False


def probe() -> Capabilities:
    total, available = _ram_mb()
    whpx = _whpx_available()
    from ..core.config import vm_dir

    vm_installed = vm_dir().is_dir() and any(vm_dir().iterdir())

    return Capabilities(
        platform="win32",
        wsl2=_wsl2_available(),
        windows_sandbox=_windows_sandbox_available(),
        whpx=whpx,
        is_admin=_is_admin(),
        windows_edition=_edition(),
        podman=shutil.which("podman") is not None,
        ram_total_mb=total,
        ram_available_mb=available,
        cpu_count=os.cpu_count() or 1,
        vm_accel="whpx" if whpx else "none",
        vm_installed=vm_installed,
    )

"""Operational tests for the static seccomp launcher."""

from __future__ import annotations

import ctypes.util
import subprocess
import sys
from pathlib import Path

import pytest

from sandboxlab.monitor import seccomp_launch


def test_import_does_not_load_libseccomp():
    """Importing the launcher on a host without libseccomp must not fail.

    CI imports all test modules during collection, including on Windows.
    Loading the library was moved to apply_filter() time.
    """
    import ctypes
    import importlib.util

    original = ctypes.CDLL

    def fake_cdll(name, *args, **kwargs):
        if "libseccomp" in str(name):
            raise FileNotFoundError(name)
        return original(name, *args, **kwargs)

    ctypes.CDLL = fake_cdll
    try:
        path = Path(seccomp_launch.__file__)
        spec = importlib.util.spec_from_file_location("seccomp_launch_nolib", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        assert hasattr(module, "apply_filter")
    finally:
        ctypes.CDLL = original


pytestmark = pytest.mark.skipif(
    ctypes.util.find_library("seccomp") is None,
    reason="libseccomp indisponível",
)


def test_filter_blocks_dangerous_calls_and_preserves_normal_io(tmp_path):
    payload = r"""
import ctypes
import errno
import os
from pathlib import Path
libc = ctypes.CDLL(None, use_errno=True)
assert libc.unshare(0x10000000) == -1
assert ctypes.get_errno() == errno.EPERM
assert libc.mount(b"none", b"/tmp", b"tmpfs", 0, None) == -1
assert ctypes.get_errno() == errno.EPERM
status = Path("/proc/self/status").read_text()
assert "NoNewPrivs:\t1" in status
assert "Seccomp:\t2" in status
path = Path("normal-io.txt")
path.write_text("ok")
assert path.read_text() == "ok"
print("SECCOMP_LAUNCH_OK")
"""
    program = tmp_path / "payload.py"
    program.write_text(payload, encoding="utf-8")
    completed = subprocess.run(
        [
            sys.executable,
            str(Path(seccomp_launch.__file__)),
            "--",
            sys.executable,
            str(program),
        ],
        cwd=tmp_path,
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr.decode()
    assert b"SECCOMP_LAUNCH_OK" in completed.stdout
    assert (tmp_path / "normal-io.txt").read_text() == "ok"


def test_launcher_requires_command_separator():
    completed = subprocess.run(
        [sys.executable, str(Path(seccomp_launch.__file__))],
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert completed.returncode == 126
    assert b"COMANDO" in completed.stderr

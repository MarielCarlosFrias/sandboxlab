"""Real minisign acceptance; skipped explicitly when the executable is absent."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from sandboxlab.core.errors import IsolationUnavailableError
from sandboxlab.vm import build
from sandboxlab.vm.signing import (
    SigningError,
    minisign_executable,
    sign_image,
    verify_file,
    verify_image,
)

pytestmark = pytest.mark.needs_minisign


def test_real_minisign_sign_verify_and_tamper_rejection(tmp_path, monkeypatch):
    executable = Path(
        os.environ.get(
            "SANDBOXLAB_MINISIGN",
            str(Path.home() / ".cache/sandboxlab/minisign/root/usr/bin/minisign"),
        )
    )
    if not executable.is_file() or not os.access(executable, os.X_OK):
        pytest.skip("minisign real não está instalado")
    monkeypatch.setenv("SANDBOXLAB_MINISIGN", str(executable))
    assert Path(minisign_executable()) == executable

    secret = tmp_path / "minisign.key"
    public = tmp_path / "minisign.pub"
    generated = subprocess.run(
        [str(executable), "-G", "-W", "-s", str(secret), "-p", str(public)],
        capture_output=True,
        check=False,
    )
    assert generated.returncode == 0, generated.stderr.decode()
    secret.chmod(0o600)

    image = tmp_path / "image"
    image.mkdir()
    (image / "vmlinuz").write_bytes(b"KERNEL")
    (image / "initrd.img").write_bytes(b"INITRD")
    build._write_manifest(image, "real-signing", [], "builtin", "builtin")
    signature = sign_image(image, secret)
    assert signature.stat().st_size > 0
    assert verify_image(image, public)["version"] == "real-signing"

    (image / "vmlinuz").write_bytes(b"TAMPERED")
    with pytest.raises(IsolationUnavailableError):
        verify_image(image, public)

    (image / "vmlinuz").write_bytes(b"KERNEL")
    build._write_manifest(image, "real-signing", [], "builtin", "builtin")
    with pytest.raises(SigningError):
        verify_file(image / "SHA256SUMS", public)

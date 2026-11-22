"""Signature and integrity tests with a deterministic minisign test double."""

from __future__ import annotations

import os

import pytest

from sandboxlab.core.errors import IsolationUnavailableError
from sandboxlab.vm import build
from sandboxlab.vm.signing import (
    MinisignUnavailableError,
    SigningError,
    sign_file,
    sign_image,
    verify_file,
    verify_image,
)


@pytest.fixture
def fake_minisign(tmp_path, monkeypatch):
    tools = tmp_path / "tools"
    tools.mkdir()
    executable = tools / "minisign"
    executable.write_text(
        "#!/usr/bin/env python3\n"
        "import hashlib, sys\n"
        "from pathlib import Path\n"
        "args = sys.argv[1:]\n"
        "source = Path(args[args.index('-m') + 1])\n"
        "digest = hashlib.sha256(source.read_bytes()).hexdigest()\n"
        "if '-S' in args:\n"
        "    out = Path(args[args.index('-x') + 1])\n"
        "    out.write_text(digest + '\\n')\n"
        "    sys.exit(0)\n"
        "if '-V' in args:\n"
        "    sig = Path(args[args.index('-x') + 1])\n"
        "    sys.exit(0 if sig.read_text().strip() == digest else 1)\n"
        "sys.exit(2)\n",
        encoding="utf-8",
    )
    executable.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tools}{os.pathsep}{os.defpath}")
    monkeypatch.setenv("SANDBOXLAB_MINISIGN", str(executable))
    return executable


def test_sign_and_verify_file(fake_minisign, tmp_path):
    artefact = tmp_path / "program"
    artefact.write_bytes(b"payload")
    secret = tmp_path / "secret.key"
    secret.write_text("secret", encoding="utf-8")
    secret.chmod(0o600)
    public = tmp_path / "public.key"
    public.write_text("public", encoding="utf-8")

    signature = sign_file(artefact, secret)
    assert signature.is_file()
    verify_file(artefact, public)

    artefact.write_bytes(b"tampered")
    with pytest.raises(SigningError, match="recusou"):
        verify_file(artefact, public)


def test_sign_image_and_detect_tampering(fake_minisign, tmp_path):
    image = tmp_path / "image"
    image.mkdir()
    (image / "vmlinuz").write_bytes(b"KERNEL")
    (image / "initrd.img").write_bytes(b"INITRD")
    build._write_manifest(image, "test", [], "builtin", "builtin")
    secret = tmp_path / "secret.key"
    secret.write_text("secret", encoding="utf-8")
    secret.chmod(0o600)
    public = tmp_path / "public.key"
    public.write_text("public", encoding="utf-8")

    sign_image(image, secret)
    assert verify_image(image, public)["version"] == "test"

    (image / "vmlinuz").write_bytes(b"CHANGED")
    with pytest.raises(IsolationUnavailableError):
        verify_image(image, public)


def test_secret_key_must_not_be_group_or_world_readable(fake_minisign, tmp_path):
    artefact = tmp_path / "program"
    artefact.write_bytes(b"payload")
    secret = tmp_path / "secret.key"
    secret.write_text("secret", encoding="utf-8")
    secret.chmod(0o644)
    with pytest.raises(SigningError, match="permissões"):
        sign_file(artefact, secret)


def test_missing_minisign_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("SANDBOXLAB_MINISIGN", str(tmp_path / "missing"))
    artefact = tmp_path / "program"
    artefact.write_bytes(b"payload")
    with pytest.raises(MinisignUnavailableError):
        sign_file(artefact, tmp_path / "secret")

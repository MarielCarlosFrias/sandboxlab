"""Remote (HTTPS) image import: URL rules, download caps, pinned-key verify."""

from __future__ import annotations

import hashlib
import http.server
import threading
from pathlib import Path

import pytest

from sandboxlab.core.errors import IsolationUnavailableError
from sandboxlab.vm import build
from sandboxlab.vm.remote import (
    RemoteImportError,
    download_file,
    download_image_bundle,
    validate_remote_url,
)
from sandboxlab.vm.signing import SigningError, sign_image, verify_image


def test_validate_remote_url_enforces_https():
    assert validate_remote_url("https://example.org/img") == "https://example.org/img"
    with pytest.raises(RemoteImportError):
        validate_remote_url("http://example.org/img")
    with pytest.raises(RemoteImportError):
        validate_remote_url("ftp://example.org/img")
    with pytest.raises(RemoteImportError):
        validate_remote_url("https://")
    # loopback http only with the explicit test flag
    with pytest.raises(RemoteImportError):
        validate_remote_url("http://127.0.0.1:8000/img")
    assert validate_remote_url(
        "http://127.0.0.1:8000/img", allow_insecure_loopback=True
    )


def test_download_file_rejects_names_outside_allowlist(tmp_path):
    with pytest.raises(RemoteImportError):
        download_file("https://example.org", "../evil", tmp_path)
    with pytest.raises(RemoteImportError):
        download_file("https://example.org", "SHA256SUMS.minisig.bak", tmp_path)


@pytest.fixture
def fake_minisign(tmp_path, monkeypatch):
    tools = tmp_path / "tools"
    tools.mkdir()
    executable = tools / "minisign"
    lines = [
        "#!/usr/bin/env python3",
        "import hashlib, sys",
        "from pathlib import Path",
        "args = sys.argv[1:]",
        "source = Path(args[args.index('-m') + 1])",
        "digest = hashlib.sha256(source.read_bytes()).hexdigest()",
        "if '-S' in args:",
        "    Path(args[args.index('-x') + 1]).write_text(digest + chr(10))",
        "    sys.exit(0)",
        "if '-V' in args:",
        "    sig = Path(args[args.index('-x') + 1])",
        "    sys.exit(0 if sig.read_text().strip() == digest else 1)",
        "sys.exit(2)",
    ]
    executable.write_text(chr(10).join(lines) + chr(10), encoding="utf-8")
    executable.chmod(0o755)
    monkeypatch.setenv("SANDBOXLAB_MINISIGN", str(executable))
    return executable


def _make_signed_image(root: Path, version: str = "9.9.9") -> Path:
    image = root / "image"
    image.mkdir()
    (image / "vmlinuz").write_bytes(b"KERNEL")
    (image / "initrd.img").write_bytes(b"INITRD")
    build._write_manifest(image, version, [], "builtin", "builtin")
    lines = []
    for name in sorted(build.IMAGE_FILES):
        path = image / name
        lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}")
    (image / "SHA256SUMS").write_text(chr(10).join(lines) + chr(10), encoding="utf-8")
    return image


@pytest.fixture
def served_image(tmp_path, fake_minisign):
    image = _make_signed_image(tmp_path)
    secret = tmp_path / "secret.key"
    secret.write_text("secret", encoding="utf-8")
    secret.chmod(0o600)
    public = tmp_path / "public.key"
    public.write_text("public", encoding="utf-8")
    sign_image(image, secret)
    handler = http.server.SimpleHTTPRequestHandler
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    # serve the parent dir so /image/<file> works
    handler_class = lambda *a, **kw: handler(*a, directory=str(tmp_path), **kw)
    server.RequestHandlerClass = handler_class
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}/image", public
    server.shutdown()
    thread.join(timeout=5)


def test_download_bundle_over_loopback_and_verify(served_image, tmp_path, monkeypatch):
    monkeypatch.setenv("SANDBOXLAB_ALLOW_INSECURE_IMPORT", "1")
    base_url, public = served_image
    dest = tmp_path / "downloaded"
    download_image_bundle(base_url, dest, allow_insecure_loopback=True)
    manifest = verify_image(dest, public)
    assert manifest["version"] == "9.9.9"


def test_tampered_download_fails_verification(served_image, tmp_path, monkeypatch):
    monkeypatch.setenv("SANDBOXLAB_ALLOW_INSECURE_IMPORT", "1")
    base_url, public = served_image
    dest = tmp_path / "downloaded"
    download_image_bundle(base_url, dest, allow_insecure_loopback=True)
    (dest / "vmlinuz").write_bytes(b"TAMPERED")
    with pytest.raises((SigningError, IsolationUnavailableError)):
        verify_image(dest, public)


def test_plain_http_remote_is_refused_even_on_loopback_without_flag(
    served_image, tmp_path
):
    base_url, _public = served_image
    with pytest.raises(RemoteImportError, match="HTTPS"):
        download_image_bundle(base_url, tmp_path / "d", allow_insecure_loopback=False)


def test_cli_install_url_requires_pinned_public_key():
    from typer.testing import CliRunner

    from sandboxlab.cli.vm import vm_app

    result = CliRunner().invoke(vm_app, ["install", "--url", "https://example.org/img"])
    assert result.exit_code != 0
    assert "public-key" in (result.output + str(result.exception))

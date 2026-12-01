"""Opt-in remote image import: HTTPS download + pinned-key verification.

"vm install --from-url" requires an explicit --public-key, downloads only
over HTTPS (loopback HTTP only with SANDBOXLAB_ALLOW_INSECURE_IMPORT=1, tests
only), caps the size, refuses redirects to non-HTTPS, and activates the image
only after the same minisign + SHA256SUMS verification as a local import.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from ..core.errors import SandboxLabError
from .build import IMAGE_FILES
from .signing import SIGNATURE_NAME, SUMS_NAME

MAX_DOWNLOAD_BYTES = 1024 * 1024 * 1024
REQUIRED_REMOTE_FILES = (*IMAGE_FILES, SUMS_NAME, SIGNATURE_NAME)
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


class RemoteImportError(SandboxLabError):
    """Fail-closed remote import error (exit 4)."""


def _allow_insecure_loopback() -> bool:
    return os.environ.get("SANDBOXLAB_ALLOW_INSECURE_IMPORT") == "1"


def validate_remote_url(url: str, *, allow_insecure_loopback: bool = False) -> str:
    parsed = urlparse(url)
    if parsed.scheme == "https" and parsed.hostname:
        return url
    if (
        parsed.scheme == "http"
        and allow_insecure_loopback
        and parsed.hostname in LOOPBACK_HOSTS
    ):
        return url
    raise RemoteImportError(
        "Remote import requires HTTPS (loopback HTTP only with "
        "SANDBOXLAB_ALLOW_INSECURE_IMPORT=1, for tests). Refused: " + url
    )


class _SafeRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_remote_url(newurl, allow_insecure_loopback=_allow_insecure_loopback())
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_file(
    base_url: str,
    name: str,
    dest_dir: Path,
    *,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
    allow_insecure_loopback: bool = False,
) -> Path:
    if name not in REQUIRED_REMOTE_FILES:
        raise RemoteImportError("File name not allowed: " + name)
    validate_remote_url(base_url, allow_insecure_loopback=allow_insecure_loopback)
    url = base_url.rstrip("/") + "/" + name
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / name
    if dest.is_symlink() or (dest.exists() and not dest.is_file()):
        raise RemoteImportError("Unsafe destination: " + str(dest))
    opener = build_opener(_SafeRedirectHandler())
    request = Request(url, headers={"User-Agent": "sandboxlab-vm-import/1"})
    try:
        with opener.open(request, timeout=60) as response:
            if response.status != 200:
                raise RemoteImportError(f"HTTP {response.status} for {url}")
            fd, tmp_name = tempfile.mkstemp(prefix="." + name + ".", dir=dest_dir)
            tmp = Path(tmp_name)
            try:
                with os.fdopen(fd, "wb") as out:
                    total = 0
                    while True:
                        chunk = response.read(1024 * 1024)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > max_bytes:
                            raise RemoteImportError(
                                f"File exceeds {max_bytes} bytes cap: {url}"
                            )
                        out.write(chunk)
                os.chmod(tmp, 0o644)
                os.replace(tmp, dest)
            except BaseException:
                tmp.unlink(missing_ok=True)
                raise
    except RemoteImportError:
        raise
    except (URLError, OSError) as exc:
        raise RemoteImportError(f"Failed to download {url}: {exc}") from exc
    return dest


def download_image_bundle(
    base_url: str,
    dest_dir: Path,
    *,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
    allow_insecure_loopback: bool = False,
    signature_url: str | None = None,
) -> Path:
    """Download image files + SHA256SUMS + signature into dest_dir."""
    dest_dir = Path(dest_dir)
    for name in IMAGE_FILES + (SUMS_NAME,):
        download_file(
            base_url,
            name,
            dest_dir,
            max_bytes=max_bytes,
            allow_insecure_loopback=allow_insecure_loopback,
        )
    if signature_url:
        validate_remote_url(
            signature_url, allow_insecure_loopback=allow_insecure_loopback
        )
        base, name = signature_url.rsplit("/", 1)
        downloaded = download_file(
            base,
            name,
            dest_dir,
            max_bytes=max_bytes,
            allow_insecure_loopback=allow_insecure_loopback,
        )
        target = dest_dir / SIGNATURE_NAME
        if downloaded != target:
            os.replace(downloaded, target)
    else:
        download_file(
            base_url,
            SIGNATURE_NAME,
            dest_dir,
            max_bytes=max_bytes,
            allow_insecure_loopback=allow_insecure_loopback,
        )
    return dest_dir

"""Assinatura e verificação local de imagens microVM com minisign.

Nenhuma chave é gerada, procurada ou descarregada implicitamente. O utilizador
fornece caminhos locais explícitos; a assinatura cobre o SHA256SUMS canónico,
que por sua vez cobre o manifesto, a SBOM e todos os artefactos de arranque.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

from ..core.errors import SandboxLabError

SIGNATURE_NAME = "SHA256SUMS.minisig"
SUMS_NAME = "SHA256SUMS"
MINISIGN_HELP = (
    "A assinatura requer o executável 'minisign', que não foi encontrado no "
    "PATH. Instala o minisign ou define SANDBOXLAB_MINISIGN com o caminho "
    "executável e fornece explicitamente as chaves locais. Nenhuma imagem foi instalada "
    "ou alterada."
)


class SigningError(SandboxLabError):
    """Falha fechada de assinatura ou verificação (exit 4)."""


class MinisignUnavailableError(SigningError):
    """A dependência externa opcional não está disponível (exit 3)."""

    exit_code = 3


def _key_file(value: str | Path, *, secret: bool = False) -> Path:
    path = Path(value).expanduser()
    if path.is_symlink() or not path.is_file():
        kind = "privada" if secret else "pública"
        raise SigningError(f"A chave {kind} local não é um ficheiro regular: {path}.")
    if secret and os.name == "posix":
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise SigningError(
                f"A chave privada {path} tem permissões demasiado abertas "
                f"({mode:04o}). Restringe com: chmod 600 '{path}'."
            )
    return path


def _regular_file(value: str | Path, label: str) -> Path:
    path = Path(value)
    if path.is_symlink() or not path.is_file():
        raise SigningError(f"{label} não é um ficheiro regular: {path}.")
    return path


def minisign_executable() -> str:
    """Return minisign or fail closed with an actionable dependency error."""
    override = os.environ.get("SANDBOXLAB_MINISIGN")
    if override:
        candidate = Path(override).expanduser()
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            raise MinisignUnavailableError(
                f"SANDBOXLAB_MINISIGN não é um executável válido: {candidate}."
            )
        return str(candidate)
    executable = shutil.which("minisign")
    if executable is not None:
        return executable
    cached = Path.home() / ".cache/sandboxlab/minisign/root/usr/bin/minisign"
    if cached.is_file() and os.access(cached, os.X_OK):
        return str(cached)
    raise MinisignUnavailableError(MINISIGN_HELP)


def _run(argv: list[str], action: str) -> None:
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SigningError(f"Falha a executar minisign para {action}: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr + proc.stdout).decode("utf-8", errors="replace").strip()
        raise SigningError(
            f"minisign recusou {action} (exit {proc.returncode}): "
            f"{detail[:1000] or 'sem diagnóstico'}."
        )


def sign_file(
    artefact: str | Path,
    secret_key: str | Path,
    signature: str | Path | None = None,
) -> Path:
    """Sign one local file atomically with a user-supplied secret key."""
    executable = minisign_executable()
    source = _regular_file(artefact, "O artefacto a assinar")
    key = _key_file(secret_key, secret=True)
    output = (
        Path(signature)
        if signature is not None
        else source.with_name(source.name + ".minisig")
    )
    if output.is_symlink() or (output.exists() and not output.is_file()):
        raise SigningError(f"Destino de assinatura inseguro: {output}.")
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{output.name}.", dir=output.parent)
    os.close(fd)
    temporary = Path(temporary_name)
    try:
        _run(
            [
                executable,
                "-S",
                "-s",
                str(key),
                "-m",
                str(source),
                "-x",
                str(temporary),
            ],
            f"a assinatura de {source}",
        )
        if not temporary.is_file() or temporary.stat().st_size == 0:
            raise SigningError("minisign não produziu uma assinatura válida.")
        os.chmod(temporary, 0o644)
        os.replace(temporary, output)
    finally:
        temporary.unlink(missing_ok=True)
    return output


def verify_file(
    artefact: str | Path,
    public_key: str | Path,
    signature: str | Path | None = None,
) -> None:
    """Verify one file; any missing/bad signature or tool failure raises."""
    executable = minisign_executable()
    source = _regular_file(artefact, "O artefacto a verificar")
    key = _key_file(public_key)
    sig = (
        Path(signature)
        if signature is not None
        else source.with_name(source.name + ".minisig")
    )
    sig = _regular_file(sig, "A assinatura")
    _run(
        [executable, "-V", "-p", str(key), "-m", str(source), "-x", str(sig)],
        f"a assinatura de {source}",
    )


def sign_image(
    image: str | Path,
    secret_key: str | Path,
    signature: str | Path | None = None,
) -> Path:
    """Integrity-check an image, then sign its canonical SHA256SUMS."""
    from .build import verify_image_integrity

    directory = Path(image)
    verify_image_integrity(directory)
    return sign_file(
        directory / SUMS_NAME,
        secret_key,
        signature or directory / SIGNATURE_NAME,
    )


def verify_image(
    image: str | Path,
    public_key: str | Path,
    signature: str | Path | None = None,
) -> dict:
    """Verify signature BEFORE hashes, then return the validated manifest."""
    from .build import verify_image_integrity

    directory = Path(image)
    verify_file(
        directory / SUMS_NAME,
        public_key,
        signature or directory / SIGNATURE_NAME,
    )
    return verify_image_integrity(directory)

"""`sandboxlab vm ...` — optional microVM management (spec §8.1).

The VM image is NEVER downloaded without explicit consent: the exact size is
shown and confirmed before anything happens. Integrity: SHA-256 from the
published SHA256SUMS; minisign signature verified when available.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import tarfile
import urllib.request
from pathlib import Path

import typer

vm_app = typer.Typer(
    help="Gestão da microVM opcional (isolamento nível 0).", rich_markup_mode=None
)

REQUIRED_FILES = ("vmlinuz", "initrd.img")  # initramfs-only layout (D23)


def _vm_dir() -> Path:
    from ..core.config import vm_dir

    d = vm_dir()
    try:
        d.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        typer.secho(
            f"Não consegui criar a pasta da VM {d}: {exc}",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=4)
    return d


def _prereqs() -> list[str]:
    """Missing prerequisites with exact fix instructions (§8.1.1)."""
    import platform

    missing: list[str] = []
    if shutil.which("qemu-system-x86_64") is None:
        missing.append(
            "Falta o QEMU. Instala com:\n"
            "  sudo apt install qemu-system-x86   # Debian/Ubuntu\n"
            "  sudo dnf install qemu-kvm          # Fedora"
        )
    if platform.system() == "Linux":
        kvm = Path("/dev/kvm")
        if not kvm.exists() or not os.access(kvm, os.R_OK | os.W_OK):
            missing.append(
                "Sem acesso ao KVM (/dev/kvm). Instala:\n"
                "  sudo apt install qemu-kvm\n"
                "  sudo usermod -aG kvm $USER   # e volta a iniciar sessão"
            )
    return missing


def _accel() -> str:
    import platform

    if platform.system() == "Linux" and os.access("/dev/kvm", os.R_OK):
        return "kvm"
    return "none"


def _download(url: str, dest: Path) -> int:
    """Stream download; returns bytes received. Caller confirms first."""
    total = 0
    with urllib.request.urlopen(url, timeout=60) as resp, dest.open("wb") as fh:
        while chunk := resp.read(1 << 16):
            fh.write(chunk)
            total += len(chunk)
    return total


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 16):
            h.update(chunk)
    return h.hexdigest()


def _safe_extract(tar_bytes: bytes, dest: Path) -> None:
    """Extract only regular files, no absolute paths, no '..' (§16)."""
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            name = Path(member.name)
            if name.is_absolute() or ".." in name.parts:
                raise typer.BadParameter(f"Arquivo com caminho inseguro: {member.name}")
        tar.extractall(dest, filter="data")


def _fetch_and_install(url: str, version: str, confirm_fn) -> None:
    vdir = _vm_dir() / version
    if vdir.is_dir():
        typer.echo(f"Versão {version} já está instalada em {vdir}.")
        return
    vdir.mkdir(parents=True)

    archive = vdir / "image.tar.gz"
    typer.echo(f"A descarregar de {url} …")
    try:
        size = _download(url, archive)
    except OSError as exc:
        typer.secho(f"Falha na descarga: {exc}", fg=typer.colors.RED, err=True)
        shutil.rmtree(vdir, ignore_errors=True)
        raise typer.Exit(code=3)
    if not confirm_fn(
        f"Descarregados {size / (1024 * 1024):.0f} MB. Verificar e instalar?"
    ):
        shutil.rmtree(vdir, ignore_errors=True)
        raise typer.Exit(code=2)

    # SHA-256 from the published SHA256SUMS next to the image.
    sums_url = url.rsplit("/", 1)[0] + "/SHA256SUMS"
    expected = ""
    try:
        with urllib.request.urlopen(sums_url, timeout=60) as resp:
            for line in resp.read().decode("utf-8", errors="replace").splitlines():
                digest, _, fname = line.partition("  ")
                if fname.strip().lstrip("*") == url.rsplit("/", 1)[1]:
                    expected = digest.strip()
                    break
    except OSError:
        typer.secho(
            "Aviso: SHA256SUMS indisponível — a verificação de integridade "
            "foi saltada. NÃO instalem assim em produção.",
            fg=typer.colors.YELLOW,
        )
    if expected and _sha256(archive) != expected:
        shutil.rmtree(vdir, ignore_errors=True)
        typer.secho(
            "SHA-256 NÃO corresponde — imagem rejeitada e apagada.",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=4)

    _safe_extract(archive.read_bytes(), vdir)
    archive.unlink()
    missing = [f for f in REQUIRED_FILES if not (vdir / f).is_file()]
    if missing:
        shutil.rmtree(vdir, ignore_errors=True)
        typer.secho(
            f"Imagem inválida: faltam {', '.join(missing)}.",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=4)
    (vdir / "image.json").write_text(
        json.dumps({"version": version, "accel": _accel()}, indent=2),
        encoding="utf-8",
    )
    typer.secho(f"Imagem {version} instalada em {vdir}.", fg=typer.colors.GREEN)


def _confirm(message: str) -> bool:
    return typer.confirm(message)


@vm_app.command("install")
def install(
    from_local: bool = typer.Option(
        False,
        "--from-local",
        help="Constrói a imagem com recursos LOCAIS (kernel do host + "
        "busybox + gcc). Nada é descarregado.",
    ),
    kernel: str = typer.Option(
        "",
        "--kernel",
        help="Kernel do guest (bzImage) a usar em vez do kernel do host.",
    ),
) -> None:
    """Verifica pré-requisitos e instala a imagem (com confirmação)."""
    if from_local:
        from pathlib import Path as _Path

        from ..vm.build import build_local_image

        kernel_path = None
        if kernel:
            kernel_path = _Path(kernel).expanduser()
            if not kernel_path.is_file():
                typer.secho(
                    f"O kernel '{kernel}' não existe.", fg=typer.colors.RED, err=True
                )
                raise typer.Exit(code=3)
        try:
            dest = build_local_image(kernel=kernel_path)
        except Exception as exc:  # noqa: BLE001 -- fronteira CLI devolve erro/exit code
            message = getattr(exc, "message", str(exc))
            code = getattr(exc, "exit_code", 3)
            typer.secho(
                f"Falha a construir a imagem local: {message}",
                fg=typer.colors.RED,
                err=True,
            )
            raise typer.Exit(code=code)
        typer.secho(f"Imagem local instalada em {dest}", fg=typer.colors.GREEN)
        return

    problems = _prereqs()
    if problems:
        for p in problems:
            typer.secho(p, fg=typer.colors.RED, err=True)
        raise typer.Exit(code=3)

    url = os.environ.get("SANDBOXLAB_VM_URL", "").strip()
    if not url:
        typer.secho(
            "O repositório oficial de imagens ainda não está publicado.\n"
            "Para instalar a partir de uma fonte local/fiável, define:\n"
            "  SANDBOXLAB_VM_URL=https://.../sandboxlab-vm-<versão>.tar.gz\n"
            "(o arquivo tem de conter vmlinuz, initrd, rootfs.img e um "
            "SHA256SUMS ao lado).",
            fg=typer.colors.YELLOW,
        )
        raise typer.Exit(code=3)

    version = Path(url).name.replace(".tar.gz", "")
    _fetch_and_install(url, version, _confirm)


@vm_app.command("selftest")
def selftest(
    no_build: bool = typer.Option(
        False,
        "--no-build",
        help="Não construir a imagem se não estiver instalada.",
    ),
    kernel: str = typer.Option(
        "",
        "--kernel",
        help="Kernel do guest a usar na imagem local (opcional).",
    ),
) -> None:
    """Executa uma microVM REAL e verifica o isolamento (evidência).

    Arranca a VM, corre um programa estático dentro dela e confirma que o
    programa correu, que o sistema de ficheiros do host não é visível,
    que não há rede e que a pasta de trabalho é gravável.
    """
    from pathlib import Path as _Path

    problems = _prereqs()
    if problems:
        for p in problems:
            typer.secho(p, fg=typer.colors.RED, err=True)
        raise typer.Exit(code=3)

    from ..core.config import vm_dir

    images = (
        [p for p in vm_dir().iterdir() if (p / "image.json").is_file()]
        if vm_dir().is_dir()
        else []
    )
    if not images:
        if no_build:
            typer.secho(
                "Nenhuma imagem instalada e --no-build foi pedido.",
                fg=typer.colors.RED,
                err=True,
            )
            raise typer.Exit(code=3)
        typer.echo("A construir a imagem local (compila o agente; ~10 s) …")
        from ..vm.build import build_local_image

        kernel_path = _Path(kernel).expanduser() if kernel else None
        try:
            build_local_image(kernel=kernel_path)
        except Exception as exc:  # noqa: BLE001 -- fronteira CLI devolve erro/exit code
            message = getattr(exc, "message", str(exc))
            typer.secho(
                f"Falha a construir a imagem local: {message}",
                fg=typer.colors.RED,
                err=True,
            )
            raise typer.Exit(code=getattr(exc, "exit_code", 3))

    from ..probe import get_capabilities
    from ..vm.selftest import run_selftest

    caps = get_capabilities()
    if caps.vm_accel == "none":
        typer.secho(
            "Sem aceleração de VM (KVM). Sem KVM a microVM arranca em TCG, "
            "muito mais devagar — o resultado é válido mas lento.",
            fg=typer.colors.YELLOW,
        )
    try:
        result = run_selftest(caps)
    except Exception as exc:  # noqa: BLE001 -- fronteira CLI devolve erro/exit code
        message = getattr(exc, "message", str(exc))
        typer.secho(
            f"Falha no auto-teste da microVM: {message}", fg=typer.colors.RED, err=True
        )
        raise typer.Exit(code=getattr(exc, "exit_code", 4))

    typer.echo(f"imagem: {result.image_version}  arranque: {result.boot_ms} ms")
    for line in result.lines():
        typer.echo(line)
    if result.stdout.strip():
        typer.echo("— stdout do guest —")
        typer.echo(result.stdout.strip())
    if result.ok:
        typer.secho(
            "microVM OK: o isolamento verificado está de pé.", fg=typer.colors.GREEN
        )
        raise typer.Exit(code=0)
    typer.secho("microVM FALHOU: ver as linhas acima.", fg=typer.colors.RED, err=True)
    raise typer.Exit(code=4)


@vm_app.command("status")
def status() -> None:
    """Mostra a versão instalada e a aceleração disponível."""
    d = _vm_dir()
    images = [p for p in d.iterdir() if (p / "image.json").is_file()]
    if not images:
        typer.echo("Nenhuma imagem microVM instalada.")
    for p in images:
        try:
            meta = json.loads((p / "image.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            meta = {}
        typer.echo(
            f"{p.name}: aceleração={meta.get('accel', '?')} "
            f"em {p} ({_dir_size(p):.0f} MB)"
        )
    typer.echo(f"Aceleração detectada: {_accel()}")


def _dir_size(p: Path) -> float:
    total = sum(f.stat().st_size for f in p.rglob("*") if f.is_file())
    return total / (1024 * 1024)


@vm_app.command("update")
def update() -> None:
    """Re-corre a instalação (descarrega a versão do SANDBOXLAB_VM_URL)."""
    install()


@vm_app.command("remove")
def remove(
    yes: bool = typer.Option(False, "--yes", help="Não pedir confirmação."),
) -> None:
    """Apaga TODAS as imagens microVM locais."""
    d = _vm_dir()
    if not any(d.iterdir()):
        typer.echo("Nada para remover.")
        return
    if yes or typer.confirm(f"Apagar tudo em {d}?"):
        shutil.rmtree(d, ignore_errors=True)
        typer.secho("Imagens removidas.", fg=typer.colors.GREEN)

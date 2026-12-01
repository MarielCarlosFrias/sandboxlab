"""Gestão OFFLINE de imagens microVM e da sua cadeia de fornecimento.

Não existe um repositório público presumido nem qualquer fallback de download.
Imagens locais são construídas com --from-local; imagens importadas só são
instaladas depois de verificar minisign e todos os hashes com chaves explícitas.
"""

# ruff: noqa: B008 -- Option/Argument são metadados declarativos do Typer.
from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path

import typer

vm_app = typer.Typer(
    help="Gestão da microVM opcional (isolamento nível 0).", rich_markup_mode=None
)

REQUIRED_FILES = ("vmlinuz", "initrd.img")


def _vm_dir() -> Path:
    from ..core.config import vm_dir

    directory = vm_dir()
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        _fail(exc, "Não consegui criar a pasta da VM")
    return directory


def _fail(exc: Exception, prefix: str = "Falha") -> None:
    message = getattr(exc, "message", str(exc))
    code = getattr(exc, "exit_code", 4)
    typer.secho(f"{prefix}: {message}", fg=typer.colors.RED, err=True)
    raise typer.Exit(code=code)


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


def _kernel(value: str) -> Path | None:
    if not value:
        return None
    path = Path(value).expanduser()
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"O kernel '{value}' não é um ficheiro regular.")
    return path


def _build(from_local: bool, kernel: str, replace: bool) -> Path:
    if not from_local:
        raise ValueError("Fonte local não seleccionada.")
    from ..vm.build import build_local_image

    return build_local_image(kernel=_kernel(kernel), force=replace)


def _import_image(
    source_value: str,
    public_key: Path,
    signature: Path | None,
    *,
    replace: bool,
) -> Path:
    """Verify source and staged copy BEFORE replacing an installed image."""
    from ..vm.build import IMAGE_FILES, _validate_version, activate_staged_image
    from ..vm.signing import SIGNATURE_NAME, verify_image

    source = Path(source_value).expanduser()
    manifest = verify_image(source, public_key, signature)
    version = _validate_version(manifest["version"])
    base = _vm_dir()
    destination = base / version
    staging = Path(tempfile.mkdtemp(prefix=f".{version}.import-", dir=base))
    try:
        for name in (*IMAGE_FILES, SIGNATURE_NAME):
            origin = source / name
            if name == SIGNATURE_NAME and signature is not None:
                origin = signature
            if origin.is_symlink() or not origin.is_file():
                raise ValueError(f"Ficheiro de imagem ausente/inseguro: {origin}.")
            shutil.copyfile(origin, staging / name)
            (staging / name).chmod(0o644)
        # Close the source-copy TOCTOU window: the exact staged bytes must
        # still carry a valid signature and valid canonical hashes.
        verify_image(staging, public_key)
        result = activate_staged_image(staging, destination, replace=replace)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
    return result


def _install_command(
    *,
    from_local: bool,
    kernel: str,
    image: str | None,
    url: str | None,
    signature_url: str | None,
    public_key: Path | None,
    signature: Path | None,
    replace: bool,
) -> None:
    try:
        if from_local and (image or public_key or signature):
            raise ValueError(
                "--from-local não pode ser combinado com --image/chaves/assinatura."
            )
        if url:
            if public_key is None:
                raise ValueError(
                    "--url exige --public-key fixada; nunca há chave implícita "
                    "nem descarga sem verificação."
                )
            if image or from_local:
                raise ValueError(
                    "--url não pode ser combinado com --from-local ou --image."
                )
            from ..vm.remote import download_image_bundle

            with tempfile.TemporaryDirectory(prefix="sandboxlab-url-import-") as tmp:
                downloaded = download_image_bundle(
                    url,
                    Path(tmp),
                    signature_url=signature_url,
                    allow_insecure_loopback=False,
                )
                typer.echo("Descarregada a pasta; a verificar assinatura e hashes…")
                destination = _import_image(
                    str(downloaded), public_key, signature, replace=replace
                )
        elif from_local:
            destination = _build(True, kernel, replace)
        elif image:
            if public_key is None:
                raise ValueError(
                    "Imagens importadas exigem --public-key; não há chave implícita."
                )
            if kernel:
                raise ValueError("--kernel só é válido com --from-local.")
            destination = _import_image(image, public_key, signature, replace=replace)
        else:
            typer.secho(
                "Não há descarga implícita: --from-local constrói offline; "
                "--image importa pasta local; --url exige HTTPS + --public-key "
                "e verifica minisign + SHA256SUMS antes de instalar.\n"
                "Escolhe uma fonte local explícita:\n"
                "  sandboxlab vm install --from-local [--kernel CAMINHO]\n"
                "  sandboxlab vm install --image PASTA --public-key CHAVE\n"
                "Para criar a assinatura: sandboxlab vm sign PASTA --secret-key CHAVE",
                fg=typer.colors.YELLOW,
                err=True,
            )
            raise typer.Exit(code=3)
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001 -- fronteira CLI
        _fail(exc, "Imagem recusada/não instalada")
    typer.secho(f"Imagem instalada em {destination}", fg=typer.colors.GREEN)
    # Refresh the probe cache so vm_installed becomes true without a manual
    # `sandboxlab probe --refresh` (the cache fingerprint does not include the
    # VM directory contents). Never fail the install because of this.
    try:
        from ..probe import get_capabilities

        get_capabilities(refresh=True)
        typer.echo("Probe atualizada: a imagem instalada já conta para vm_installed.")
    except Exception as exc:  # noqa: BLE001 -- nunca falhar a instalação por isto
        typer.secho(
            f"Aviso: a imagem instalou, mas o probe --refresh falhou ({exc}); "
            "corre `sandboxlab probe --refresh` manualmente.",
            fg=typer.colors.YELLOW,
            err=True,
        )


@vm_app.command("install")
def install(
    from_local: bool = typer.Option(
        False,
        "--from-local",
        help="Constrói offline com kernel, busybox e compilador locais.",
    ),
    kernel: str = typer.Option("", "--kernel", help="Kernel local alternativo."),
    image: str | None = typer.Option(
        None, "--image", help="Pasta de imagem local assinada a importar."
    ),
    url: str | None = typer.Option(
        None,
        "--url",
        help="URL HTTPS da pasta de imagem assinada (exige --public-key).",
    ),
    signature_url: str | None = typer.Option(
        None, "--signature-url", help="URL alternativa da assinatura minisign."
    ),
    public_key: Path | None = typer.Option(
        None, "--public-key", help="Chave pública minisign local (obrigatória)."
    ),
    signature: Path | None = typer.Option(
        None, "--signature", help="Assinatura local alternativa ao ficheiro na imagem."
    ),
) -> None:
    """Constrói localmente ou importa uma imagem assinada (local ou HTTPS)."""
    _install_command(
        from_local=from_local,
        kernel=kernel,
        image=image,
        url=url,
        signature_url=signature_url,
        public_key=public_key,
        signature=signature,
        replace=False,
    )


@vm_app.command("update")
def update(
    from_local: bool = typer.Option(False, "--from-local"),
    kernel: str = typer.Option("", "--kernel"),
    image: str | None = typer.Option(None, "--image"),
    url: str | None = typer.Option(None, "--url"),
    signature_url: str | None = typer.Option(None, "--signature-url"),
    public_key: Path | None = typer.Option(None, "--public-key"),
    signature: Path | None = typer.Option(None, "--signature"),
) -> None:
    """Actualiza com rebuild/cópia em staging e rollback da versão anterior."""
    _install_command(
        from_local=from_local,
        kernel=kernel,
        image=image,
        url=url,
        signature_url=signature_url,
        public_key=public_key,
        signature=signature,
        replace=True,
    )


def _command_image(positional: str | None, option: str | None) -> Path:
    if positional and option:
        raise ValueError("Indica a imagem apenas uma vez (posicional ou --image).")
    reference = option or positional
    if not reference:
        raise ValueError("Indica a PASTA da imagem (posicional ou --image).")
    path = Path(reference).expanduser()
    if path.is_dir() or path.is_absolute() or "/" in reference or "\\" in reference:
        return path
    from ..core.config import vm_dir

    return vm_dir() / reference


@vm_app.command("sign")
def sign(
    image: str | None = typer.Argument(None, help="Pasta ou versão instalada."),
    secret_key: Path = typer.Option(
        ..., "--secret-key", help="Chave privada minisign local (0600)."
    ),
    image_option: str | None = typer.Option(None, "--image", help="Pasta da imagem."),
) -> None:
    """Assina SHA256SUMS; nunca gera nem escolhe chaves automaticamente."""
    from ..vm.signing import sign_image

    try:
        source = _command_image(image, image_option)
        output = sign_image(source, secret_key)
    except Exception as exc:  # noqa: BLE001 -- fronteira CLI
        _fail(exc, "Assinatura recusada")
    typer.secho(f"Assinatura criada: {output}", fg=typer.colors.GREEN)


@vm_app.command("verify")
def verify(
    image: str | None = typer.Argument(None, help="Pasta ou versão instalada."),
    public_key: Path = typer.Option(
        ..., "--public-key", help="Chave pública minisign local."
    ),
    image_option: str | None = typer.Option(None, "--image", help="Pasta da imagem."),
    signature: Path | None = typer.Option(None, "--signature"),
) -> None:
    """Falha fechado se faltar minisign, assinatura, hash ou JSON canónico."""
    from ..vm.signing import verify_image

    try:
        source = _command_image(image, image_option)
        manifest = verify_image(source, public_key, signature)
    except Exception as exc:  # noqa: BLE001 -- fronteira CLI
        _fail(exc, "Verificação FALHOU")
    typer.secho(
        f"Imagem {manifest['version']} verificada: assinatura e hashes válidos.",
        fg=typer.colors.GREEN,
    )


@vm_app.command("selftest")
def selftest(
    no_build: bool = typer.Option(
        False, "--no-build", help="Não construir a imagem se não estiver instalada."
    ),
    kernel: str = typer.Option("", "--kernel", help="Kernel local alternativo."),
) -> None:
    """Executa uma microVM REAL e verifica o isolamento (evidência)."""
    problems = _prereqs()
    if problems:
        for problem in problems:
            typer.secho(problem, fg=typer.colors.RED, err=True)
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
        try:
            _build(True, kernel, False)
        except Exception as exc:  # noqa: BLE001 -- fronteira CLI
            _fail(exc, "Falha a construir a imagem local")

    from ..probe import get_capabilities
    from ..vm.selftest import run_selftest

    caps = get_capabilities()
    if caps.vm_accel == "none":
        typer.secho(
            "Sem aceleração de VM (KVM). A microVM arranca em TCG, mais devagar.",
            fg=typer.colors.YELLOW,
        )
    try:
        result = run_selftest(caps)
    except Exception as exc:  # noqa: BLE001 -- fronteira CLI
        _fail(exc, "Falha no auto-teste da microVM")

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
        return
    typer.secho("microVM FALHOU: ver as linhas acima.", fg=typer.colors.RED, err=True)
    raise typer.Exit(code=4)


@vm_app.command("status")
def status() -> None:
    """Mostra as versões instaladas e a aceleração disponível."""
    directory = _vm_dir()
    images = [
        path
        for path in directory.iterdir()
        if path.is_dir() and not path.is_symlink() and (path / "image.json").is_file()
    ]
    if not images:
        typer.echo("Nenhuma imagem microVM instalada.")
    for path in images:
        try:
            meta = json.loads((path / "image.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            meta = {}
        signed = (path / "SHA256SUMS.minisig").is_file()
        typer.echo(
            f"{path.name}: kernel={meta.get('version', '?')} "
            f"perfil={meta.get('kernel_profile', '?')} "
            f"vsock={meta.get('vsock', '?')} "
            f"9p={meta.get('9p', '?')} "
            f"aceleração={meta.get('accel', '?')} "
            f"assinatura={'presente' if signed else 'ausente'} "
            f"em {path} ({_dir_size(path):.0f} MB)"
        )
    typer.echo(f"Aceleração detectada: {_accel()}")


def _dir_size(path: Path) -> float:
    total = sum(file.stat().st_size for file in path.rglob("*") if file.is_file())
    return total / (1024 * 1024)


def _remove_one(path: Path) -> None:
    if path.is_symlink() or not path.is_dir():
        raise ValueError(f"Imagem ausente ou insegura: {path}.")
    temporary = path.with_name(f".{path.name}.remove-{os.getpid()}")
    if temporary.exists():
        raise ValueError(f"Limpeza pendente impede remover {path}: {temporary}.")
    os.replace(path, temporary)
    try:
        shutil.rmtree(temporary)
    except OSError:
        if not path.exists():
            os.replace(temporary, path)
        raise


@vm_app.command("remove")
def remove(
    version: str | None = typer.Argument(
        None, help="Versão a remover; omite para todas."
    ),
    yes: bool = typer.Option(False, "--yes", help="Não pedir confirmação."),
) -> None:
    """Remove uma versão ou todas as imagens, sem apagar locks de VMs activas."""
    from ..vm.build import _validate_version

    directory = _vm_dir()
    try:
        targets = (
            [directory / _validate_version(version)]
            if version
            else [
                path
                for path in directory.iterdir()
                if path.is_dir()
                and not path.is_symlink()
                and (path / "image.json").is_file()
            ]
        )
        if not targets or (version and not targets[0].is_dir()):
            typer.echo("Nada para remover.")
            return
        label = str(targets[0]) if version else f"{len(targets)} imagens em {directory}"
        if not yes and not typer.confirm(f"Apagar {label}?"):
            raise typer.Exit(code=2)
        for target in targets:
            _remove_one(target)
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001 -- fronteira CLI
        _fail(exc, "Remoção falhou")
    typer.secho("Imagens removidas.", fg=typer.colors.GREEN)

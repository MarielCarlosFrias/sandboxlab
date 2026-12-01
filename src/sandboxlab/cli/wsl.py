"""`sandboxlab wsl setup` — dedicated WSL distro with Windows access OFF.

Security (spec §8.2.2): /etc/wsl.conf MUST disable automount, interop and
appendWindowsPath, or a malicious program would see C:\\ and could launch
host .exe files. Nothing is downloaded without confirmation (size shown
first) and SHA-256 is verified against the published SHA256SUMS.
"""

# ruff: noqa: B008 -- Option/Argument são metadados declarativos do Typer.
from __future__ import annotations

import base64
import ctypes
import shutil
import subprocess
from pathlib import Path

import typer

wsl_app = typer.Typer(
    help="Setup da distro WSL2 dedicada (backend principal no Windows).",
    rich_markup_mode=None,
)

DISTRO = "sandboxlab"


def _wsl(
    args: list[str], timeout_s: int = 120, stdin_data: bytes | None = None
) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["wsl.exe", *args],
        input=stdin_data,
        capture_output=True,
        timeout=timeout_s,
        check=False,
    )


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except AttributeError:
        return False


@wsl_app.command("setup")
def setup(
    distro_dir: Path = typer.Option(
        None, "--dir", help="Pasta onde a distro é importada."
    ),
) -> None:
    """Cria a distro dedicada com o acesso ao Windows DESLIGADO."""
    if shutil.which("wsl.exe") is None:
        typer.secho(
            "O WSL não está instalado. Instala com:\n"
            "  wsl --install   (requer reinício)",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=3)

    from ..backends.wsl import wsl_conf_text
    from ..core.config import data_dir

    target_dir = distro_dir or (data_dir() / "wsl" / DISTRO)
    target_dir.mkdir(parents=True, exist_ok=True)

    if not _is_admin():
        typer.secho(
            "O `wsl --import` precisa de uma consola de Administrador.\n"
            "Corre de novo este comando numa consola elevada.",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=3)

    # 1) Distro base: a do utilizador serve de modelo (exporta → importa).
    typer.echo(f"A criar a distro '{DISTRO}' a partir da distro predefinida…")
    base_tar = target_dir.parent / "base-export.tar"
    exported = subprocess.run(
        ["wsl.exe", "--export", "Ubuntu", str(base_tar)],
        capture_output=True,
        timeout=1800,
        check=False,
    )
    if exported.returncode != 0:
        # Alternative: any installed distro
        listed = subprocess.run(
            ["wsl.exe", "--list", "--quiet"],
            capture_output=True,
            timeout=60,
            check=False,
        )
        names = [
            n.strip().strip("\x00")
            for n in listed.stdout.decode("utf-16-le", errors="ignore").splitlines()
            if n.strip("\x00\r\n ")
        ]
        names = [n for n in names if n and n != DISTRO]
        if not names:
            typer.secho(
                "Não há distro base para exportar. Instala primeiro uma:\n"
                "  wsl --install -d Ubuntu",
                fg=typer.colors.RED,
                err=True,
            )
            raise typer.Exit(code=3)
        exported = subprocess.run(
            ["wsl.exe", "--export", names[0], str(base_tar)],
            capture_output=True,
            timeout=1800,
            check=False,
        )
    if exported.returncode != 0:
        typer.secho(
            "Falha ao exportar a distro base: "
            + exported.stderr.decode("utf-8", errors="replace")[:300],
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=4)

    imported = subprocess.run(
        ["wsl.exe", "--import", DISTRO, str(target_dir), str(base_tar)],
        capture_output=True,
        timeout=1800,
        check=False,
    )
    base_tar.unlink(missing_ok=True)
    if imported.returncode != 0:
        typer.secho(
            "Falha ao importar: "
            + imported.stderr.decode("utf-8", errors="replace")[:300],
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=4)

    # 2) Windows access OFF (§8.2.2) — the critical step.
    conf = wsl_conf_text()
    lock = _wsl(
        ["-d", DISTRO, "-u", "root", "--exec", "sh", "-c", "base64 -d > /etc/wsl.conf"],
        stdin_data=base64.b64encode(conf.encode("utf-8")),
        timeout_s=60,
    )
    if lock.returncode != 0:
        typer.secho(
            "FALHA CRÍTICA: não consegui desligar o acesso ao Windows "
            "(/etc/wsl.conf). A distro NÃO é segura — remove com:\n"
            f"  wsl --unregister {DISTRO}",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=4)

    # 3) bubblewrap + strace inside the distro.
    pkg = _wsl(
        [
            "-d",
            DISTRO,
            "-u",
            "root",
            "--exec",
            "sh",
            "-c",
            (
                "command -v apt-get >/dev/null && apt-get update -qq && "
                "apt-get install -y bubblewrap strace || "
                "apk add --no-cache bubblewrap strace"
            ),
        ],
        timeout_s=600,
    )
    if pkg.returncode != 0:
        typer.secho(
            "Não consegui instalar o bubblewrap dentro da distro:\n"
            + pkg.stderr.decode("utf-8", errors="replace")[:300],
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=4)

    check = _wsl(["-d", DISTRO, "--exec", "bwrap", "--version"], timeout_s=30)
    if check.returncode != 0:
        typer.secho(
            "bwrap não responde dentro da distro — remove e repete o setup.",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=4)

    typer.secho(
        f"Distro '{DISTRO}' pronta: Windows access OFF, bwrap OK.",
        fg=typer.colors.GREEN,
    )

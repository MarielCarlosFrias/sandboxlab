"""Environment diagnosis and concise usage guidance for the CLI."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import typer

from ..core.config import data_dir
from ..probe import get_capabilities


def _emit(value: dict, json_output: bool) -> None:
    if json_output:
        typer.echo(json.dumps(value, ensure_ascii=False, indent=2))
    else:
        for key, item in value.items():
            typer.echo(f"{key}: {item}")


def doctor(json_output: bool = typer.Option(False, "--json")) -> None:
    """Report real local capabilities and actionable next commands."""
    from ..backends.qemu_vm import image_dir
    from ..vm.signing import MinisignUnavailableError, minisign_executable

    caps = get_capabilities(refresh=True)
    image = image_dir(caps)
    try:
        minisign = minisign_executable()
    except MinisignUnavailableError:
        minisign = None
    cached_podman = Path.home() / ".cache/sandboxlab/podman/root/usr/bin/podman"
    podman = shutil.which("podman") or (
        str(cached_podman) if cached_podman.is_file() else None
    )
    ready_vm = image is not None and caps.vm_accel in ("kvm", "whpx")
    result = {
        "platform": caps.platform,
        "isolation_level": caps.isolation_level(),
        "vm_ready": ready_vm,
        "vm_image": str(image) if image else None,
        "vm_acceleration": caps.vm_accel,
        "minisign": minisign,
        "podman": podman,
        "wsl2": caps.wsl2,
        "whpx": caps.whpx,
        "data_dir": str(data_dir()),
        "next_commands": [
            "sandboxlab guide",
            "sandboxlab vm selftest"
            if ready_vm
            else "sandboxlab vm install --from-local",
            "sandboxlab run ./prog --profile vm-paranoico --json"
            if ready_vm
            else "sandboxlab run ./prog --json",
            "sandboxlab run ./prog --profile vm-paranoico --warm-pool --json"
            if ready_vm
            else "sandboxlab probe",
            "sandboxlab api --port 8765",
        ],
        "notes": [
            "O relatório não declara um programa seguro; apresenta evidências.",
            "Windows/WSL/WHPX só são usados quando o probe os confirma.",
        ],
    }
    _emit(result, json_output)


def guide(json_output: bool = typer.Option(False, "--json")) -> None:
    """Show the maintained usage guide and safe first commands."""
    result = {
        "guide": "docs/USAGE.md",
        "install": ".venv/bin/sandboxlab --help",
        "run": ".venv/bin/sandboxlab run ./ola.sh --profile vm-paranoico --json",
        "warm_pool": ".venv/bin/sandboxlab run ./ola.sh --profile vm-paranoico --warm-pool --json",
        "benchmark": ".venv/bin/sandboxlab benchmark --include-vm --include-warm-pool --json",
        "api": ".venv/bin/sandboxlab api --port 8765",
        "llm": "Definir SANDBOXLAB_LLM_ENDPOINT e SANDBOXLAB_LLM_MODEL antes de agents run --llm",
    }
    _emit(result, json_output)

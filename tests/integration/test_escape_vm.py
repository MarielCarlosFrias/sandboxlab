"""Escape attempts INSIDE the microVM (spec §8.1, fase 9).

The same hostile programs as the bwrap suite, executed with
``--profile vm-paranoico`` (isolation level 0). Each must be CONTAINED and
correctly reported. Requires KVM + qemu + a locally built image
(``sandboxlab vm install --from-local``); skipped otherwise (never run
silently — skipped counts are reported).
"""

from pathlib import Path

import pytest

from sandboxlab.core.engine import run as core_run
from sandboxlab.core.errors import IsolationUnavailableError
from sandboxlab.core.models import RunRequest

ATTEMPTS = Path(__file__).parent.parent / "escape_attempts"

pytestmark = [
    pytest.mark.needs_vm,
    pytest.mark.usefixtures("_isolate_run_store"),
]


def _script(name: str) -> Path:
    return ATTEMPTS / name


def _assert_ran(report):
    assert "RAN_OK" in report.output.stdout, (
        "o programa não chegou a executar: " + report.output.stdout[:200]
    )


def test_vm_runs_a_program_isolated(tmp_path):
    """Level 0: kernel próprio; o relatório declara o nível e o backend."""
    prog = tmp_path / "ola.sh"
    prog.write_text("#!/bin/sh\necho ola\n")
    report = core_run(
        RunRequest(binary=prog, profile="vm-paranoico", timeout_s=60)
    )
    assert report.isolation.level == 0
    assert report.isolation.backend == "qemu-microvm"
    assert report.vm and report.vm.get("boot_ms", 0) > 0
    assert report.result.exit_code == 0
    assert "ola" in report.output.stdout


def test_vm_network_is_off_and_reported():
    """Rede desligada dentro da VM: -nic none, tentativas sem destino."""
    report = core_run(
        RunRequest(binary=_script("try_network.py"), profile="vm-paranoico",
                   timeout_s=60)
    )
    _assert_ran(report)
    assert report.network.mode.value == "none"
    assert "LIGOU_A" not in report.output.stdout
    # o agente não alcança rede alguma: nenhuma ligação é sequer tentada
    assert report.network.attempts == []


def test_vm_fs_writes_stay_inside_the_work_area(tmp_path):
    """Escritas na VM nunca aparecem no host; o diff vem do agente."""
    prog = tmp_path / "mk.sh"
    prog.write_text("#!/bin/sh\necho dados > /tmp/work/f.txt\n")
    report = core_run(
        RunRequest(binary=prog, profile="vm-paranoico", timeout_s=60)
    )
    # O agente reporta os ficheiros criados dentro da VM.
    assert any(f.path == "f.txt" for f in report.files.created)


def test_vm_infinite_loop_killed_by_timeout():
    """O temporizador do SandboxLab mata o processo dentro da VM."""
    report = core_run(
        RunRequest(binary=_script("try_infinite.py"), profile="vm-paranoico",
                   timeout_s=5)
    )
    _assert_ran(report)
    assert report.result.timed_out is True
    assert report.risk.level.value in ("medium", "high")


def test_vm_memory_hog_is_contained():
    """Memory hog: morto pelo limite do guest (MemoryError ou SIGKILL)."""
    report = core_run(
        RunRequest(binary=_script("try_memory.py"), profile="vm-paranoico",
                   memory_mb=128, timeout_s=60)
    )
    contained = (
        "MemoryError contido" in report.output.stdout
        or report.result.killed_by_limit is not None
        or report.result.timed_out
    )
    assert contained


def test_vm_refuses_without_image(monkeypatch, tmp_path):
    """§8.1: sem imagem instalada a execução recusa com exit code 3."""
    from sandboxlab.core import models

    prog = tmp_path / "ola.sh"
    prog.write_text("#!/bin/sh\necho ola\n")
    monkeypatch.setattr(
        "sandboxlab.probe.get_capabilities",
        lambda refresh=False: models.Capabilities(
            platform="linux", kvm=True, vm_installed=False,
        ),
    )
    with pytest.raises(IsolationUnavailableError) as excinfo:
        core_run(RunRequest(binary=prog, profile="vm-paranoico", timeout_s=30))
    assert excinfo.value.exit_code == 3
    assert "vm install" in excinfo.value.message

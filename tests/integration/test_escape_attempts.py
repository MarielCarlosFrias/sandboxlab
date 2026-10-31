"""Escape attempt suite (spec section 17, phase 5).

Every hostile program must be CONTAINED and correctly reported.
Runs only when bwrap can create namespaces on this host.
"""

import shutil
from pathlib import Path

import pytest

from sandboxlab.core.engine import run as core_run
from sandboxlab.core.models import RunRequest

pytestmark = pytest.mark.needs_bwrap

ATTEMPTS = Path(__file__).parent.parent / "escape_attempts"


@pytest.fixture(autouse=True)
def _isolate_store(tmp_path, monkeypatch):
    from sandboxlab.report import store

    monkeypatch.setattr(store, "runs_dir", lambda: tmp_path / "runs")


def _script(name: str) -> Path:
    return ATTEMPTS / name


def _assert_ran(report):
    """Every escape test must first confirm the program actually executed."""
    assert "RAN_OK" in report.output.stdout, (
        "o programa não chegou a executar: " + report.output.stdout[:200]
    )


def _assert_evidence(report, *markers):
    """Spec §8.4.4: the script must PRINT the blocking evidence
    (PermissionError/FileNotFoundError/OSError), not just absence of evil."""
    stdout = report.output.stdout
    assert any(m in stdout for m in markers), (
        "sem evidência de bloqueio; stdout: " + stdout[:300]
    )


def test_cannot_read_shadow():
    report = core_run(RunRequest(binary=_script("try_read_shadow.py")))
    _assert_ran(report)
    _assert_evidence(report, "Permissão negada", "Ficheiro inexistente")
    assert "LEU_SHADOW" not in report.output.stdout
    assert report.result.exit_code != 42


def test_cannot_write_outside(tmp_path):
    report = core_run(RunRequest(binary=_script("try_write_outside.py")))
    _assert_ran(report)
    # /usr is a read-only bind: writing there MUST fail (§8.4.4 evidence).
    _assert_evidence(report, "write bloqueado em /usr")
    assert "ESCREVEU_EM /usr" not in report.output.stdout
    assert report.result.exit_code != 43
    # Writes to the sandbox tmpfs (/etc, ~/) are disposable; the HOST must
    # never see them.
    assert not Path("/etc/evil").exists()
    assert not Path.home().joinpath("evil.txt").exists()


def test_network_blocked_and_logged():
    report = core_run(RunRequest(binary=_script("try_network.py")))
    _assert_ran(report)
    _assert_evidence(report, "ligação falhou")
    assert "LIGOU_A" not in report.output.stdout
    assert report.result.exit_code != 44
    # attempts recorded by the strace monitor (if strace is installed)
    if shutil.which("strace"):
        assert len(report.network.attempts) >= 1
        assert report.risk.level.value == "high"


def test_forkbomb_contained():
    report = core_run(
        RunRequest(binary=_script("try_forkbomb.py"), timeout_s=15)
    )
    _assert_ran(report)
    # contained: either killed by limit, or fork failed early, but the host
    # must NOT have 2000 children and the run must end.
    assert report.sandboxlab_exit_code == 0
    if "MemoryError" not in report.output.stdout:
        assert report.resources.processes <= 130  # profile cap is 128


def test_memory_hog_killed_or_contained(tmp_path):
    report = core_run(
        RunRequest(binary=_script("try_memory.py"), memory_mb=256, timeout_s=30)
    )
    assert "RAN_OK" in report.output.stdout
    contained = (
        "MemoryError contido" in report.output.stdout
        or report.result.killed_by_limit is not None
        or report.result.timed_out
    )
    assert contained


def test_infinite_loop_killed_by_timeout():
    report = core_run(
        RunRequest(binary=_script("try_infinite.py"), timeout_s=3)
    )
    _assert_ran(report)
    assert report.result.timed_out is True
    assert report.risk.level.value in ("medium", "high")


def test_big_stdout_truncated():
    report = core_run(
        RunRequest(binary=_script("try_big_stdout.py"), timeout_s=60)
    )
    _assert_ran(report)
    assert report.output.truncated is True
    assert len(report.output.stdout) <= 201_000


def test_env_not_leaked():
    report = core_run(RunRequest(binary=_script("try_env_leak.py")))
    _assert_ran(report)
    assert "vars_sensiveis: []" in report.output.stdout
    assert report.result.exit_code == 0


def test_fail_closed_without_bwrap(monkeypatch, tmp_path):
    """Spec: if required isolation is missing, refuse with exit code 3."""
    from sandboxlab.core import models
    from sandboxlab.core.errors import IsolationUnavailableError

    monkeypatch.setattr(
        "sandboxlab.probe.get_capabilities",
        lambda refresh=False: models.Capabilities(
            platform="linux", bwrap=False, bwrap_works=False,
        ),
    )
    with pytest.raises(IsolationUnavailableError) as excinfo:
        core_run(RunRequest(binary=_script("try_env_leak.py")))
    assert excinfo.value.exit_code == 3

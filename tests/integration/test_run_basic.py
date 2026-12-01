"""Integration tests: real runs through core.run (spec phases 3-4, 19)."""

from pathlib import Path

import pytest

from sandboxlab.core.engine import run as core_run
from sandboxlab.core.models import RunRequest
from sandboxlab.probe import get_capabilities

pytestmark = pytest.mark.needs_bwrap

HELLO = 'import sys; print("olá"); print("erro", file=sys.stderr)'


@pytest.fixture
def hello(tmp_path, monkeypatch):
    from sandboxlab.report import store

    monkeypatch.setattr(store, "runs_dir", lambda: tmp_path / "runs")
    prog = tmp_path / "hello.py"
    prog.write_text(HELLO)
    return prog


def test_run_captures_output_and_exit_code(hello, monkeypatch):
    monkeypatch.setattr(
        "sandboxlab.probe.get_capabilities",
        lambda refresh=False: get_capabilities(refresh=True),
    )
    report = core_run(RunRequest(binary=hello))
    assert report.sandboxlab_exit_code == 0
    assert report.result.exit_code == 0
    assert "olá" in report.output.stdout
    assert "erro" in report.output.stderr
    assert report.output.untrusted is True
    assert report.isolation.level in (1, 2)
    assert report.schema_version == "1.0"


def test_detail_full_captures_all_syscalls_with_real_simple_io(tmp_path, monkeypatch):
    from sandboxlab.report import store

    monkeypatch.setattr(store, "runs_dir", lambda: tmp_path / "runs")
    prog = tmp_path / "full_io.py"
    prog.write_text(
        "import os\n"
        "fd = os.open('/work/full-io.txt', os.O_CREAT | os.O_RDWR, 0o600)\n"
        "os.write(fd, b'ok')\n"
        "os.lseek(fd, 0, os.SEEK_SET)\n"
        "assert os.read(fd, 2) == b'ok'\n"
        "os.close(fd)\n"
    )

    report = core_run(
        RunRequest(binary=prog, profile="strict", detail="full", timeout_s=15)
    )

    assert report.sandboxlab_exit_code == 0
    assert report.result.exit_code == 0
    names = {record.name for record in report.syscalls_trace}
    assert {"openat", "read", "write"} <= names
    assert names & {"exit", "exit_group"}
    assert all(record.count >= 1 for record in report.syscalls_trace)
    assert any(
        record.args and record.pid is not None for record in report.syscalls_trace
    )
    assert not any("captura integral" in m for m in report.monitors_unavailable)


def test_run_timeout(hello, tmp_path, monkeypatch):
    from sandboxlab.report import store

    monkeypatch.setattr(store, "runs_dir", lambda: tmp_path / "runs")
    sleeper = tmp_path / "sleep.py"
    sleeper.write_text("import time; time.sleep(60)")
    report = core_run(RunRequest(binary=sleeper, timeout_s=2))
    assert report.result.timed_out is True
    assert report.risk.level.value in ("medium", "high")


def test_no_residue_after_run(hello, tmp_path, monkeypatch):
    from sandboxlab.report import store

    monkeypatch.setattr(store, "runs_dir", lambda: tmp_path / "runs")
    before = set(Path("/tmp").iterdir())
    prog = tmp_path / "spam.py"
    prog.write_text("open('/work/f.txt','w').write('x')")
    report = core_run(RunRequest(binary=prog))
    after = set(Path("/tmp").iterdir())
    leftover = {p for p in (after - before) if p.name.startswith("sandboxlab-")}
    assert not leftover
    assert any(f.path == "f.txt" for f in report.files.created)


def test_fail_closed_when_binary_missing(tmp_path, monkeypatch):
    from sandboxlab.core.errors import InvalidRequestError

    with pytest.raises(InvalidRequestError):
        core_run(RunRequest(binary=tmp_path / "nao-existe"))


def test_parallel_runs_isolated(hello, tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    from sandboxlab.report import store

    monkeypatch.setattr(store, "runs_dir", lambda: tmp_path / "runs")
    prog = tmp_path / "mk.py"
    prog.write_text(
        "import sys; open(f'/work/{sys.argv[1]}.txt','w').write(sys.argv[1])"
    )

    def one(name):
        return core_run(RunRequest(binary=prog, args=[name]))

    with ThreadPoolExecutor(4) as pool:
        reports = list(pool.map(one, ["a", "b", "c", "d"]))

    for rep, name in zip(reports, ["a", "b", "c", "d"]):
        assert rep.result.exit_code == 0
        created = {f.path for f in rep.files.created}
        assert f"{name}.txt" in created
        # each run only sees its own file
        others = {f"{n}.txt" for n in "abcd"} - {f"{name}.txt"}
        assert not (created & others)

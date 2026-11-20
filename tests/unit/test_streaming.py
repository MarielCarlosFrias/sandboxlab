"""Unit tests: live output, cancellation and the replay block (D40–D42)."""

import threading
import time

import pytest

from sandboxlab.core import cancel as cancel_registry
from sandboxlab.core.runlog import stdout_path, tail

# --- the live log ---------------------------------------------------------


def test_runlog_paths_are_next_to_the_report(tmp_path, monkeypatch):
    from sandboxlab.core import runlog

    monkeypatch.setattr(runlog, "runs_dir", lambda: tmp_path)
    assert runlog.stdout_path("abc") == tmp_path / "abc" / "stdout.log"
    assert runlog.stderr_path("abc") == tmp_path / "abc" / "stderr.log"
    assert runlog.report_path("abc") == tmp_path / "abc" / "report.json"


def test_tail_reads_only_what_is_new(tmp_path):
    path = tmp_path / "out.log"
    path.write_text("primeira\n", encoding="utf-8")
    text, offset = tail(path)
    assert text == "primeira\n"
    assert offset == len("primeira\n")
    # nothing new
    text2, offset2 = tail(path, offset)
    assert text2 == "" and offset2 == offset
    # new content
    with path.open("a", encoding="utf-8") as fh:
        fh.write("segunda\n")
    text3, offset3 = tail(path, offset)
    assert text3 == "segunda\n"
    assert offset3 > offset


def test_tail_of_a_missing_file_is_empty(tmp_path):
    text, offset = tail(tmp_path / "nada.log")
    assert text == "" and offset == 0


# --- the cancellation registry --------------------------------------------


def test_cancel_registry_roundtrip():
    event = cancel_registry.register("run-1")
    assert cancel_registry.get("run-1") is event
    assert "run-1" in cancel_registry.running()
    assert cancel_registry.cancel("run-1") is True
    assert event.is_set()
    cancel_registry.unregister("run-1")
    assert cancel_registry.get("run-1") is None
    assert cancel_registry.cancel("run-1") is False


# --- the replay block -----------------------------------------------------


def test_report_has_a_replay_block(tmp_path, monkeypatch):
    from sandboxlab.backends.base import RawResult, RunContext
    from sandboxlab.core.models import Profile, Report, ReportIsolation, ReportRequest
    from sandboxlab.report.builder import finish_report

    binary = tmp_path / "prog"
    binary.write_bytes(b"#!/bin/sh\necho ola\n")

    report = Report(
        run_id="r1",
        started_at="2026-01-01T00:00:00+00:00",
        request=ReportRequest(binary=str(binary), args=["x"], profile="strict"),
        isolation=ReportIsolation(level=1, backend="bwrap"),
    )
    ctx = RunContext(
        run_id="r1",
        workdir=tmp_path,
        sandbox_dir=tmp_path / "in",
        writable_dir=tmp_path / "work",
    )
    ctx.extra["command"] = ["bwrap", "--unshare-all", "prog"]
    ctx.extra["program_argv"] = ["/sandbox/prog", "x"]
    raw = RawResult(
        exit_code=0,
        signal=None,
        timed_out=False,
        stdout=b"ola",
        stderr=b"",
        wall_time_ms=10,
    )
    from sandboxlab.core.models import RunRequest

    report = finish_report(
        report,
        raw,
        RunRequest(binary=binary, args=["x"]),
        Profile(name="strict"),
        ctx,
    )
    assert report.replay is not None
    assert report.replay.binary_sha256
    assert report.replay.argv == ["/sandbox/prog", "x"]
    assert report.replay.command[0] == "bwrap"
    assert "sandboxlab run" in report.replay.replay
    assert "--profile strict" in report.replay.replay
    assert report.replay.profile["name"] == "strict"


# --- the streaming backend ------------------------------------------------


@pytest.mark.needs_bwrap
def test_the_output_is_written_to_the_live_log(tmp_path, monkeypatch):
    """While the program runs, the log file already has the output."""

    from sandboxlab.backends.base import RunContext
    from sandboxlab.backends.bwrap import BwrapBackend
    from sandboxlab.core import runlog
    from sandboxlab.core.models import Capabilities, Profile, RunRequest

    monkeypatch.setattr(runlog, "runs_dir", lambda: tmp_path)
    prog = tmp_path / "falar.py"
    prog.write_text(
        "import time\nprint('linha 1', flush=True)\ntime.sleep(3)\n"
        "print('linha 2', flush=True)\n"
    )
    ctx = RunContext(
        run_id="runlive",
        workdir=tmp_path,
        sandbox_dir=tmp_path / "in",
        writable_dir=tmp_path / "work",
    )
    ctx.sandbox_dir.mkdir(exist_ok=True)
    ctx.writable_dir.mkdir(exist_ok=True)
    # the staging step (the backend's execute() does it before the run)
    staged = ctx.sandbox_dir / prog.name
    staged.write_text(prog.read_text(), encoding="utf-8")
    staged.chmod(0o755)
    ctx.extra["program_argv"] = ["/usr/bin/python3", f"/sandbox/{prog.name}"]
    backend = BwrapBackend()
    req = RunRequest(binary=prog, timeout_s=20)
    profile = Profile(name="strict")
    caps = Capabilities(platform="linux", bwrap=True, bwrap_works=True)

    seen: list[str] = []

    def _watch():
        deadline = time.time() + 10
        while time.time() < deadline:
            text, _ = tail(stdout_path("runlive"))
            if text:
                seen.append(text)
                return
            time.sleep(0.2)

    watcher = threading.Thread(target=_watch, daemon=True)
    watcher.start()
    raw = backend._run_isolated(req, ctx, profile, caps)
    watcher.join(timeout=2)
    assert raw.exit_code == 0
    assert "linha 1" in raw.stdout.decode()
    # the log was readable WHILE the program was running
    assert any("linha 1" in s for s in seen), seen
    # and the file holds everything at the end
    assert "linha 2" in stdout_path("runlive").read_text()


def test_detail_levels_change_the_report(tmp_path, monkeypatch):
    """§2.1.5: brief drops output/lists; full keeps everything and says so."""
    from sandboxlab.backends.base import RawResult, RunContext
    from sandboxlab.core.models import (
        NetworkMode,
        Profile,
        Report,
        ReportIsolation,
        ReportRequest,
        RunRequest,
    )
    from sandboxlab.report import builder

    monkeypatch.setattr(builder, "save_report", lambda r: None)

    def build(detail):
        report = Report(
            run_id="d1",
            started_at="2026-01-01T00:00:00+00:00",
            request=ReportRequest(binary="/x/p", args=[], profile="strict"),
            isolation=ReportIsolation(level=1, backend="bwrap"),
        )
        raw = RawResult(
            exit_code=0,
            signal=None,
            timed_out=False,
            stdout=b"saida",
            stderr=b"err",
            wall_time_ms=5,
        )
        ctx = RunContext(
            run_id="d1",
            workdir=tmp_path,
            sandbox_dir=tmp_path,
            writable_dir=tmp_path,
        )
        return builder.finish_report(
            report,
            raw,
            RunRequest(binary="/x/p", detail=detail),
            Profile(name="strict", network=NetworkMode.NONE),
            ctx,
        )

    brief = build("brief")
    assert brief.output.stdout == "" and brief.output.truncated is True

    normal = build("normal")
    assert normal.output.stdout == "saida"

    full = build("full")
    assert full.output.stdout == "saida"
    assert any("detail=full" in w for w in full.warnings)
    assert any("syscalls não observadas" in m for m in full.monitors_unavailable)

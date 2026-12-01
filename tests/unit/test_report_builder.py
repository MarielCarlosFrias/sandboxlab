"""Report builder regressions for collection limits and exit semantics."""

import pytest

from sandboxlab.backends.base import RawResult, RunContext
from sandboxlab.core.models import (
    FileDiff,
    FileEntry,
    Profile,
    Report,
    ReportIsolation,
    ReportRequest,
    RunRequest,
    SyscallTraceRecord,
)
from sandboxlab.report import builder


def _raw(**changes):
    values = {
        "exit_code": 0,
        "signal": None,
        "timed_out": False,
        "stdout": b"short stdout",
        "stderr": b"short stderr",
        "wall_time_ms": 10,
    }
    values.update(changes)
    return RawResult(**values)


def _finish(
    tmp_path,
    monkeypatch,
    raw,
    detail="normal",
    files=None,
    trace=None,
    trace_truncated=False,
):
    monkeypatch.setattr(builder, "save_report", lambda report: None)
    binary = tmp_path / "prog"
    binary.write_bytes(b"#!/bin/sh\n")
    report = Report(
        run_id="report1",
        started_at="2026-01-01T00:00:00+00:00",
        request=ReportRequest(binary=str(binary), args=[], profile="strict"),
        isolation=ReportIsolation(level=1, backend="fake"),
    )
    ctx = RunContext(
        run_id="report1",
        workdir=tmp_path,
        sandbox_dir=tmp_path,
        writable_dir=tmp_path,
        extra={
            "fs_diff_override": files or FileDiff(),
            "syscalls_trace": trace or [],
            "syscalls_trace_truncated": trace_truncated,
        },
    )
    return builder.finish_report(
        report,
        raw,
        RunRequest(binary=binary, detail=detail),
        Profile(name="strict"),
        ctx,
    )


def test_backend_truncation_flags_survive_sanitize_and_full_is_honest(
    tmp_path, monkeypatch
):
    raw = _raw()
    raw.stdout_truncated = True
    raw.stderr_truncated = True
    report = _finish(tmp_path, monkeypatch, raw, detail="full")
    assert report.output.stdout == "short stdout"
    assert report.output.truncated is True
    warning = next(w for w in report.warnings if "detail=full" in w)
    assert "já truncaram" in warning
    assert "sem cortes nas listas" not in warning


def test_brief_marks_file_diff_truncated_when_lists_are_cut(tmp_path, monkeypatch):
    files = FileDiff(
        created=[FileEntry(path=f"f{i}") for i in range(30)],
        modified=[FileEntry(path=f"m{i}") for i in range(26)],
        deleted=[f"d{i}" for i in range(27)],
    )
    report = _finish(tmp_path, monkeypatch, _raw(), detail="brief", files=files)
    assert len(report.files.created) == 25
    assert len(report.files.modified) == 25
    assert len(report.files.deleted) == 25
    assert report.files.truncated is True


@pytest.mark.parametrize(
    ("raw", "expected_program_exit"),
    [
        (_raw(exit_code=5), 5),
        (_raw(exit_code=124), 124),
        (_raw(exit_code=None, timed_out=True, signal=9), None),
        (_raw(exit_code=-9, killed_by_limit="memory (cgroup oom_kill)"), -9),
    ],
)
def test_sandboxlab_limit_exit_code_is_independent_of_program_exit(
    tmp_path, monkeypatch, raw, expected_program_exit
):
    report = _finish(tmp_path, monkeypatch, raw)
    assert report.result.exit_code == expected_program_exit
    if raw.timed_out or raw.killed_by_limit:
        assert report.sandboxlab_exit_code == 5
    else:
        assert report.sandboxlab_exit_code == 0


def test_full_report_includes_trace_and_discloses_collection_truncation(
    tmp_path, monkeypatch
):
    record = SyscallTraceRecord(
        name="openat",
        args='AT_FDCWD, "/work/a", O_RDONLY',
        result=3,
        pid=123,
        count=2,
    )
    report = _finish(
        tmp_path,
        monkeypatch,
        _raw(),
        detail="full",
        trace=[record],
        trace_truncated=True,
    )

    assert report.syscalls_trace == [record]
    assert report.syscalls_trace_truncated is True
    warning = next(w for w in report.warnings if "detail=full" in w)
    assert "syscalls_trace" in warning
    assert not any("perfil não pede" in m for m in report.monitors_unavailable)

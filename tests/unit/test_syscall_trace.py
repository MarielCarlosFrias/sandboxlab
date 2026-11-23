"""Full syscall trace parsing and its stable report representation."""

from sandboxlab.core.models import (
    Report,
    ReportIsolation,
    ReportRequest,
    SyscallTraceRecord,
)
from sandboxlab.monitor.syscalls import parse_syscall_trace

SAMPLE = """
101 12:00:00.000001 openat(AT_FDCWD, "/work/a", O_RDONLY) = 3
101 12:00:00.000002 read(3, "a", 1) = 1
102 12:00:00.000003 read(4, "b", 1) = 1
101 12:00:00.000004 openat(AT_FDCWD, "/missing", O_RDONLY) = -1 ENOENT (No such file or directory)
101 12:00:00.000005 openat(AT_FDCWD, "/denied", O_RDONLY) = -1 EACCES (Permission denied)
101 12:00:00.000006 write(1, "ok\\n", 3) = 3
101 12:00:00.000007 exit_group(0) = ?
101 12:00:00.000008 +++ exited with 0 +++
"""


def test_parse_full_trace_aggregates_by_name_and_errno():
    records, truncated = parse_syscall_trace(SAMPLE)
    by_group = {(record.name, record.errno): record for record in records}

    assert truncated is False
    assert by_group[("read", None)].count == 2
    assert by_group[("read", None)].args == '3, "a", 1'
    assert by_group[("read", None)].result == 1
    assert by_group[("read", None)].pid == 101
    assert by_group[("openat", None)].result == 3
    assert by_group[("openat", "ENOENT")].result == -1
    assert by_group[("openat", "EACCES")].errno == "EACCES"
    assert by_group[("write", None)].count == 1
    assert by_group[("exit_group", None)].result == "?"


def test_parse_full_trace_accepts_strace_alignment_spaces():
    text = (
        "269031 write(3, \"ok\", 2) = 2\n"
        "269031 exit_group(0)                    = ?\n"
        "269031 exit(0) = 0\n"
    )
    records, truncated = parse_syscall_trace(text)
    names = {record.name for record in records}
    assert names & {"exit", "exit_group"}
    assert not truncated


def test_parse_full_trace_joins_resumed_and_retains_unfinished():
    text = """
[pid 200] read(3, "abc", 5 <unfinished ...>
[pid 200] <... read resumed>) = 5
[pid 201] close(9 <unfinished ...>
"""
    records, _ = parse_syscall_trace(text)
    by_name = {record.name: record for record in records}

    assert by_name["read"].args == '3, "abc", 5'
    assert by_name["read"].result == 5
    assert by_name["read"].pid == 200
    assert by_name["close"].result is None
    assert by_name["close"].count == 1


def test_parse_full_trace_honestly_marks_group_and_value_limits():
    text = (
        '1 openat(AT_FDCWD, "/work/a", O_RDONLY) = 3\n'
        '1 read(3, "x", 1) = 1\n'
        '1 write(1, "x", 1) = 1'
    )
    records, truncated = parse_syscall_trace(text, limit=2)
    assert len(records) == 2
    assert truncated is True

    records, truncated = parse_syscall_trace(
        '1 write(1, "abcdefgh", 8) = 8', value_limit=8
    )
    assert len(records[0].args) == 8
    assert records[0].args.endswith("…")
    assert truncated is True


def test_syscall_trace_record_roundtrips_in_existing_schema():
    report = Report(
        run_id="trace1",
        started_at="2026-01-01T00:00:00+00:00",
        request=ReportRequest(binary="/bin/true", args=[], profile="strict"),
        isolation=ReportIsolation(level=1, backend="bwrap"),
        syscalls_trace=[
            SyscallTraceRecord(
                name="write", args='1, "ok", 2', result=2, pid=123, count=4
            )
        ],
    )
    data = report.model_dump(mode="json")
    assert data["schema_version"] == "1.0"
    assert data["syscalls_trace"][0] == {
        "name": "write",
        "args": '1, "ok", 2',
        "result": 2,
        "errno": None,
        "pid": 123,
        "count": 4,
    }
    assert data["syscalls_trace_truncated"] is False
    restored = Report(**data)
    assert restored.syscalls_trace[0].count == 4

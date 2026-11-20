"""Unit tests for monitors: fs diff, network parsing, sanitization, risk."""

from sandboxlab.monitor.fs_diff import diff_snapshots, snapshot_dir
from sandboxlab.monitor.network import parse_attempts
from sandboxlab.report.sanitize import sanitize_path, sanitize_text


def test_fs_diff_created_modified_deleted(tmp_path):
    root = tmp_path / "work"
    root.mkdir()
    (root / "a.txt").write_text("um")
    before = snapshot_dir(root)
    (root / "b.txt").write_text("dois")
    (root / "a.txt").write_text("um alterado")
    after = snapshot_dir(root)

    diff = diff_snapshots(before, after)
    assert [f.path for f in diff.created] == ["b.txt"]
    assert [f.path for f in diff.modified] == ["a.txt"]
    assert diff.deleted == []

    before["gone.txt"] = (1, "abc")
    diff = diff_snapshots(before, after)
    assert "gone.txt" in diff.deleted
    assert all(len(f.sha256) == 64 for f in diff.created + diff.modified)


def test_fs_diff_ignores_symlinks(tmp_path):
    root = tmp_path / "work"
    root.mkdir()
    target = tmp_path / "alvo.txt"
    target.write_text("x")
    (root / "link").symlink_to(target)
    snap = snapshot_dir(root)
    assert "link" not in snap


STRACE_SAMPLE = """
10:00:01.123 connect(4, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("1.2.3.4")}, 16) = -1 ENETUNREACH
10:00:01.234 connect(4, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("1.2.3.4")}, 16) = -1 ENETUNREACH
10:00:02.345 sendto(5, "x", 1, 0, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("8.8.8.8")}, 16) = 1
10:00:03.456 connect(4, {sa_family=AF_INET6, sin6_port=htons(80), inet_pton(AF_INET6, "2001:db8::1")}, 28) = -1 ENETUNREACH
"""


def test_parse_attempts_aggregates():
    attempts = parse_attempts(STRACE_SAMPLE)
    by_dest = {(a.destination, a.port): a for a in attempts}
    assert by_dest[("1.2.3.4", 443)].count == 2
    assert by_dest[("8.8.8.8", 53)].count == 1
    assert by_dest[("2001:db8::1", 80)].count == 1


def test_sanitize_strips_ansi_and_controls():
    text, truncated = sanitize_text(b"ola\x1b[31m vermelho\x1b[0m\x00 fim")
    assert "\x1b" not in text and "\x00" not in text
    assert truncated is False
    assert "vermelho" in text


def test_sanitize_truncates_and_replaces_bad_utf8():
    text, truncated = sanitize_text(b"x" * 300_000, max_chars=1000)
    assert truncated
    assert len(text) < 1100
    text2, _ = sanitize_text(b"\xff\xfe ok")
    assert "ok" in text2


def test_sanitize_path():
    assert ".." not in sanitize_path("../../etc/passwd")
    assert "\n" not in sanitize_path("a\nb")


def test_risk_high_on_network_attempt_and_limit(monkeypatch, tmp_path):
    from sandboxlab.backends.base import RawResult, RunContext
    from sandboxlab.core.models import (
        NetworkAttempt,
        NetworkMode,
        Profile,
        Report,
        ReportIsolation,
        ReportRequest,
        RiskLevel,
        RunRequest,
    )
    from sandboxlab.report import builder

    monkeypatch.setattr(builder, "save_report", lambda r: None)

    report = Report(
        run_id="r1",
        started_at="2026-01-01T00:00:00+00:00",
        request=ReportRequest(binary="/bin/x", args=[], profile="strict"),
        isolation=ReportIsolation(level=1, backend="bwrap"),
    )
    raw = RawResult(
        exit_code=None,
        signal=9,
        timed_out=False,
        stdout=b"",
        stderr=b"",
        wall_time_ms=100,
        killed_by_limit="memory_or_cpu",
        network_attempts=[NetworkAttempt(destination="1.2.3.4", port=443)],
    )
    ctx = RunContext(
        run_id="r1",
        workdir=tmp_path,
        sandbox_dir=tmp_path,
        writable_dir=tmp_path,
    )
    out = builder.finish_report(
        report,
        raw,
        RunRequest(binary="/bin/x"),
        Profile(name="strict", network=NetworkMode.NONE),
        ctx,
    )
    assert out.risk.level == RiskLevel.HIGH
    assert any("rede" in r for r in out.risk.reasons)


def test_risk_low_when_quiet(monkeypatch, tmp_path):
    from sandboxlab.backends.base import RawResult, RunContext
    from sandboxlab.core.models import (
        NetworkMode,
        Profile,
        Report,
        ReportIsolation,
        ReportRequest,
        RiskLevel,
        RunRequest,
    )
    from sandboxlab.report import builder

    monkeypatch.setattr(builder, "save_report", lambda r: None)
    report = Report(
        run_id="r2",
        started_at="2026-01-01T00:00:00+00:00",
        request=ReportRequest(binary="/bin/true", args=[], profile="strict"),
        isolation=ReportIsolation(level=1, backend="bwrap"),
    )
    raw = RawResult(
        exit_code=0,
        signal=None,
        timed_out=False,
        stdout=b"ok",
        stderr=b"",
        wall_time_ms=10,
    )
    ctx = RunContext(
        run_id="r2",
        workdir=tmp_path,
        sandbox_dir=tmp_path,
        writable_dir=tmp_path,
    )
    out = builder.finish_report(
        report,
        raw,
        RunRequest(binary="/bin/true"),
        Profile(name="strict", network=NetworkMode.NONE),
        ctx,
    )
    assert out.risk.level == RiskLevel.LOW
    assert out.output.stdout == "ok"
    assert out.output.untrusted is True

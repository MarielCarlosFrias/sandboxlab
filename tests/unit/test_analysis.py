"""Unit tests for post-execution report analysis."""

import hashlib
import json
from pathlib import Path

import pytest

from sandboxlab.core.analysis import (
    MAX_REPORT_BYTES,
    compare_reports,
    load_report_reference,
    verify_report,
)
from sandboxlab.core.errors import InvalidRequestError
from sandboxlab.core.models import (
    FileDiff,
    FileEntry,
    NetworkAttempt,
    NetworkMode,
    NetworkReport,
    Report,
    ReportIsolation,
    ReportOutput,
    ReportRequest,
    ReportResult,
    ResourceReport,
    RiskLevel,
    RiskReport,
    SyscallTraceRecord,
)
from sandboxlab.report import store


def _report(run_id: str = "runA") -> Report:
    return Report(
        run_id=run_id,
        started_at="2026-01-01T00:00:00+00:00",
        duration_ms=100,
        request=ReportRequest(binary="/bin/example", args=["--flag"], profile="strict"),
        isolation=ReportIsolation(level=1, backend="bwrap"),
        result=ReportResult(exit_code=0),
        output=ReportOutput(stdout="hello stdout\n", stderr="hello stderr\n"),
        files=FileDiff(
            created=[
                FileEntry(
                    path="a.txt",
                    size_bytes=1,
                    sha256=hashlib.sha256(b"a").hexdigest(),
                ),
                FileEntry(
                    path="b.txt",
                    size_bytes=2,
                    sha256=hashlib.sha256(b"b").hexdigest(),
                ),
            ],
            modified=[
                FileEntry(
                    path="old.txt",
                    size_bytes=3,
                    sha256=hashlib.sha256(b"new").hexdigest(),
                )
            ],
            deleted=["gone.txt"],
        ),
        network=NetworkReport(
            mode=NetworkMode.ALLOW,
            attempts=[
                NetworkAttempt(
                    destination="alpha.example",
                    port=443,
                    protocol="tcp",
                    count=2,
                    bytes_sent=10,
                    bytes_received=20,
                ),
                NetworkAttempt(
                    destination="beta.example",
                    port=53,
                    protocol="udp",
                    count=3,
                    bytes_sent=30,
                    bytes_received=40,
                ),
            ],
        ),
        resources=ResourceReport(
            peak_memory_mb=12.5,
            cpu_time_ms=20,
            wall_time_ms=90,
            processes=2,
        ),
        syscalls_blocked=["ptrace (EPERM)"],
        syscalls_executed=["clone ×2", "unshare"],
        syscalls_trace=[
            SyscallTraceRecord(
                name="connect",
                args="5, {sa_family=AF_INET}",
                result=-1,
                errno="EPERM",
                pid=123,
                count=2,
            )
        ],
        files_accessed=["/work/input.txt"],
        risk=RiskReport(level=RiskLevel.LOW, reasons=["observação"]),
    )


def _clone(report: Report) -> Report:
    clone = Report.model_validate(report.model_dump(mode="json"))
    assert isinstance(clone, Report)
    return clone


def _quiet_report() -> Report:
    report = _report()
    report.files = FileDiff()
    report.files_accessed = []
    report.network = NetworkReport(mode=NetworkMode.NONE)
    report.syscalls_blocked = []
    report.syscalls_executed = []
    report.syscalls_trace = []
    report.risk = RiskReport(level=RiskLevel.LOW)
    return report


def _checks(result: dict) -> dict[str, dict]:
    return {check["id"]: check for check in result["checks"]}


def test_identical_ignores_identity_timing_and_pid_without_mutation():
    left = _report()
    right = _clone(left)
    right.run_id = "runB"
    right.started_at = "2027-02-03T04:05:06+00:00"
    right.duration_ms = 250
    right.resources.cpu_time_ms = 50
    right.resources.wall_time_ms = 990
    right.syscalls_trace[0].pid = 999
    before_left = left.model_dump(mode="json")
    before_right = right.model_dump(mode="json")

    result = compare_reports(left, right)

    assert result["schema"] == "sandboxlab.comparison/v1"
    assert (result["left_run_id"], result["right_run_id"]) == ("runA", "runB")
    assert result["complete"] is True
    assert result["same_request"] is True
    assert result["captured_behavior_equal"] is True
    assert result["identical"] is True
    assert result["classification"] == "identical"
    assert result["resources"]["delta"] == {
        "duration_ms": 150,
        "cpu_time_ms": 30,
        "wall_time_ms": 900,
        "peak_memory_mb": 0.0,
        "processes": 0,
    }
    assert left.model_dump(mode="json") == before_left
    assert right.model_dump(mode="json") == before_right
    json.dumps(result, allow_nan=False)


def test_same_behavior_with_different_request_is_not_identical():
    left = _report()
    right = _clone(left)
    right.request.args = ["--different"]

    result = compare_reports(left, right)

    assert result["same_request"] is False
    assert result["request"]["equal"] is False
    assert result["captured_behavior_equal"] is True
    assert result["identical"] is False
    assert result["classification"] == "same_behavior"


def test_different_actual_isolation_is_not_identical():
    left = _report()
    right = _clone(left)
    right.isolation.level = 0
    right.isolation.backend = "qemu"

    result = compare_reports(left, right)

    assert result["isolation"]["equal"] is False
    assert result["captured_behavior_equal"] is False
    assert result["identical"] is False
    assert result["classification"] == "changed"


def test_output_comparison_uses_hashes_and_detects_difference():
    left = _report()
    right = _clone(left)
    expected = hashlib.sha256(left.output.stdout.encode()).hexdigest()
    right.output.stdout = "different output"

    result = compare_reports(left, right)

    assert result["classification"] == "changed"
    assert result["captured_behavior_equal"] is False
    assert result["output"]["equal"] is False
    assert result["output"]["stdout"]["equal"] is False
    assert result["output"]["stdout"]["left"]["sha256"] == expected
    assert (
        result["output"]["stdout"]["left"]["sha256"]
        != result["output"]["stdout"]["right"]["sha256"]
    )
    serialized = json.dumps(result)
    assert "hello stdout" not in serialized
    assert "different output" not in serialized


@pytest.mark.parametrize(
    "field",
    ["output", "files", "files_accessed", "syscalls_trace"],
)
def test_any_truncation_makes_comparison_incomplete(field):
    left = _report()
    right = _clone(left)
    if field == "files_accessed":
        right.files_accessed_truncated = True
    elif field == "syscalls_trace":
        right.syscalls_trace_truncated = True
    else:
        getattr(right, field).truncated = True

    result = compare_reports(left, right)

    assert result["complete"] is False
    assert result["identical"] is False
    assert result["classification"] == "incomplete"
    assert result["captured_behavior_equal"] is True
    assert any(field in warning for warning in result["warnings"])


def test_divergent_schema_makes_comparison_incomplete():
    left = _report()
    right = _clone(left)
    right.schema_version = "2.0"

    result = compare_reports(left, right)

    assert result["complete"] is False
    assert result["classification"] == "incomplete"
    assert result["identical"] is False
    assert any("schema_version" in warning for warning in result["warnings"])


@pytest.mark.parametrize(
    ("attribute", "value"),
    [
        ("path", "renamed.txt"),
        ("sha256", "0" * 64),
        ("size_bytes", 999),
    ],
)
def test_file_comparison_covers_path_hash_and_size(attribute, value):
    left = _report()
    right = _clone(left)
    setattr(right.files.created[0], attribute, value)

    result = compare_reports(left, right)

    assert result["filesystem"]["equal"] is False
    assert result["captured_behavior_equal"] is False
    assert result["classification"] == "changed"


def test_file_and_monitor_group_order_does_not_change_behavior():
    left = _report()
    right = _clone(left)
    right.files.created.reverse()
    right.network.attempts.reverse()
    right.syscalls_executed.reverse()

    result = compare_reports(left, right)

    assert result["filesystem"]["equal"] is True
    assert result["network"]["equal"] is True
    assert result["syscalls"]["equal"] is True
    assert result["classification"] == "identical"


def test_network_comparison_reports_counts_and_count_delta():
    left = _report()
    right = _clone(left)
    right.network.attempts[0].count = 4

    result = compare_reports(left, right)

    network = result["network"]
    assert network["left"]["observed_attempt_count"] == 5
    assert network["right"]["observed_attempt_count"] == 7
    assert network["left"]["attempt_group_count"] == 2
    assert network["left"]["unique_destination_count"] == 2
    assert network["left"]["bytes_sent"] == 40
    assert network["left"]["bytes_received"] == 60
    assert network["count_delta"]["observed_attempt_count"] == 2
    assert network["equal"] is False
    assert result["classification"] == "changed"


def test_monitor_unavailability_is_visible_but_not_fabricated_behavior():
    left = _quiet_report()
    right = _clone(left)
    right.run_id = "runB"
    right.network.unavailable_reason = "strace indisponível"
    right.monitors_unavailable.append("strace indisponível")

    result = compare_reports(left, right)

    assert result["captured_behavior_equal"] is True
    assert result["classification"] == "identical"
    assert any("strace indisponível" in item for item in result["warnings"])


@pytest.mark.parametrize("section", ["result", "syscalls", "resources", "risk"])
def test_other_behavior_differences_are_classified_changed(section):
    left = _report()
    right = _clone(left)
    if section == "result":
        right.result.exit_code = 7
    elif section == "syscalls":
        right.syscalls_blocked.append("mount (EPERM)")
    elif section == "resources":
        right.resources.peak_memory_mb = 99.0
    else:
        right.risk.level = RiskLevel.HIGH

    result = compare_reports(left, right)

    assert result[section]["equal"] is False
    assert result["captured_behavior_equal"] is False
    assert result["classification"] == "changed"


def test_verify_all_quality_gates_pass_at_their_boundaries():
    report = _quiet_report()
    before = report.model_dump(mode="json")

    result = verify_report(
        report,
        require_exit=0,
        max_risk="low",
        forbid_network=True,
        forbid_file_changes=True,
        forbid_blocked_syscalls=True,
        max_duration_ms=100,
        max_memory_mb=12.5,
    )

    assert result["schema"] == "sandboxlab.verification/v1"
    assert result["run_id"] == "runA"
    assert result["ok"] is True
    assert len(result["checks"]) == 7
    assert all(check["ok"] for check in result["checks"])
    assert all(
        set(check) == {"id", "ok", "expected", "actual", "message"}
        for check in result["checks"]
    )
    assert any("diff observado" in item for item in result["warnings"])
    assert report.model_dump(mode="json") == before
    json.dumps(result, allow_nan=False)


def test_verify_quality_gates_fail_with_observed_actual_values():
    report = _report()
    report.risk.level = RiskLevel.HIGH

    result = verify_report(
        report,
        require_exit=1,
        max_risk="medium",
        forbid_network=True,
        forbid_file_changes=True,
        forbid_blocked_syscalls=True,
        max_duration_ms=99,
        max_memory_mb=12.4,
    )

    checks = _checks(result)
    assert result["ok"] is False
    assert len(checks) == 7
    assert not any(check["ok"] for check in checks.values())
    assert checks["exit_code"]["actual"] == 0
    assert checks["max_risk"]["actual"] == "high"
    assert checks["network_forbidden"]["actual"] == 5
    assert checks["file_changes_forbidden"]["actual"] == 4
    assert checks["blocked_syscalls_forbidden"]["actual"] == 1
    assert checks["max_duration_ms"]["actual"] == 100
    assert checks["max_memory_mb"]["actual"] == 12.5


def test_verify_without_rules_is_an_explicit_failure():
    result = verify_report(_quiet_report())

    assert result["ok"] is False
    assert result["checks"] == [
        {
            "id": "rules_present",
            "ok": False,
            "expected": True,
            "actual": False,
            "message": result["checks"][0]["message"],
        }
    ]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_risk": "critical"},
        {"max_risk": ""},
        {"max_duration_ms": -1},
        {"max_duration_ms": 1.5},
        {"max_duration_ms": True},
        {"max_memory_mb": -0.1},
        {"max_memory_mb": float("nan")},
        {"max_memory_mb": float("inf")},
        {"max_memory_mb": 10**1000},
        {"max_memory_mb": True},
    ],
)
def test_verify_rejects_invalid_rules(kwargs):
    with pytest.raises(InvalidRequestError):
        verify_report(_quiet_report(), **kwargs)


def test_verify_warns_about_truncated_and_unavailable_evidence():
    report = _quiet_report()
    report.files.truncated = True
    report.network.unavailable_reason = "sem strace"
    report.monitors_unavailable.append("sem strace")

    result = verify_report(report, forbid_network=True, forbid_file_changes=True)

    assert result["ok"] is True
    assert any("truncada" in item for item in result["warnings"])
    assert any("sem strace" in item for item in result["warnings"])
    assert any("apenas o diff observado" in item for item in result["warnings"])


def test_load_alphanumeric_run_id_uses_report_store(monkeypatch):
    expected = _report("abcXYZ019")
    calls = []

    def fake_load(run_id):
        calls.append(run_id)
        return expected

    monkeypatch.setattr(store, "load_report", fake_load)

    assert load_report_reference("abcXYZ019") is expected
    assert calls == ["abcXYZ019"]


@pytest.mark.parametrize("use_path", [False, True])
def test_load_json_file_returns_real_report(tmp_path, use_path):
    expected = _report()
    target = tmp_path / "report.json"
    target.write_text(expected.model_dump_json(), encoding="utf-8")
    reference = Path(target) if use_path else str(target)

    loaded = load_report_reference(reference)

    assert isinstance(loaded, Report)
    assert loaded.model_dump(mode="json") == expected.model_dump(mode="json")


def test_path_object_supports_alphanumeric_json_filename(tmp_path):
    target = tmp_path / "abc123"
    target.write_text(_report().model_dump_json(), encoding="utf-8")

    assert load_report_reference(target).run_id == "runA"


def test_load_rejects_symlink(tmp_path):
    target = tmp_path / "report.json"
    target.write_text(_report().model_dump_json(), encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(target)

    with pytest.raises(InvalidRequestError, match="symlinks"):
        load_report_reference(link)


@pytest.mark.parametrize("kind", ["directory", "missing"])
def test_load_rejects_non_files(tmp_path, kind):
    reference = tmp_path / kind
    if kind == "directory":
        reference.mkdir()

    with pytest.raises(InvalidRequestError, match="Relatório"):
        load_report_reference(reference)


def test_load_rejects_oversized_file_before_reading(tmp_path):
    target = tmp_path / "huge.json"
    with target.open("wb") as handle:
        handle.truncate(MAX_REPORT_BYTES + 1)

    with pytest.raises(InvalidRequestError, match="32 MiB"):
        load_report_reference(target)


def test_load_rejects_malformed_json_clearly(tmp_path):
    target = tmp_path / "broken.json"
    target.write_text("{not json", encoding="utf-8")

    with pytest.raises(InvalidRequestError, match="JSON inválido"):
        load_report_reference(target)


def test_load_rejects_invalid_report_schema_clearly(tmp_path):
    target = tmp_path / "invalid.json"
    target.write_text('{"run_id": "missing-required-fields"}', encoding="utf-8")

    with pytest.raises(InvalidRequestError, match="schema de relatório inválido"):
        load_report_reference(target)

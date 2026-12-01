"""CLI contract for comparison and post-execution verification."""

import json

from typer.testing import CliRunner

from sandboxlab.cli.main import app

runner = CliRunner()


def test_compare_json_and_require_identical_exit(monkeypatch):
    result = {
        "classification": "changed",
        "complete": True,
        "identical": False,
        "warnings": ["not proof"],
    }
    monkeypatch.setattr(
        "sandboxlab.core.analysis.load_report_reference", lambda reference: reference
    )
    monkeypatch.setattr(
        "sandboxlab.core.analysis.compare_reports", lambda left, right: result
    )
    compared = runner.invoke(app, ["runs", "compare", "base", "new", "--json"])
    assert compared.exit_code == 0
    assert json.loads(compared.stdout)["classification"] == "changed"

    required = runner.invoke(
        app,
        ["runs", "compare", "base", "new", "--require-identical", "--json"],
    )
    assert required.exit_code == 1
    assert json.loads(required.stdout)["identical"] is False


def test_verify_json_failure_still_is_machine_readable(monkeypatch):
    captured = {}

    def fake_verify(report, **kwargs):
        captured.update(kwargs)
        return {
            "run_id": report,
            "ok": False,
            "checks": [{"id": "exit_code", "ok": False, "message": "exit != 0"}],
            "warnings": [],
        }

    monkeypatch.setattr(
        "sandboxlab.core.analysis.load_report_reference", lambda reference: reference
    )
    monkeypatch.setattr("sandboxlab.core.analysis.verify_report", fake_verify)
    verified = runner.invoke(
        app,
        [
            "runs",
            "verify",
            "run1",
            "--require-exit",
            "0",
            "--max-risk",
            "low",
            "--forbid-network",
            "--forbid-file-changes",
            "--forbid-blocked-syscalls",
            "--max-duration-ms",
            "100",
            "--max-memory-mb",
            "64",
            "--json",
        ],
    )
    assert verified.exit_code == 1
    assert json.loads(verified.stdout)["ok"] is False
    assert captured["require_exit"] == 0
    assert captured["forbid_network"] is True
    assert captured["forbid_file_changes"] is True
    assert captured["forbid_blocked_syscalls"] is True
    assert captured["max_duration_ms"] == 100
    assert captured["max_memory_mb"] == 64.0

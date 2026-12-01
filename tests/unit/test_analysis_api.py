"""Authenticated API for run comparison and quality gates."""

from fastapi.testclient import TestClient

from sandboxlab.api import app as api_app
from sandboxlab.core.models import Report, ReportIsolation, ReportRequest
from sandboxlab.report import store


def _report(run_id: str, *, exit_code: int = 0) -> Report:
    report = Report(
        run_id=run_id,
        started_at="2026-01-01T00:00:00+00:00",
        request=ReportRequest(binary="/x/prog", args=[], profile="strict"),
        isolation=ReportIsolation(level=1, backend="bwrap"),
    )
    report.result.exit_code = exit_code
    report.output.stdout = "same"
    return report


def _client(tmp_path, monkeypatch):
    monkeypatch.setattr(api_app, "token_path", lambda: tmp_path / "api_token")
    monkeypatch.setattr(store, "runs_dir", lambda: tmp_path / "runs")
    for run_id in ("base1", "new2"):
        store.save_report(_report(run_id))
    return TestClient(api_app.create_app())


def _headers():
    return {"X-API-Token": api_app.token_path().read_text()}


def test_compare_and_verify_api(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    assert client.get("/runs/compare?left=base1&right=new2").status_code == 401
    assert client.post("/runs/base1/verify", json={}).status_code == 401

    compared = client.get("/runs/compare?left=base1&right=new2", headers=_headers())
    assert compared.status_code == 200
    assert compared.json()["identical"] is True
    assert compared.json()["complete"] is True

    verified = client.post(
        "/runs/base1/verify",
        json={
            "require_exit": 0,
            "max_risk": "low",
            "forbid_network": True,
            "forbid_file_changes": True,
        },
        headers=_headers(),
    )
    assert verified.status_code == 200
    assert verified.json()["ok"] is True

    failed = client.post(
        "/runs/base1/verify", json={"require_exit": 1}, headers=_headers()
    )
    assert failed.status_code == 200
    assert failed.json()["ok"] is False
    client.close()


def test_verify_api_rejects_missing_report_and_invalid_rule(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    missing = client.post(
        "/runs/missing/verify", json={"require_exit": 0}, headers=_headers()
    )
    assert missing.status_code == 404
    invalid = client.post(
        "/runs/base1/verify", json={"max_risk": "impossible"}, headers=_headers()
    )
    assert invalid.status_code == 400
    no_rules = client.post("/runs/base1/verify", json={}, headers=_headers())
    assert no_rules.status_code == 200
    assert no_rules.json()["ok"] is False
    client.close()

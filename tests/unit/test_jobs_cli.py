"""Jobs CLI: submissão inerte, persistência, auditoria e worker idle."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest
from typer.testing import CliRunner

from sandboxlab.cli.jobs import jobs_app
from sandboxlab.core import config
from sandboxlab.core.jobs import JobStatus, JobStore
from sandboxlab.core.models import Report, ReportIsolation, ReportRequest


@pytest.fixture
def local_data(tmp_path, monkeypatch):
    path = tmp_path / "data"
    monkeypatch.setattr(config, "data_dir", lambda: path)
    return path


def invoke(args, expected=0):
    result = CliRunner().invoke(jobs_app, args)
    assert result.exit_code == expected, result.output
    return result


def submit(binary="/fake/program"):
    result = invoke(["submit", binary, "--profile", "strict", "--json"])
    return json.loads(result.stdout)


def test_submit_does_not_start_worker_and_work_drains_then_idles(
    local_data, monkeypatch
):
    from sandboxlab.core import engine
    from sandboxlab.core.job_runner import JobRunner

    def no_background_start(self):
        raise AssertionError("CLI submit/work não deve criar worker em background")

    monkeypatch.setattr(JobRunner, "start", no_background_start)
    calls = []

    def fake_run(request, run_id=None):
        calls.append((request.binary, run_id))
        report = Report(
            run_id=run_id,
            started_at=datetime.now(UTC).isoformat(),
            request=ReportRequest(
                binary=str(request.binary), args=request.args, profile=request.profile
            ),
            isolation=ReportIsolation(level=1, backend="fake"),
        )
        report.output.stdout = "done"
        return report

    monkeypatch.setattr(engine, "run", fake_run)
    created = submit()
    assert created["status"] == "queued"
    assert calls == []

    store = JobStore(local_data / "jobs.db")
    assert store.get(created["id"]).status is JobStatus.QUEUED
    listed = json.loads(invoke(["list", "--status", "queued", "--json"]).stdout)
    assert [job["id"] for job in listed] == [created["id"]]
    assert (
        json.loads(invoke(["show", created["id"], "--json"]).stdout)["report"] is None
    )

    drained = json.loads(invoke(["work", "--json"]).stdout)
    assert drained["processed"] == 1
    assert drained["jobs"][0]["status"] == "succeeded"
    assert str(calls[0][0]) == created["request"]["binary"]
    assert calls[0][1] == created["id"]
    assert store.get(created["id"]).report["output"]["stdout"] == "done"

    events = json.loads(invoke(["events", created["id"], "--json"]).stdout)
    assert [event["action"] for event in events] == [
        "created",
        "transition",
        "transition",
    ]
    audited = json.loads(invoke(["audit", "--json"]).stdout)
    assert len(audited) == 3
    assert store.verify_audit()

    idle = json.loads(invoke(["work", "--json"]).stdout)
    assert idle == {"processed": 0, "jobs": []}
    assert len(calls) == 1


def test_cancel_persists_and_worker_skips_cancelled_job(local_data, monkeypatch):
    from sandboxlab.core import engine

    calls = []
    monkeypatch.setattr(engine, "run", lambda *args, **kwargs: calls.append(args))
    created = submit()
    cancelled = json.loads(
        invoke(["cancel", created["id"], "--reason", "not needed", "--json"]).stdout
    )
    assert cancelled["status"] == "cancelled"
    assert cancelled["reason"] == "not needed"
    assert (
        JobStore(local_data / "jobs.db").get(created["id"]).status
        is JobStatus.CANCELLED
    )
    assert json.loads(invoke(["work", "--json"]).stdout)["processed"] == 0
    assert calls == []
    # Cancelamento é idempotente e preserva a razão original.
    again = json.loads(invoke(["cancel", created["id"], "--json"]).stdout)
    assert again["reason"] == "not needed"


def test_request_file_and_local_cli_need_no_api_auth(local_data, tmp_path, monkeypatch):
    from sandboxlab.core import engine

    monkeypatch.setattr(
        engine,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("submit não pode executar")
        ),
    )
    request_path = tmp_path / "request.json"
    request_path.write_text(
        json.dumps({"binary": "/fake/from-file", "args": ["x"], "profile": "strict"}),
        encoding="utf-8",
    )
    created = json.loads(
        invoke(["submit", "--request", str(request_path), "--json"]).stdout
    )
    assert created["request"]["args"] == ["x"]
    assert created["status"] == "queued"
    assert not (local_data / "api_token").exists()
    # Não há token, headers ou servidor REST no caminho da CLI local.
    assert json.loads(invoke(["list", "--json"]).stdout)[0]["id"] == created["id"]

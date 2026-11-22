"""Authenticated API tests for durable asynchronous jobs (fake engine only)."""

from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from datetime import UTC, datetime

import pytest

fastapi = pytest.importorskip("fastapi", reason="extra [api] não instalado")

from fastapi.testclient import TestClient

from sandboxlab.api import app as api_app
from sandboxlab.core.job_runner import JobRunner
from sandboxlab.core.jobs import JobStatus, JobStore
from sandboxlab.core.models import Report, ReportIsolation, ReportRequest


def _report(request, run_id=None):
    report = Report(
        run_id=run_id or "synchronous",
        started_at=datetime.now(UTC).isoformat(),
        request=ReportRequest(
            binary=str(request.binary),
            args=request.args,
            profile=request.profile or "strict",
        ),
        isolation=ReportIsolation(level=1, backend="fake"),
    )
    report.output.stdout = "api job result"
    return report


@pytest.fixture
def client_factory(tmp_path, monkeypatch):
    monkeypatch.setattr(api_app, "token_path", lambda: tmp_path / "api_token")

    @contextmanager
    def make_client(core_run=_report, *, store=None, autostart=True):
        runner = JobRunner(
            store or JobStore(tmp_path / "jobs.db"),
            core_run,
            poll_interval=0.01,
            autostart=autostart,
        )
        app = api_app.create_app(job_runner=runner)
        try:
            with TestClient(app) as client:
                yield client, runner
        finally:
            runner.close(cancel=True, wait=True, timeout=1)

    return make_client


def _auth(client):
    token = api_app.token_path().read_text(encoding="utf-8").strip()
    return {"X-API-Token": token}


def _wait_api_status(client, job_id, status, timeout=3):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        response = client.get(f"/jobs/{job_id}", headers=_auth(client))
        assert response.status_code == 200
        if response.json()["status"] == status:
            return response.json()
        time.sleep(0.01)
    pytest.fail(f"job {job_id} did not reach {status}: {response.json()}")


def test_warm_pool_flag_is_forwarded(client_factory):
    seen = []

    def check(request, **kwargs):
        seen.append(request.warm_pool)
        return _report(request)

    with client_factory(check) as (client, _runner):
        response = client.post(
            "/jobs",
            json={"binary": "/fake", "warm_pool": True},
            headers=_auth(client),
        )
        assert response.status_code == 202
        job_id = response.json()["id"]
        _wait_api_status(client, job_id, "succeeded")
        assert seen == [True]


def test_submit_get_report_events_and_auth(client_factory):
    with client_factory() as (client, runner):
        assert client.post("/jobs", json={"binary": "/fake"}).status_code == 401
        assert client.get("/jobs/unknown").status_code == 401
        assert client.post("/jobs/unknown/cancel").status_code == 401
        assert client.get("/jobs/unknown/events").status_code == 401

        response = client.post(
            "/jobs",
            json={"binary": "/fake/program", "args": ["x"], "profile": "strict"},
            headers=_auth(client),
        )
        assert response.status_code == 202
        submitted = response.json()
        assert submitted["status"] == "queued"
        assert submitted["profile"] == "strict"
        assert submitted["report"] is None
        assert runner.store.get(submitted["id"]).request["args"] == ["x"]

        finished = _wait_api_status(client, submitted["id"], "succeeded")
        assert finished["report"]["run_id"] == submitted["id"]
        assert finished["report"]["output"]["stdout"] == "api job result"
        assert finished["finished_at"] is not None

        token = api_app.token_path().read_text(encoding="utf-8").strip()
        events_response = client.get(
            f"/jobs/{submitted['id']}/events",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert events_response.status_code == 200
        events = events_response.json()
        assert [event["action"] for event in events] == [
            "created",
            "transition",
            "transition",
        ]
        assert all(len(event["hash"]) == 64 for event in events)
        assert runner.store.verify_audit() is True

        terminal_cancel = client.post(
            f"/jobs/{submitted['id']}/cancel", headers=_auth(client)
        )
        assert terminal_cancel.status_code == 409


def test_cancel_endpoint_signals_running_core_and_exposes_audit(client_factory):
    started = threading.Event()
    observed_cancel = threading.Event()

    def cancellable(request, run_id=None, **kwargs):
        started.set()
        assert request.cancel_event is not None
        assert request.cancel_event.wait(2)
        observed_cancel.set()
        return _report(request, run_id)

    with client_factory(cancellable) as (client, runner):
        response = client.post(
            "/jobs", json={"binary": "/fake/slow"}, headers=_auth(client)
        )
        job_id = response.json()["id"]
        assert started.wait(1)
        _wait_api_status(client, job_id, "running")

        cancelled = client.post(f"/jobs/{job_id}/cancel", headers=_auth(client))
        assert cancelled.status_code == 200
        assert cancelled.json()["status"] == "cancelled"
        assert cancelled.json()["reason"] == "cancelled through API"
        assert observed_cancel.wait(1)
        runner.close(wait=True, timeout=1)

        assert _wait_api_status(client, job_id, "cancelled")["report"] is None
        events = client.get(f"/jobs/{job_id}/events", headers=_auth(client)).json()
        assert events[-1]["action"] == "cancelled"
        assert events[-1]["details"] == {"reason": "cancelled through API"}
        assert runner.store.get(job_id).status is JobStatus.CANCELLED


def test_missing_jobs_and_request_validation(client_factory):
    with client_factory() as (client, _):
        for method, path in (
            ("GET", "/jobs/missing"),
            ("POST", "/jobs/missing/cancel"),
            ("GET", "/jobs/missing/events"),
        ):
            response = client.request(method, path, headers=_auth(client))
            assert response.status_code == 404

        invalid = client.post(
            "/jobs", json={"binary": "/fake", "timeout_s": 0}, headers=_auth(client)
        )
        assert invalid.status_code == 422
        invalid = client.post(
            "/jobs", json={"binary": "/fake", "network": "wifi"}, headers=_auth(client)
        )
        assert invalid.status_code == 422
        invalid = client.post(
            "/jobs", json={"binary": "/fake", "unknown": True}, headers=_auth(client)
        )
        assert invalid.status_code == 422


def test_queue_quota_is_http_429(client_factory, tmp_path):
    store = JobStore(tmp_path / "quota.db", max_queued=1)
    with client_factory(store=store, autostart=False) as (client, _):
        first = client.post("/jobs", json={"binary": "/fake"}, headers=_auth(client))
        assert first.status_code == 202
        second = client.post("/jobs", json={"binary": "/fake"}, headers=_auth(client))
        assert second.status_code == 429
        assert "queued limit" in second.json()["detail"]


def test_post_run_remains_synchronous_and_does_not_create_job(
    client_factory, monkeypatch
):
    from sandboxlab.core import engine

    monkeypatch.setattr(engine, "run", _report)
    with client_factory() as (client, runner):
        response = client.post(
            "/run", json={"binary": "/fake/sync"}, headers=_auth(client)
        )
        assert response.status_code == 200
        assert response.json()["run_id"] == "synchronous"
        assert response.json()["output"]["stdout"] == "api job result"
        assert "status" not in response.json()
        assert runner.store.list() == []

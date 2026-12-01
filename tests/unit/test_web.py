"""Adversarial tests for the reusable local web console."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

fastapi = pytest.importorskip("fastapi", reason="extra [api] não instalado")

from fastapi import FastAPI
from fastapi.testclient import TestClient

from sandboxlab.core.artifacts import ArtifactStore
from sandboxlab.core.job_runner import JobRunner
from sandboxlab.core.jobs import JobStatus, JobStore
from sandboxlab.web.app import CONTENT_SECURITY_POLICY, create_web_app

TOKEN = "web-test-token"
AUTH = {"X-API-Token": TOKEN}


def _request():
    return {
        "binary": "/home/host/secret-binary",
        "args": ["--file", "/home/host/secret-input"],
        "input_files": ["/home/host/secret-input"],
        "profile": "strict",
    }


def _report(job_id):
    return {
        "run_id": job_id,
        "started_at": "2026-01-01T00:00:00Z",
        "duration_ms": 12,
        "request": _request(),
        "result": {"exit_code": 0, "timed_out": False},
        "resources": {"wall_time_ms": 12, "processes": 1},
        "risk": {"level": "low", "reasons": ["read /home/host/secret"]},
        "isolation": {"level": 1, "backend": "fake"},
        "output": {
            "stdout": "<img src=x onerror=alert('stdout')>",
            "stderr": "</script><script>alert('stderr')</script>",
            "truncated": False,
        },
        "replay": {"command": ["/home/host/secret-binary"], "argv": []},
    }


@pytest.fixture
def console(tmp_path):
    jobs = JobStore(tmp_path / "jobs.db")
    queued = jobs.create(_request(), profile="strict")
    running = jobs.create(_request(), profile="strict")
    jobs.transition(running.id, JobStatus.RUNNING)
    succeeded = jobs.create(_request(), profile="strict")
    jobs.transition(succeeded.id, JobStatus.RUNNING)
    jobs.transition(succeeded.id, JobStatus.SUCCEEDED, report=_report(succeeded.id))
    failed = jobs.create(_request(), profile="strict")
    jobs.transition(failed.id, JobStatus.RUNNING)
    jobs.transition(
        failed.id, JobStatus.FAILED, reason="failed at /home/host/secret-reason"
    )
    cancelled = jobs.create(_request(), profile="strict")
    jobs.cancel(cancelled.id, reason="/home/host/secret-cancel-reason")

    runner = JobRunner(jobs, autostart=False, recover=False)
    artifacts = ArtifactStore(
        tmp_path / "artifacts",
        max_size=8,
        max_total_size=100,
        max_per_job=5,
        chunk_size=2,
    )
    app = create_web_app(job_runner=runner, artifact_store=artifacts, token=TOKEN)
    try:
        with TestClient(app) as client:
            yield {
                "client": client,
                "app": app,
                "runner": runner,
                "jobs": jobs,
                "artifacts": artifacts,
                "ids": {
                    "queued": queued.id,
                    "running": running.id,
                    "succeeded": succeeded.id,
                    "failed": failed.id,
                    "cancelled": cancelled.id,
                },
            }
    finally:
        runner.close()


def test_static_dashboard_csp_and_security_headers(console):
    client = console["client"]
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["Content-Security-Policy"] == CONTENT_SECURITY_POLICY
    assert "default-src 'none'" in response.headers["Content-Security-Policy"]
    assert "unsafe-inline" not in response.headers["Content-Security-Policy"]
    assert "unsafe-eval" not in response.headers["Content-Security-Policy"]
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Content-Type"].startswith("text/html")
    assert re.search(r"\son[a-z]+\s*=", response.text, re.IGNORECASE) is None
    assert "http://" not in response.text and "https://" not in response.text
    assert 'style="' not in response.text

    for path, mime in (
        ("/static/app.js", "application/javascript"),
        ("/static/app.css", "text/css"),
    ):
        asset = client.get(path)
        assert asset.status_code == 200
        assert asset.headers["Content-Type"].startswith(mime)
        assert asset.headers["X-Content-Type-Options"] == "nosniff"


def test_javascript_uses_text_only_rendering_and_no_inline_handlers(console):
    source = console["client"].get("/static/app.js").text
    for forbidden in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "setTimeout(String",
        "?token=",
        "localStorage",
    ):
        assert forbidden not in source
    assert ".textContent" in source
    assert "addEventListener" in source
    assert "X-API-Token" in source
    assert "createObjectURL" in source


def test_css_has_all_states_accessibility_and_responsive_layout(console):
    css = console["client"].get("/static/app.css").text
    for status in ("queued", "running", "succeeded", "failed", "cancelled"):
        assert ".status-" + status in css
        assert f'value="{status}"' in console["client"].get("/").text
    assert "@media (max-width:" in css
    assert ":focus-visible" in css
    assert "[hidden]" in css
    assert "@import" not in css and "url(" not in css


def test_every_data_and_mutation_endpoint_requires_auth(console):
    client = console["client"]
    job_id = console["ids"]["queued"]
    artifact = console["artifacts"].upload(job_id, "secret.txt", b"data")
    cases = [
        ("GET", "/jobs"),
        ("GET", f"/jobs/{job_id}"),
        ("GET", f"/jobs/{job_id}/logs"),
        ("GET", f"/jobs/{job_id}/events"),
        ("GET", f"/jobs/{job_id}/artifacts"),
        ("POST", f"/jobs/{job_id}/cancel"),
        ("POST", f"/jobs/{job_id}/artifacts?name=x.bin"),
        ("GET", f"/artifacts/{artifact.id}/download"),
    ]
    for method, path in cases:
        response = client.request(method, path)
        assert response.status_code == 401, (method, path)
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        response = client.request(method, path, headers={"X-API-Token": "wrong"})
        assert response.status_code == 401, (method, path)
    assert client.get("/jobs", headers=AUTH).status_code == 200
    assert (
        client.get("/jobs", headers={"Authorization": f"Bearer {TOKEN}"}).status_code
        == 200
    )


def test_jobs_show_all_states_without_host_paths(console):
    response = console["client"].get("/jobs", headers=AUTH)
    assert response.status_code == 200
    jobs = response.json()
    assert {job["status"] for job in jobs} == {
        "queued",
        "running",
        "succeeded",
        "failed",
        "cancelled",
    }
    assert "/home/host" not in response.text
    assert "secret-binary" not in response.text
    assert all("request" not in job and "reason" not in job for job in jobs)
    filtered = console["client"].get("/jobs?status=running", headers=AUTH)
    assert [job["status"] for job in filtered.json()] == ["running"]
    assert (
        console["client"].get("/jobs?status=invalid", headers=AUTH).status_code == 400
    )


def test_detail_report_projection_and_artifact_report_link(console):
    client = console["client"]
    job_id = console["ids"]["succeeded"]
    artifact = console["artifacts"].upload(job_id, "report.txt", b"result")
    response = client.get(f"/jobs/{job_id}", headers=AUTH)
    assert response.status_code == 200
    data = response.json()
    assert data["report"]["run_id"] == job_id
    assert data["report"]["result"]["exit_code"] == 0
    assert "request" not in data["report"]
    assert "replay" not in data["report"]
    assert "output" not in data["report"]
    assert data["report"]["risk"] == {"level": "low"}
    assert data["artifacts"][0]["id"] == artifact.id
    assert data["artifacts"][0]["report_id"] == job_id
    linked = client.get(f"/jobs/{job_id}/artifacts", headers=AUTH).json()
    assert linked[0]["job_id"] == job_id
    assert linked[0]["report_id"] == job_id
    assert "/home/host" not in response.text


def test_logs_return_untrusted_xss_as_json_not_html(console):
    client = console["client"]
    job_id = console["ids"]["succeeded"]
    response = client.get(f"/jobs/{job_id}/logs", headers=AUTH)
    assert response.status_code == 200
    assert response.headers["Content-Type"].startswith("application/json")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    data = response.json()
    assert data["untrusted"] is True
    assert data["done"] is True
    assert data["stdout"] == "<img src=x onerror=alert('stdout')>"
    assert data["stderr"] == "</script><script>alert('stderr')</script>"
    assert json.loads(response.text)["stdout"] == data["stdout"]


def test_live_log_offsets_and_terminal_flag(console):
    from sandboxlab.core.runlog import ensure_run_dir, stderr_path, stdout_path

    client = console["client"]
    job_id = console["ids"]["running"]
    ensure_run_dir(job_id)
    stdout_path(job_id).write_bytes(b"abcdef")
    stderr_path(job_id).write_bytes(b"warning")
    response = client.get(f"/jobs/{job_id}/logs?offset=2&limit=3", headers=AUTH)
    data = response.json()
    assert data["stdout"] == "cde"
    assert data["stderr"] == "rni"
    assert data["offsets"] == {"stdout": 5, "stderr": 5}
    assert data["done"] is False


def test_events_keep_audit_but_remove_free_form_path_reasons(console):
    client = console["client"]
    failed = client.get(f"/jobs/{console['ids']['failed']}/events", headers=AUTH)
    assert failed.status_code == 200
    assert len(failed.json()) == 3
    assert failed.json()[-1]["details"] == {"from": "running", "to": "failed"}
    assert "secret-reason" not in failed.text
    assert all(len(event["hash"]) == 64 for event in failed.json())


def test_cancellation_and_terminal_conflict(console):
    client = console["client"]
    queued = console["ids"]["queued"]
    response = client.post(f"/jobs/{queued}/cancel", headers=AUTH)
    assert response.status_code == 200
    assert response.json()["status"] == "cancelled"
    events = client.get(f"/jobs/{queued}/events", headers=AUTH).json()
    assert events[-1]["action"] == "cancelled"
    assert events[-1]["details"] == {}
    terminal = client.post(f"/jobs/{console['ids']['succeeded']}/cancel", headers=AUTH)
    assert terminal.status_code == 409


def test_stream_upload_sanitizes_name_and_download_is_verified(console):
    client = console["client"]
    job_id = console["ids"]["queued"]
    response = client.post(
        f"/jobs/{job_id}/artifacts?name=../../<script>.txt",
        headers={**AUTH, "Content-Type": "text/plain"},
        content=b"abc",
    )
    assert response.status_code == 201, response.text
    artifact = response.json()
    assert artifact["name"] == "_script_.txt"
    assert artifact["size"] == 3
    assert len(artifact["sha256"]) == 64
    assert "path" not in artifact

    downloaded = client.get(f"/artifacts/{artifact['id']}/download", headers=AUTH)
    assert downloaded.status_code == 200
    assert downloaded.content == b"abc"
    assert downloaded.headers["Content-Length"] == "3"
    assert downloaded.headers["Content-Type"].startswith("text/plain")
    assert downloaded.headers["X-Artifact-SHA256"] == artifact["sha256"]
    assert downloaded.headers["Content-Disposition"] == (
        'attachment; filename="_script_.txt"'
    )
    assert downloaded.headers["Content-Security-Policy"] == CONTENT_SECURITY_POLICY
    actions = [
        event.action for event in console["artifacts"].audit(artifact_id=artifact["id"])
    ]
    assert actions == ["uploaded", "downloaded"]


def test_download_traversal_and_static_traversal_do_not_read_host(console, tmp_path):
    secret = tmp_path / "secret"
    secret.write_bytes(b"do not expose")
    for path in (
        "/artifacts/..%2F..%2Fsecret/download",
        "/artifacts/..%5C..%5Csecret/download",
        "/artifacts/not-a-valid-id/download",
        "/static/%2e%2e%2fapp.py",
    ):
        response = console["client"].get(path, headers=AUTH)
        assert response.status_code == 404, path
        assert "do not expose" not in response.text
        assert str(tmp_path) not in response.text
    assert secret.read_bytes() == b"do not expose"


def test_upload_declared_and_actual_size_limits(console):
    client = console["client"]
    job_id = console["ids"]["queued"]
    too_large = client.post(
        f"/jobs/{job_id}/artifacts?name=large.bin",
        headers=AUTH,
        content=b"123456789",
    )
    assert too_large.status_code == 413
    misleading = client.post(
        f"/jobs/{job_id}/artifacts?name=large.bin",
        headers={**AUTH, "Content-Length": "1"},
        content=b"123456789",
    )
    assert misleading.status_code == 413
    assert console["artifacts"].list() == []
    assert str(console["artifacts"].root) not in misleading.text


def test_corrupted_download_fails_before_sending_bytes(console):
    client = console["client"]
    job_id = console["ids"]["queued"]
    artifact = console["artifacts"].upload(job_id, "data.bin", b"good")
    blob = Path(console["artifacts"].root) / "blobs" / f"{artifact.id}.bin"
    blob.write_bytes(b"evil")
    response = client.get(f"/artifacts/{artifact.id}/download", headers=AUTH)
    assert response.status_code == 410
    assert response.content != b"evil"
    assert str(blob) not in response.text


def test_missing_resources_and_invalid_uploads_are_controlled_errors(console):
    client = console["client"]
    assert client.get("/jobs/missing", headers=AUTH).status_code == 404
    assert client.get("/jobs/missing/logs", headers=AUTH).status_code == 404
    assert client.get("/jobs/missing/events", headers=AUTH).status_code == 404
    assert (
        client.get(f"/artifacts/{'a' * 32}/download", headers=AUTH).status_code == 404
    )
    job_id = console["ids"]["queued"]
    assert (
        client.post(f"/jobs/{job_id}/artifacts", headers=AUTH, content=b"x").status_code
        == 400
    )
    assert (
        client.post(
            f"/jobs/{job_id}/artifacts?name=..", headers=AUTH, content=b"x"
        ).status_code
        == 400
    )
    assert client.post(
        f"/jobs/{job_id}/artifacts?name=x.bin",
        headers={**AUTH, "Content-Type": "text/plain\r\nX-Bad: yes"},
        content=b"x",
    ).status_code in (400, 422)


def test_app_can_be_mounted_without_changing_api(console):
    parent = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    parent.mount("/web", console["app"])
    with TestClient(parent) as client:
        assert client.get("/web/").status_code == 200
        assert client.get("/web/static/app.js").status_code == 200
        assert client.get("/web/jobs").status_code == 401
        response = client.get("/web/jobs", headers=AUTH)
        assert response.status_code == 200
        assert len(response.json()) == 5

"""API endpoints backing the advanced visual console."""

from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

from sandboxlab.api import app as api_app
from sandboxlab.core.jobs import JobStatus, JobStore
from sandboxlab.core.models import RunRequest
from sandboxlab.core.subagents import SubagentRegistry
from sandboxlab.policy import Action, Decision, Policy, PolicyRule


def _client(tmp_path, policy=None):
    api_app.token_path = lambda: tmp_path / "api_token"
    runner = api_app.JobRunner(JobStore(tmp_path / "jobs.db"))
    app = api_app.create_app(
        job_runner=runner,
        agent_registry=SubagentRegistry(tmp_path / "agents"),
        policy=policy,
    )
    return TestClient(app)


def _headers(tmp_path):
    return {"X-API-Token": api_app.token_path().read_text()}


def test_system_doctor_and_selftest(tmp_path, monkeypatch):
    client = _client(tmp_path)
    assert client.get("/system/doctor").status_code == 401
    headers = _headers(tmp_path)
    response = client.get("/system/doctor", headers=headers)
    assert response.status_code == 200
    assert "vm_ready" in response.json()
    assert "data_dir" in response.json()

    monkeypatch.setattr(
        "sandboxlab.vm.selftest.run_selftest",
        lambda caps: SimpleNamespace(ok=True, boot_ms=392, lines=["ok"]),
    )
    result = client.post("/system/selftest", headers=headers)
    assert result.status_code == 200
    assert result.json()["ok"] is True
    assert result.json()["boot_ms"] == 392
    client.close()


def test_jobs_list_and_extended_submission(tmp_path):
    client = _client(tmp_path)
    headers = _headers(tmp_path)
    # A consola usava GET /jobs, que antes só existia na app montada em /web.
    assert client.get("/jobs", headers=headers).status_code == 200
    response = client.post(
        "/jobs",
        headers=headers,
        json={
            "binary": "/fake",
            "profile": "strict",
            "monitor_syscalls": True,
            "share_display": True,
            "cpu_percent": 75,
            "network": "none",
        },
    )
    assert response.status_code == 202
    detail = client.get("/jobs/" + response.json()["id"], headers=headers).json()
    assert detail["request"]["monitor_syscalls"] is True
    assert detail["request"]["share_display"] is True
    assert detail["request"]["cpu_percent"] == 75
    assert detail["request"]["network"] == "none"
    client.close()


def test_profiles_endpoint_lists_builtins(tmp_path):
    client = _client(tmp_path)
    headers = _headers(tmp_path)
    response = client.get("/profiles", headers=headers)
    assert response.status_code == 200
    names = [profile["name"] for profile in response.json()]
    assert "strict" in names and "windows-sandbox" in names
    client.close()


def test_jobs_accept_full_run_options(tmp_path):
    client = _client(tmp_path)
    headers = _headers(tmp_path)
    response = client.post(
        "/jobs",
        headers=headers,
        json={
            "binary": "/fake",
            "profile": "strict",
            "max_processes": 64,
            "detail": "full",
            "fields": ["result"],
            "interpreter": "/usr/bin/python3",
            "fs_writable_paths": ["/tmp/work"],
            "light": True,
        },
    )
    assert response.status_code == 202
    detail = client.get("/jobs/" + response.json()["id"], headers=headers).json()
    assert detail["request"]["max_processes"] == 64
    assert detail["request"]["detail"] == "full"
    assert detail["request"]["fields"] == ["result"]
    assert detail["request"]["interpreter"] == "/usr/bin/python3"
    from pathlib import Path

    assert detail["request"]["fs_writable_paths"] == [str(Path("/tmp/work"))]
    assert detail["request"]["light"] is True
    bad = client.post(
        "/jobs", headers=headers, json={"binary": "/fake", "detail": "tudo"}
    )
    assert bad.status_code == 422
    client.close()


def test_selftest_accepts_callable_or_list_lines(tmp_path, monkeypatch):
    client = _client(tmp_path)
    headers = _headers(tmp_path)
    monkeypatch.setattr(
        "sandboxlab.vm.selftest.run_selftest",
        lambda caps: SimpleNamespace(ok=True, boot_ms=1, lines=lambda: ["a", "b"]),
    )
    response = client.post("/system/selftest", headers=headers)
    assert response.status_code == 200
    assert response.json()["lines"] == ["a", "b"]
    client.close()


def test_system_benchmark_is_explicit_and_injectable(tmp_path, monkeypatch):
    client = _client(tmp_path)
    headers = _headers(tmp_path)
    assert client.post("/system/benchmark", json={}, headers=headers).status_code == 400
    monkeypatch.setattr(
        "sandboxlab.core.benchmark.benchmark_vm_boot",
        lambda **kwargs: {"status": "ok", "p95": 392.1},
    )
    monkeypatch.setattr(
        "sandboxlab.core.benchmark.benchmark_vm_warm_acquire",
        lambda **kwargs: {"status": "ok", "p95": 0.02},
    )
    result = client.post(
        "/system/benchmark",
        json={"include_vm": True, "include_warm_pool": True},
        headers=headers,
    )
    assert result.status_code == 200
    assert result.json()["vm_boot"]["p95"] == 392.1
    assert result.json()["vm_warm_acquire"]["p95"] == 0.02
    client.close()


def test_mounted_job_logs_and_artifact_routes(tmp_path):
    store = JobStore(tmp_path / "jobs.db")
    runner = api_app.JobRunner(store, autostart=False)
    api_app.token_path = lambda: tmp_path / "api_token"
    app = api_app.create_app(job_runner=runner)
    client = TestClient(app)
    headers = _headers(tmp_path)
    job = store.create(
        RunRequest(binary=Path("/fake/program")).model_dump(mode="json"),
        profile="strict",
    )
    store.transition(job.id, JobStatus.RUNNING)
    store.transition(
        job.id,
        JobStatus.SUCCEEDED,
        report={
            "run_id": job.id,
            "output": {"stdout": "visual stdout", "stderr": "visual stderr"},
        },
    )
    detail = client.get(f"/jobs/{job.id}", headers=headers)
    assert detail.status_code == 200
    assert detail.json()["request"]["binary"] == str(Path("/fake/program"))
    logs = client.get(f"/web/jobs/{job.id}/logs", headers=headers)
    assert logs.status_code == 200
    assert logs.json()["stdout"] == "visual stdout"
    assert logs.json()["stderr"] == "visual stderr"

    uploaded = client.post(
        f"/web/jobs/{job.id}/artifacts?name=result.txt",
        content=b"artifact",
        headers={**headers, "Content-Type": "application/octet-stream"},
    )
    assert uploaded.status_code == 201
    artifact_id = uploaded.json()["id"]
    assert (
        client.get(f"/web/jobs/{job.id}/artifacts", headers=headers).status_code == 200
    )
    downloaded = client.get(f"/web/artifacts/{artifact_id}/download", headers=headers)
    assert downloaded.status_code == 200
    assert downloaded.content == b"artifact"
    client.close()


def test_policy_json_evaluation_and_explicit_run_once(tmp_path):
    policy = Policy(rules=(PolicyRule(Action.READ, Decision.ASK, path=str(tmp_path)),))
    client = _client(tmp_path, policy)
    headers = _headers(tmp_path)
    evaluated = client.post(
        "/policy/evaluate",
        json={
            "action": "read",
            "path": str(tmp_path / "file.txt"),
            "policy": {"default_decision": "deny", "rules": []},
        },
        headers=headers,
    )
    assert evaluated.status_code == 200
    assert evaluated.json()["decision"] == "deny"

    assert (
        client.post(
            "/agents",
            json={"name": "worker", "description": "worker"},
            headers=headers,
        ).status_code
        == 201
    )
    task = client.post(
        "/schedule",
        json={
            "title": "visual",
            "prompt": "deliver visually",
            "rrule": "DTSTART:20260101T090000Z\nRRULE:FREQ=DAILY;COUNT=1",
            "target": "this_session",
        },
        headers=headers,
    )
    assert task.status_code == 201
    delivered = client.post(
        "/schedule/service/run-once",
        json={"agent": "worker"},
        headers=headers,
    )
    assert delivered.status_code == 200
    assert delivered.json()[0]["status"] == "succeeded"
    messages = client.app.state.agent_registry.messages("worker")
    assert messages[0].content == "deliver visually"
    client.close()


def test_policy_audit_and_llm_worker_creation(tmp_path, monkeypatch):
    policy = Policy(rules=(PolicyRule(Action.READ, Decision.ASK, path=str(tmp_path)),))
    client = _client(tmp_path, policy)
    headers = _headers(tmp_path)
    created = client.post(
        "/policy/approvals",
        json={"action": "read", "path": str(tmp_path / "file.txt")},
        headers=headers,
    )
    assert created.status_code == 201
    request_id = created.json()["id"]
    assert (
        client.post(
            f"/policy/approvals/{request_id}/approve", headers=headers
        ).status_code
        == 200
    )
    audit = client.get("/policy/audit", headers=headers)
    assert audit.status_code == 200
    assert any(event["event"] == "approved" for event in audit.json())

    class FakeWorker:
        def as_worker(self, **kwargs):
            return lambda agent: "ok"

    monkeypatch.setattr("sandboxlab.core.llm_worker.LLMWorker", FakeWorker)
    created_agent = client.post(
        "/agents",
        json={"name": "visual-worker", "description": "worker", "llm": True},
        headers=headers,
    )
    assert created_agent.status_code == 201
    sent = client.post(
        "/agents/visual-worker/messages",
        json={"content": "hello", "approval_id": "token-id"},
        headers=headers,
    )
    assert sent.status_code == 200
    client.close()

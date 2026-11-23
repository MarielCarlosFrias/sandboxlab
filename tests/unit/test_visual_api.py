"""API endpoints backing the advanced visual console."""

from types import SimpleNamespace

from fastapi.testclient import TestClient

from sandboxlab.api import app as api_app
from sandboxlab.core.jobs import JobStore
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

"""Policy and approval lifecycle through the REST API."""

from fastapi.testclient import TestClient

from sandboxlab.api import app as api_app
from sandboxlab.core.jobs import JobStore
from sandboxlab.policy import Action, Decision, Policy, PolicyRule


def _client(tmp_path, policy):
    api_app.token_path = lambda: tmp_path / "api_token"
    runner = api_app.JobRunner(JobStore(tmp_path / "jobs.db"))
    app = api_app.create_app(job_runner=runner, policy=policy)
    client = TestClient(app)
    client.__enter__()
    return client


def _auth(tmp_path):
    return {"X-API-Token": api_app.token_path().read_text()}


def test_request_approve_and_single_consume(tmp_path):
    policy = Policy(rules=(PolicyRule(Action.READ, Decision.ASK, path=str(tmp_path)),))
    client = _client(tmp_path, policy)
    headers = _auth(tmp_path)
    path = str(tmp_path / "file.txt")

    response = client.post(
        "/policy/evaluate", json={"action": "read", "path": path}, headers=headers
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "ask"

    created = client.post(
        "/policy/approvals", json={"action": "read", "path": path}, headers=headers
    )
    assert created.status_code == 201
    request_id = created.json()["id"]
    assert created.json()["status"] == "pending"

    assert (
        client.post(
            f"/policy/approvals/{request_id}/approve", headers=headers
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/policy/approvals/{request_id}/consume", headers=headers
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/policy/approvals/{request_id}/consume", headers=headers
        ).status_code
        == 409
    )
    client.close()


def test_deny_is_not_approvable(tmp_path):
    policy = Policy()
    client = _client(tmp_path, policy)
    response = client.post(
        "/policy/approvals",
        json={"action": "read", "path": str(tmp_path / "file")},
        headers=_auth(tmp_path),
    )
    assert response.status_code == 403
    client.close()


def test_api_approval_persists_across_app_restart(tmp_path):
    policy = Policy(rules=(PolicyRule(Action.READ, Decision.ASK, path=str(tmp_path)),))
    api_app.token_path = lambda: tmp_path / "api_token"

    def make_client():
        runner = api_app.JobRunner(JobStore(tmp_path / "jobs.db"))
        return TestClient(api_app.create_app(job_runner=runner, policy=policy))

    with make_client() as client:
        created = client.post(
            "/policy/approvals",
            json={"action": "read", "path": str(tmp_path / "file.txt")},
            headers=_auth(tmp_path),
        )
        request_id = created.json()["id"]

    with make_client() as client:
        headers = _auth(tmp_path)
        assert (
            client.get(f"/policy/approvals/{request_id}", headers=headers).json()[
                "status"
            ]
            == "pending"
        )
        assert (
            client.post(
                f"/policy/approvals/{request_id}/approve", headers=headers
            ).status_code
            == 200
        )
        assert (
            client.post(
                f"/policy/approvals/{request_id}/consume", headers=headers
            ).status_code
            == 200
        )

    with make_client() as client:
        assert (
            client.post(
                f"/policy/approvals/{request_id}/consume", headers=_auth(tmp_path)
            ).status_code
            == 409
        )


def test_expired_approval_cannot_be_consumed(tmp_path):
    policy = Policy(rules=(PolicyRule(Action.READ, Decision.ASK, path=str(tmp_path)),))
    now = [0.0]
    manager = api_app.ApprovalManager(policy, clock=lambda: now[0], default_ttl_s=1)
    api_app.token_path = lambda: tmp_path / "api_token"
    runner = api_app.JobRunner(JobStore(tmp_path / "jobs.db"))
    app = api_app.create_app(job_runner=runner, approval_manager=manager)
    client = TestClient(app)
    headers = _auth(tmp_path)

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
    now[0] = 2.0
    assert (
        client.post(
            f"/policy/approvals/{request_id}/consume", headers=headers
        ).status_code
        == 409
    )
    client.close()

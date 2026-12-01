"""Scheduler, goals and agents through the authenticated REST API."""

import sqlite3
import time

from fastapi.testclient import TestClient

from sandboxlab.api import app as api_app
from sandboxlab.core.goals import GoalStore
from sandboxlab.core.jobs import JobStore
from sandboxlab.core.scheduler import Scheduler
from sandboxlab.core.subagents import SubagentRegistry
from sandboxlab.core.transactional_delivery import TransactionalSchedulerService


def _client(
    tmp_path, scheduler_handlers=None, agent_registry=None, transactional=False
):
    api_app.token_path = lambda: tmp_path / "api_token"
    runner = api_app.JobRunner(JobStore(tmp_path / "jobs.db"))
    schedule = Scheduler(tmp_path / "schedule.db")
    service = (
        TransactionalSchedulerService(schedule, handlers=scheduler_handlers)
        if transactional
        else None
    )
    app = api_app.create_app(
        job_runner=runner,
        scheduler=schedule,
        scheduler_service=service,
        goal_store=GoalStore(tmp_path / "goals.db"),
        agent_registry=agent_registry or SubagentRegistry(tmp_path / "agents"),
        scheduler_handlers=None if service else scheduler_handlers,
    )
    client = TestClient(app)
    client.__enter__()
    return client


def _headers(tmp_path):
    return {"X-API-Token": api_app.token_path().read_text()}


def test_schedule_create_poll_and_ack(tmp_path):
    client = _client(tmp_path)
    headers = _headers(tmp_path)
    assert client.get("/schedule").status_code == 401
    created = client.post(
        "/schedule",
        json={
            "title": "one shot",
            "prompt": "work",
            "rrule": "DTSTART:20260101T090000Z\nRRULE:FREQ=DAILY;COUNT=1",
        },
        headers=headers,
    )
    assert created.status_code == 201
    task_id = created.json()["id"]
    due = client.post("/schedule/poll", headers=headers)
    assert due.status_code == 200
    assert len(due.json()) == 1
    assert (
        client.post(f"/schedule/{task_id}/acknowledge", headers=headers).status_code
        == 200
    )
    assert (
        client.get(f"/schedule/{task_id}", headers=headers).json()["status"] == "ended"
    )
    client.close()


def test_scheduler_service_run_once_history_and_lifecycle(tmp_path):
    delivered = []

    def handler(context):
        delivered.append(context.idempotency_key)

    client = _client(tmp_path, {"this_session": handler})
    headers = _headers(tmp_path)
    created = client.post(
        "/schedule",
        json={
            "title": "deliver once",
            "prompt": "work",
            "rrule": "DTSTART:20260101T090000Z\nRRULE:FREQ=DAILY;COUNT=1",
            "target": "this_session",
        },
        headers=headers,
    )
    assert created.status_code == 201
    result = client.post("/schedule/service/run-once", headers=headers)
    assert result.status_code == 200
    assert result.json()[0]["status"] == "succeeded"
    assert len(delivered) == 1
    assert client.post("/schedule/service/run-once", headers=headers).json() == []

    history = client.get("/schedule/deliveries", headers=headers).json()
    assert history[0]["status"] == "succeeded"
    assert client.get("/schedule/deliveries/audit", headers=headers).status_code == 200
    assert (
        client.post("/schedule/service/start", headers=headers).json()["running"]
        is True
    )
    assert (
        client.post("/schedule/service/stop", headers=headers).json()["running"]
        is False
    )
    client.close()


def test_transactional_scheduler_service_api_commits_once(tmp_path):
    def handler(connection, context):
        connection.execute(
            "CREATE TABLE IF NOT EXISTS delivery_effects (idempotency_key TEXT PRIMARY KEY)"
        )
        connection.execute(
            "INSERT INTO delivery_effects (idempotency_key) VALUES (?)",
            (context.idempotency_key,),
        )
        return {"committed": True}

    client = _client(tmp_path, {"this_session": handler}, transactional=True)
    headers = _headers(tmp_path)
    created = client.post(
        "/schedule",
        json={
            "title": "transactional",
            "prompt": "work",
            "rrule": "DTSTART:20260101T090000Z\nRRULE:FREQ=DAILY;COUNT=1",
            "target": "this_session",
        },
        headers=headers,
    )
    assert created.status_code == 201
    result = client.post("/schedule/service/run-once", headers=headers)
    assert result.status_code == 200
    assert result.json()[0]["status"] == "succeeded"
    assert client.post("/schedule/service/run-once", headers=headers).json() == []
    client.close()

    with sqlite3.connect(tmp_path / "schedule.db") as connection:
        assert (
            connection.execute("SELECT COUNT(*) FROM delivery_effects").fetchone()[0]
            == 1
        )


def test_goals_rounds_block_and_resume(tmp_path):
    client = _client(tmp_path)
    headers = _headers(tmp_path)
    created = client.post("/goals", json={"objective": "task"}, headers=headers)
    goal_id = created.json()["id"]
    for _ in range(3):
        response = client.post(
            f"/goals/{goal_id}/round", json={"condition": "quota"}, headers=headers
        )
        assert response.status_code == 200
    blocked = client.post(
        f"/goals/{goal_id}/block", json={"reason": "quota"}, headers=headers
    )
    assert blocked.status_code == 200
    assert blocked.json()["phase"] == "blocked"
    resumed = client.post(f"/goals/{goal_id}/resume", headers=headers)
    assert resumed.json()["phase"] == "active"
    client.close()


def test_agents_messages_and_recursive_cancel(tmp_path):
    client = _client(tmp_path)
    headers = _headers(tmp_path)
    created = client.post(
        "/agents",
        json={"name": "worker", "description": "worker"},
        headers=headers,
    )
    assert created.status_code == 201
    assert "cwd" not in created.json()
    assert client.get("/agents", headers=headers).status_code == 200

    sent = client.post(
        "/agents/worker/messages", json={"content": "start"}, headers=headers
    )
    assert sent.status_code == 200
    messages = client.get("/agents/worker/messages", headers=headers).json()
    assert messages[0]["content"] == "start"
    cancelled = client.post("/agents/worker/cancel", headers=headers).json()
    assert cancelled["cancelled"] == ["worker"]
    client.close()


def test_worker_exception_is_returned_as_json(tmp_path):
    registry = SubagentRegistry(tmp_path / "agents")

    def fail(_agent):
        raise RuntimeError("worker failed")

    registry.create("worker", "failing worker", worker=fail)
    client = _client(tmp_path, agent_registry=registry)
    headers = _headers(tmp_path)
    assert (
        client.post(
            "/agents/worker/messages", json={"content": "start"}, headers=headers
        ).status_code
        == 200
    )
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        row = client.get("/agents/worker", headers=headers).json()
        if row["status"] == "inactive":
            break
        time.sleep(0.01)
    assert row["status"] == "inactive"
    assert row["result"] == {"error": "worker failed", "type": "RuntimeError"}
    client.close()


def test_invalid_schedule_and_missing_goal(tmp_path):
    client = _client(tmp_path)
    headers = _headers(tmp_path)
    response = client.post(
        "/schedule",
        json={"title": "bad", "prompt": "work", "rrule": "bad"},
        headers=headers,
    )
    assert response.status_code == 400
    assert client.get("/goals/missing", headers=headers).status_code == 404
    client.close()

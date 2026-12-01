"""Fluxos RRULE e entrega explícita da CLI de scheduler."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from sandboxlab.cli.schedule import schedule_app
from sandboxlab.core import config
from sandboxlab.core.scheduler import Scheduler, TaskStatus
from sandboxlab.core.scheduler_service import SchedulerService
from sandboxlab.core.subagents import SubagentRegistry

RULE = "DTSTART:20200101T090000Z\nRRULE:FREQ=DAILY;COUNT=2"
NOW = "2020-01-01T10:00:00Z"


@pytest.fixture
def local_data(tmp_path, monkeypatch):
    path = tmp_path / "data"
    monkeypatch.setattr(config, "data_dir", lambda: path)
    return path


def invoke(args, expected=0):
    result = CliRunner().invoke(schedule_app, args)
    assert result.exit_code == expected, result.output
    return result


def create_task(title="daily", prompt="do work"):
    result = invoke(["create", title, prompt, "--rrule", RULE, "--json"])
    return json.loads(result.stdout)


def registry(local_data):
    root = local_data / "agents"
    return SubagentRegistry(root, state_path=root / "registry.json")


def test_rrule_create_list_pause_resume_poll_and_delete(local_data):
    created = create_task()
    task_id = created["id"]
    assert created["scheduledAt"].startswith("2020-01-01T09:00:00")
    assert (local_data / "schedule.db").is_file()
    assert json.loads(invoke(["list", "--json"]).stdout)[0]["id"] == task_id

    paused = json.loads(invoke(["pause", task_id, "--json"]).stdout)
    assert paused["status"] == "paused"
    assert json.loads(invoke(["poll", "--now", NOW, "--json"]).stdout) == []
    assert json.loads(invoke(["list", "--active", "--json"]).stdout) == []

    resumed = json.loads(invoke(["resume", task_id, "--json"]).stdout)
    assert resumed["status"] == "active"
    due = json.loads(invoke(["poll", "--now", NOW, "--json"]).stdout)
    assert len(due) == 1
    assert due[0]["task"]["id"] == task_id
    assert due[0]["occurrence"]["timeZone"] == "UTC"
    # Poll não executa nem reconhece; a tarefa continua ativa.
    assert Scheduler(local_data / "schedule.db").get(task_id).last_delivered_at is None

    assert json.loads(invoke(["delete", task_id, "--json"]).stdout)["deleted"] is True
    assert json.loads(invoke(["list", "--json"]).stdout) == []
    missing = invoke(["pause", task_id, "--json"], 2)
    assert json.loads(missing.stderr)["error"]["type"] == "ScheduleNotFoundError"


def test_run_once_without_handler_neither_executes_nor_acknowledges(local_data):
    task = create_task()
    result = json.loads(invoke(["run-once", "--now", NOW, "--json"]).stdout)
    assert result == []
    persisted = Scheduler(local_data / "schedule.db").get(task["id"])
    assert persisted.status is TaskStatus.ACTIVE
    assert persisted.last_delivered_at is None
    service = SchedulerService(Scheduler(local_data / "schedule.db"))
    assert service.list_deliveries() == []


def test_run_once_delivers_only_to_explicit_persistent_agent(local_data):
    task = create_task(prompt="mensagem agendada")
    registry(local_data).create("worker", "destinatário de teste")

    records = json.loads(
        invoke(["run-once", "--agent", "worker", "--now", NOW, "--json"]).stdout
    )
    assert len(records) == 1
    assert records[0]["status"] == "succeeded"
    assert records[0]["task_id"] == task["id"]
    assert records[0]["acknowledged_at"] is not None
    assert Scheduler(local_data / "schedule.db").get(task["id"]).last_delivered_at

    messages = registry(local_data).messages("worker")
    assert [message.content for message in messages] == ["mensagem agendada"]
    # A mesma ocorrência não é entregue duas vezes após acknowledge.
    assert (
        json.loads(
            invoke(["run-once", "--agent", "worker", "--now", NOW, "--json"]).stdout
        )
        == []
    )

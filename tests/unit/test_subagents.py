"""Subagent tree, messaging and cancellation tests."""

from __future__ import annotations

import json
import threading

import pytest

from sandboxlab.core.subagents import (
    AgentStatus,
    SubagentError,
    SubagentNotFoundError,
    SubagentRegistry,
    SubagentStateError,
)
from sandboxlab.policy import (
    Action,
    ApprovalManager,
    ApprovalRequiredError,
    ApprovalStatus,
    Decision,
    PathSecurityError,
    Policy,
    PolicyDeniedError,
    PolicyRule,
)


def test_tree_creation_validation_and_isolated_cwd(tmp_path):
    registry = SubagentRegistry(tmp_path)
    child = registry.create("worker", "test worker")
    assert child.name == "worker"
    assert child.parent == "lead"
    assert child.cwd.is_absolute()
    assert child.cwd != registry.get("lead").cwd

    nested = registry.create("nested", "nested worker", parent="worker")
    assert nested.name == "worker/nested"
    assert nested.parent == "worker"

    with pytest.raises(ValueError):
        registry.create("worker", "duplicate")
    with pytest.raises(ValueError):
        registry.create("Invalid", "bad name")
    with pytest.raises(ValueError):
        registry.create("lead", "reserved")


def test_message_starts_only_one_worker_and_result_is_kept(tmp_path):
    registry = SubagentRegistry(tmp_path)
    started = threading.Event()
    release = threading.Event()

    def worker(agent):
        started.set()
        release.wait(timeout=2)
        return {"answer": 42}

    registry.create("worker", "worker", worker=worker)
    first = registry.send_message("worker", "start")
    started.wait(timeout=1)
    second = registry.send_message("worker", "second message")
    assert first != second
    assert len(registry._threads) == 1

    release.set()
    registry.complete("worker", {"answer": 42})
    assert registry.get("worker").result == {"answer": 42}
    assert registry.get("worker").status is AgentStatus.INACTIVE
    assert len(registry.messages("worker")) == 2


def test_recursive_cancel_sets_events_and_status(tmp_path):
    registry = SubagentRegistry(tmp_path)
    child = registry.create("worker", "worker")
    registry.mark("worker", AgentStatus.RUNNING)
    nested = registry.create("nested", "nested", parent="worker")
    registry.mark("worker/nested", AgentStatus.RUNNING)

    cancelled = registry.cancel("worker", recursive=True)
    assert set(cancelled) == {"worker", "worker/nested"}
    assert child.cancel_event.is_set()
    assert nested.cancel_event.is_set()
    assert child.status is AgentStatus.STOPPING
    assert nested.status is AgentStatus.STOPPING


def test_unavailable_parent_and_missing_agent(tmp_path):
    registry = SubagentRegistry(tmp_path)
    registry.mark("lead", AgentStatus.UNAVAILABLE)
    with pytest.raises(SubagentError):
        registry.create("worker", "worker")
    with pytest.raises(SubagentNotFoundError):
        registry.get("missing")


def test_corrupt_status_is_explicit(tmp_path):
    registry = SubagentRegistry(tmp_path)
    registry.mark("lead", AgentStatus.CORRUPT)
    assert registry.get("lead").status is AgentStatus.CORRUPT


def test_worker_receives_agent_and_automatically_stores_result(tmp_path):
    registry = SubagentRegistry(tmp_path)
    started = threading.Event()
    release = threading.Event()
    received = []

    def worker(agent):
        received.append(agent)
        started.set()
        release.wait(timeout=2)
        return {"answer": 42}

    row = registry.create("worker", "worker", worker=worker)
    registry.send_message("worker", "start")
    assert started.wait(timeout=1)
    thread = registry._threads["worker"]
    release.set()
    thread.join(timeout=2)

    assert not thread.is_alive()
    assert received == [row]
    assert row.result == {"answer": 42}
    assert row.status is AgentStatus.INACTIVE
    assert row.finished_at is not None
    assert "worker" not in registry._threads


def test_worker_exception_is_result_and_final_state(tmp_path):
    registry = SubagentRegistry(tmp_path)
    started = threading.Event()
    release = threading.Event()
    failure = RuntimeError("worker failed")

    def worker(agent):
        assert agent.name == "worker"
        started.set()
        release.wait(timeout=2)
        raise failure

    row = registry.create("worker", "worker", worker=worker)
    registry.send_message("worker", "start")
    assert started.wait(timeout=1)
    thread = registry._threads["worker"]
    release.set()
    thread.join(timeout=2)

    assert not thread.is_alive()
    assert row.result is failure
    assert row.status is AgentStatus.INACTIVE
    assert row.finished_at is not None
    assert "worker" not in registry._threads


def test_message_after_automatic_completion_starts_new_round(tmp_path):
    registry = SubagentRegistry(tmp_path)
    started = [threading.Event(), threading.Event()]
    release = [threading.Event(), threading.Event()]
    calls = []

    def worker(agent):
        round_number = len(calls)
        calls.append(agent.messages[-1].content)
        started[round_number].set()
        release[round_number].wait(timeout=2)
        return round_number + 1

    row = registry.create("worker", "worker", worker=worker)
    registry.send_message("worker", "first")
    assert started[0].wait(timeout=1)
    first_thread = registry._threads["worker"]
    release[0].set()
    first_thread.join(timeout=2)
    assert row.result == 1
    registry.complete("worker", row.result)

    registry.send_message("worker", "second")
    assert started[1].wait(timeout=1)
    second_thread = registry._threads["worker"]
    assert second_thread is not first_thread
    release[1].set()
    second_thread.join(timeout=2)

    assert calls == ["first", "second"]
    assert row.result == 2
    assert row.status is AgentStatus.INACTIVE
    assert "worker" not in registry._threads


def test_policy_allow_for_delegate_and_execute(tmp_path):
    policy = Policy(
        rules=(
            PolicyRule(Action.DELEGATE, Decision.ALLOW, path=str(tmp_path)),
            PolicyRule(Action.EXECUTE, Decision.ALLOW, path=str(tmp_path)),
        )
    )
    registry = SubagentRegistry(tmp_path, policy=policy)
    started = threading.Event()
    release = threading.Event()

    def worker(agent):
        started.set()
        release.wait(timeout=2)
        return "allowed"

    row = registry.create("worker", "worker", worker=worker)
    registry.send_message("worker", "start")
    assert started.wait(timeout=1)
    thread = registry._threads["worker"]
    release.set()
    thread.join(timeout=2)

    assert row.result == "allowed"
    assert row.status is AgentStatus.INACTIVE


def test_delegate_deny_has_no_agent_or_cwd_side_effects(tmp_path):
    registry = SubagentRegistry(tmp_path, policy=Policy())
    path = tmp_path / ".sandboxlab-agents" / "worker"

    with pytest.raises(PolicyDeniedError):
        registry.create("worker", "worker")

    assert not path.exists()
    with pytest.raises(SubagentNotFoundError):
        registry.get("worker")


def test_execute_deny_has_no_message_or_thread_side_effects(tmp_path):
    policy = Policy(
        rules=(
            PolicyRule(Action.DELEGATE, Decision.ALLOW, path=str(tmp_path)),
            PolicyRule(Action.EXECUTE, Decision.DENY, path=str(tmp_path)),
        )
    )
    registry = SubagentRegistry(tmp_path, policy=policy)
    row = registry.create("worker", "worker", worker=lambda agent: "unexpected")

    with pytest.raises(PolicyDeniedError):
        registry.send_message("worker", "start")

    assert registry.messages("worker") == []
    assert "worker" not in registry._threads
    assert row.status is AgentStatus.INACTIVE
    assert row.result is None


def test_delegate_ask_requires_explicit_one_shot_approval(tmp_path):
    policy = Policy(
        rules=(PolicyRule(Action.DELEGATE, Decision.ASK, path=str(tmp_path)),)
    )
    approvals = ApprovalManager(policy)
    registry = SubagentRegistry(tmp_path, policy=policy, approvals=approvals)
    path = tmp_path / ".sandboxlab-agents" / "worker"

    with pytest.raises(ApprovalRequiredError):
        registry.create("worker", "worker")
    request = approvals.request(Action.DELEGATE, path=path)
    with pytest.raises(ApprovalRequiredError):
        registry.create("worker", "worker", approval_id=request.id)
    assert approvals.approve(request.id)

    row = registry.create("worker", "worker", approval_id=request.id)

    assert row.cwd == path
    assert approvals.get(request.id).status is ApprovalStatus.CONSUMED
    with pytest.raises(ApprovalRequiredError):
        registry.create("other", "other", cwd=path, approval_id=request.id)
    with pytest.raises(SubagentNotFoundError):
        registry.get("other")


def test_execute_ask_requires_explicit_one_shot_approval(tmp_path):
    policy = Policy(
        rules=(
            PolicyRule(Action.DELEGATE, Decision.ALLOW, path=str(tmp_path)),
            PolicyRule(Action.EXECUTE, Decision.ASK, path=str(tmp_path)),
        )
    )
    approvals = ApprovalManager(policy)
    registry = SubagentRegistry(tmp_path, policy=policy, approvals=approvals)
    started = threading.Event()
    release = threading.Event()
    calls = []

    def worker(agent):
        calls.append(agent)
        started.set()
        release.wait(timeout=2)
        return "approved"

    row = registry.create("worker", "worker", worker=worker)
    with pytest.raises(ApprovalRequiredError):
        registry.send_message("worker", "missing token")
    request = approvals.request(Action.EXECUTE, path=row.cwd)
    with pytest.raises(ApprovalRequiredError):
        registry.send_message("worker", "not approved", approval_id=request.id)
    assert registry.messages("worker") == []
    assert approvals.approve(request.id)

    registry.send_message("worker", "approved", approval_id=request.id)
    assert started.wait(timeout=1)
    thread = registry._threads["worker"]
    release.set()
    thread.join(timeout=2)

    assert row.result == "approved"
    assert calls == [row]
    assert approvals.get(request.id).status is ApprovalStatus.CONSUMED
    with pytest.raises(ApprovalRequiredError):
        registry.send_message("worker", "reuse", approval_id=request.id)
    assert len(registry.messages("worker")) == 1


def test_sender_must_exist_and_cannot_spoof_parent_or_recipient(tmp_path):
    registry = SubagentRegistry(tmp_path)
    registry.create("worker", "worker")

    with pytest.raises(SubagentNotFoundError):
        registry.send_message("worker", "bad sender", sender="missing")
    with pytest.raises(SubagentError):
        registry.send_message("worker", "self", sender="worker")
    with pytest.raises(SubagentError):
        registry.create("nested", "nested", parent="lead", sender="worker")

    registry.send_message("worker", "from lead")
    registry.send_message("lead", "reply", sender="worker")
    assert registry.messages("worker")[0].sender == "lead"
    assert registry.messages("lead")[0].sender == "worker"


def test_root_and_cwd_reject_symlinks_and_parent_traversal(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    root_link = tmp_path / "root-link"
    root_link.symlink_to(root, target_is_directory=True)
    with pytest.raises(PathSecurityError):
        SubagentRegistry(root_link)

    registry = SubagentRegistry(root)
    outside = tmp_path / "outside"
    outside.mkdir()
    cwd_link = root / "cwd-link"
    cwd_link.symlink_to(outside, target_is_directory=True)
    with pytest.raises(PathSecurityError):
        registry.create("linked", "linked", cwd=cwd_link)
    with pytest.raises(PathSecurityError):
        registry.create("escape", "escape", cwd=root / ".." / "escape")

    agents_dir = root / ".sandboxlab-agents"
    agents_dir.symlink_to(outside, target_is_directory=True)
    with pytest.raises(PathSecurityError):
        registry.create("worker", "worker")
    assert [row.name for row in registry.list()] == ["lead"]


def test_running_worker_observes_cancel_event_and_reaches_final_state(tmp_path):
    registry = SubagentRegistry(tmp_path)
    started = threading.Event()

    def worker(agent):
        started.set()
        if agent.cancel_event.wait(timeout=2):
            return "cancelled"
        return "cancel event was not set"

    row = registry.create("worker", "worker", worker=worker)
    registry.send_message("worker", "start")
    assert started.wait(timeout=1)
    thread = registry._threads["worker"]

    assert registry.cancel("worker") == ["worker"]
    assert row.cancel_event.is_set()
    assert row.status is AgentStatus.STOPPING
    thread.join(timeout=2)

    assert not thread.is_alive()
    assert row.result == "cancelled"
    assert row.status is AgentStatus.INACTIVE
    assert row.finished_at is not None
    assert "worker" not in registry._threads


def test_persistent_create_send_and_reopen_recovers_running(tmp_path):
    state_path = tmp_path / "registry-state.json"
    registry = SubagentRegistry(tmp_path, state_path=state_path)
    created = registry.create("worker", "persistent worker")
    first_id = registry.send_message("worker", "first message")
    reply_id = registry.send_message("lead", "reply", sender="worker")
    registry.mark("worker", AgentStatus.RUNNING)

    restored = SubagentRegistry(tmp_path, state_path=state_path)

    worker = restored.get("worker")
    assert worker.name == created.name
    assert worker.description == created.description
    assert worker.cwd == created.cwd
    assert worker.status is AgentStatus.INACTIVE
    assert worker.result is None
    assert worker.finished_at is None
    assert restored._workers == {}
    assert restored._threads == {}
    assert [message.id for message in restored.messages("worker")] == [first_id]
    assert restored.messages("worker")[0].content == "first message"
    assert restored.messages("lead")[0].id == reply_id
    assert restored.messages("lead")[0].sender == "worker"

    state = json.loads(state_path.read_text(encoding="utf-8"))
    assert state["schema_version"] == 1
    persisted = {row["name"]: row for row in state["agents"]}
    assert persisted["worker"]["status"] == "inactive"
    assert persisted["worker"]["cwd"] == str(created.cwd)
    assert persisted["worker"]["messages"][0]["delivered"] is False


def test_persistent_results_and_worker_errors_are_json_safe(tmp_path):
    state_path = tmp_path / "registry-state.json"
    registry = SubagentRegistry(tmp_path, state_path=state_path)
    started = [threading.Event(), threading.Event()]
    release = threading.Event()

    def succeed(agent):
        started[0].set()
        release.wait(timeout=2)
        return {"answer": 42, "items": [True, None, 1.5]}

    def fail(agent):
        started[1].set()
        release.wait(timeout=2)
        raise RuntimeError("worker failed")

    registry.create("success", "success", worker=succeed)
    registry.create("failure", "failure", worker=fail)
    registry.send_message("success", "start")
    registry.send_message("failure", "start")
    assert all(event.wait(timeout=1) for event in started)
    threads = [registry._threads["success"], registry._threads["failure"]]
    release.set()
    for thread in threads:
        thread.join(timeout=2)
        assert not thread.is_alive()

    assert registry.get("success").result == {
        "answer": 42,
        "items": [True, None, 1.5],
    }
    assert registry.get("failure").result == {
        "error": "worker failed",
        "type": "RuntimeError",
    }

    restored = SubagentRegistry(tmp_path, state_path=state_path)
    assert restored.get("success").result == registry.get("success").result
    assert restored.get("failure").result == registry.get("failure").result
    previous = restored.get("success").result
    with pytest.raises(TypeError, match="non-JSON"):
        restored.complete("success", {"unsafe": object()})
    with pytest.raises(TypeError, match="non-finite"):
        restored.complete("success", float("nan"))
    assert restored.get("success").result == previous
    json.dumps(
        json.loads(state_path.read_text(encoding="utf-8")), allow_nan=False
    )


def test_persistent_cancellation_survives_restart(tmp_path):
    state_path = tmp_path / "registry-state.json"
    registry = SubagentRegistry(tmp_path, state_path=state_path)
    registry.create("worker", "worker", worker=lambda agent: "not restored")
    registry.create("nested", "nested", parent="worker")
    registry.mark("worker", AgentStatus.RUNNING)
    registry.mark("worker/nested", AgentStatus.RUNNING)

    assert registry.cancel("worker", recursive=True) == [
        "worker",
        "worker/nested",
    ]
    restored = SubagentRegistry(tmp_path, state_path=state_path)

    for name in ("worker", "worker/nested"):
        row = restored.get(name)
        assert row.status is AgentStatus.INACTIVE
        assert row.cancel_event.is_set()
    assert restored._workers == {}
    assert restored._threads == {}
    state = json.loads(state_path.read_text(encoding="utf-8"))
    persisted = {row["name"]: row for row in state["agents"]}
    assert persisted["worker"]["cancel_requested"] is True
    assert persisted["worker/nested"]["cancel_requested"] is True


def test_persistent_worker_new_round_replaces_result_and_keeps_messages(tmp_path):
    state_path = tmp_path / "registry-state.json"
    registry = SubagentRegistry(tmp_path, state_path=state_path)
    started = [threading.Event(), threading.Event()]
    release = [threading.Event(), threading.Event()]
    calls = []

    def worker(agent):
        round_number = len(calls)
        calls.append(agent.messages[-1].content)
        started[round_number].set()
        release[round_number].wait(timeout=2)
        return {"round": round_number + 1}

    registry.create("worker", "worker", worker=worker)
    registry.send_message("worker", "first")
    assert started[0].wait(timeout=1)
    first_thread = registry._threads["worker"]
    release[0].set()
    first_thread.join(timeout=2)
    assert registry.get("worker").result == {"round": 1}

    registry.send_message("worker", "second")
    assert started[1].wait(timeout=1)
    second_thread = registry._threads["worker"]
    assert second_thread is not first_thread
    release[1].set()
    second_thread.join(timeout=2)

    restored = SubagentRegistry(tmp_path, state_path=state_path)
    row = restored.get("worker")
    assert calls == ["first", "second"]
    assert row.result == {"round": 2}
    assert row.status is AgentStatus.INACTIVE
    assert [message.content for message in row.messages] == ["first", "second"]
    assert not row.cancel_event.is_set()
    assert restored._workers == {}


@pytest.mark.parametrize(
    "raw_state",
    [
        "{not json",
        "[]",
        '{"schema_version": 2, "agents": []}',
        '{"schema_version": 1.0, "agents": []}',
        '{"schema_version": 1, "agents": []}',
        '{"schema_version": 1, "agents": {}, "extra": true}',
    ],
)
def test_invalid_persistent_state_is_fail_closed(tmp_path, raw_state):
    state_path = tmp_path / "registry-state.json"
    state_path.write_text(raw_state, encoding="utf-8")

    with pytest.raises(SubagentStateError):
        SubagentRegistry(tmp_path, state_path=state_path)

    assert state_path.read_text(encoding="utf-8") == raw_state


def test_persistent_state_rejects_bad_agent_and_symlinks(tmp_path):
    state_path = tmp_path / "registry-state.json"
    registry = SubagentRegistry(tmp_path, state_path=state_path)
    registry.create("worker", "worker")
    state = json.loads(state_path.read_text(encoding="utf-8"))
    worker = next(row for row in state["agents"] if row["name"] == "worker")
    worker["cwd"] = "relative/path"
    state_path.write_text(json.dumps(state), encoding="utf-8")
    with pytest.raises(SubagentStateError, match="relative cwd"):
        SubagentRegistry(tmp_path, state_path=state_path)

    actual_state = tmp_path / "actual-state.json"
    actual_state.write_text("{}", encoding="utf-8")
    linked_state = tmp_path / "linked-state.json"
    linked_state.symlink_to(actual_state)
    with pytest.raises(PathSecurityError):
        SubagentRegistry(tmp_path, state_path=linked_state)

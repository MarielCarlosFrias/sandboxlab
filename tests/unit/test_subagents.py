"""Subagent tree, messaging and cancellation tests."""

from __future__ import annotations

import threading

import pytest

from sandboxlab.core.subagents import (
    AgentStatus,
    SubagentError,
    SubagentNotFoundError,
    SubagentRegistry,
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

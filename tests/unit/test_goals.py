"""Persistent goal lifecycle, revision and blocking tests."""

from __future__ import annotations

import pytest

from sandboxlab.core.goals import (
    GoalBlockedError,
    GoalError,
    GoalPhase,
    GoalRevisionError,
    GoalStore,
)


def test_create_get_and_resume_after_reopen(tmp_path):
    path = tmp_path / "goals.db"
    store = GoalStore(path)
    goal = store.create("complete the task", max_goal_rounds=5)
    assert goal.revision == 1
    assert goal.phase is GoalPhase.ACTIVE
    assert goal.activation == "armed"

    paused = store.pause(goal.id, expected_revision=1)
    assert paused.phase is GoalPhase.PAUSED
    assert paused.activation == "disarmed"

    reopened = GoalStore(path)
    resumed = reopened.resume(goal.id, expected_revision=paused.revision)
    assert resumed.phase is GoalPhase.ACTIVE
    assert resumed.activation == "armed"
    assert resumed.revision == paused.revision + 1


def test_revision_conflict_is_rejected(tmp_path):
    store = GoalStore(tmp_path / "goals.db")
    goal = store.create("task")
    with pytest.raises(GoalRevisionError):
        store.pause(goal.id, expected_revision=99)


def test_block_requires_three_identical_consecutive_conditions(tmp_path):
    store = GoalStore(tmp_path / "goals.db")
    goal = store.create("task")
    store.start_round(goal.id, condition="quota")
    store.start_round(goal.id, condition="network")
    store.start_round(goal.id, condition="quota")
    with pytest.raises(GoalBlockedError):
        store.block(goal.id, "quota")


def test_block_after_three_identical_conditions_and_resume(tmp_path):
    path = tmp_path / "goals.db"
    store = GoalStore(path)
    goal = store.create("task")
    for _ in range(3):
        goal = store.start_round(goal.id, condition="quota")

    blocked = store.block(goal.id, "quota", expected_revision=goal.revision)
    assert blocked.phase is GoalPhase.BLOCKED
    assert blocked.activation == "disarmed"
    assert blocked.blocked_reason == "quota"

    resumed = store.resume(goal.id, expected_revision=blocked.revision)
    assert resumed.phase is GoalPhase.ACTIVE
    assert resumed.blocked_reason is None


def test_block_requires_reason(tmp_path):
    store = GoalStore(tmp_path / "goals.db")
    goal = store.create("task")
    with pytest.raises(GoalBlockedError):
        store.block(goal.id, "")


def test_complete_and_max_rounds(tmp_path):
    store = GoalStore(tmp_path / "goals.db")
    goal = store.create("task", max_goal_rounds=1)
    store.start_round(goal.id)
    with pytest.raises(GoalError, match="maximum"):
        store.start_round(goal.id)
    completed = store.complete(goal.id)
    assert completed.phase is GoalPhase.COMPLETE
    assert completed.activation == "disarmed"
    with pytest.raises(GoalError):
        store.pause(goal.id)

"""Persistent goals with optimistic revisions and explicit blocking rules."""

from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path


class GoalPhase(str, Enum):
    ACTIVE = "active"
    PAUSED = "paused"
    BLOCKED = "blocked"
    COMPLETE = "complete"


class GoalError(Exception):
    pass


class GoalNotFoundError(GoalError, KeyError):
    pass


class GoalRevisionError(GoalError):
    pass


class GoalBlockedError(GoalError):
    pass


@dataclass(frozen=True, slots=True)
class Goal:
    id: str
    objective: str
    revision: int
    phase: GoalPhase
    rounds_started: int
    max_goal_rounds: int
    activation: str
    blocked_reason: str | None = None

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "objective": self.objective,
            "revision": self.revision,
            "phase": self.phase.value,
            "roundsStarted": self.rounds_started,
            "maxGoalRounds": self.max_goal_rounds,
            "activation": self.activation,
            "blockedReason": self.blocked_reason,
        }


class GoalStore:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.db_path, timeout=5)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA busy_timeout=5000")
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connection() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS goals (
                    id TEXT PRIMARY KEY,
                    objective TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    phase TEXT NOT NULL,
                    rounds_started INTEGER NOT NULL,
                    max_goal_rounds INTEGER NOT NULL,
                    activation TEXT NOT NULL,
                    blocked_reason TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS goal_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    goal_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    reason TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (goal_id) REFERENCES goals(id)
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS goal_events_goal ON goal_events(goal_id, id)"
            )

    @staticmethod
    def _now() -> str:
        return datetime.now(UTC).isoformat()

    def _transaction(self):
        return self._connection()

    @staticmethod
    def _from_row(row: sqlite3.Row) -> Goal:
        return Goal(
            id=row["id"],
            objective=row["objective"],
            revision=row["revision"],
            phase=GoalPhase(row["phase"]),
            rounds_started=row["rounds_started"],
            max_goal_rounds=row["max_goal_rounds"],
            activation=row["activation"],
            blocked_reason=row["blocked_reason"],
        )

    def _get(self, connection: sqlite3.Connection, goal_id: str) -> Goal:
        row = connection.execute(
            "SELECT * FROM goals WHERE id = ?", (goal_id,)
        ).fetchone()
        if row is None:
            raise GoalNotFoundError(goal_id)
        return self._from_row(row)

    def create(self, objective: str, *, max_goal_rounds: int = 24) -> Goal:
        if not objective.strip():
            raise ValueError("objective must not be empty")
        if isinstance(max_goal_rounds, bool) or max_goal_rounds <= 0:
            raise ValueError("max_goal_rounds must be positive")
        goal_id = uuid.uuid4().hex
        now = self._now()
        with self._transaction() as connection:
            connection.execute(
                """
                INSERT INTO goals (
                    id, objective, revision, phase, rounds_started,
                    max_goal_rounds, activation, created_at, updated_at
                ) VALUES (?, ?, 1, 'active', 0, ?, 'armed', ?, ?)
                """,
                (goal_id, objective.strip(), max_goal_rounds, now, now),
            )
            return self._get(connection, goal_id)

    def get(self, goal_id: str) -> Goal:
        with self._connection() as connection:
            return self._get(connection, goal_id)

    def _check_revision(self, current: Goal, expected_revision: int | None) -> None:
        if expected_revision is not None and current.revision != expected_revision:
            raise GoalRevisionError(
                f"expected revision {expected_revision}, found {current.revision}"
            )

    def _update(
        self,
        goal_id: str,
        *,
        phase: GoalPhase,
        activation: str,
        expected_revision: int | None,
        blocked_reason: str | None = None,
        start_round: bool = False,
    ) -> Goal:
        with self._transaction() as connection:
            current = self._get(connection, goal_id)
            self._check_revision(current, expected_revision)
            if current.phase is GoalPhase.COMPLETE:
                raise GoalError("goal is already complete")
            if phase is GoalPhase.BLOCKED:
                self._assert_blockable(connection, current, blocked_reason)
            rounds = current.rounds_started + int(start_round)
            if start_round:
                if current.phase is not GoalPhase.ACTIVE:
                    raise GoalError("only active goals can start rounds")
                if rounds > current.max_goal_rounds:
                    raise GoalError("maximum goal rounds reached")
            now = self._now()
            connection.execute(
                """
                UPDATE goals SET revision = revision + 1, phase = ?, rounds_started = ?,
                    activation = ?, blocked_reason = ?, updated_at = ? WHERE id = ?
                """,
                (phase.value, rounds, activation, blocked_reason, now, goal_id),
            )
            connection.execute(
                "INSERT INTO goal_events (goal_id, kind, reason, created_at) VALUES (?, ?, ?, ?)",
                (goal_id, "round" if start_round else phase.value, blocked_reason, now),
            )
            return self._get(connection, goal_id)

    def _assert_blockable(
        self, connection: sqlite3.Connection, current: Goal, reason: str | None
    ) -> None:
        if not reason or not reason.strip():
            raise GoalBlockedError("blocked requires a concrete reason")
        if current.rounds_started < 3:
            raise GoalBlockedError("blocked requires at least three consecutive rounds")
        rows = connection.execute(
            "SELECT reason FROM goal_events WHERE goal_id = ? AND kind = 'round' "
            "ORDER BY id DESC LIMIT 3",
            (current.id,),
        ).fetchall()
        if len(rows) < 3 or any(row["reason"] != reason for row in rows):
            raise GoalBlockedError(
                "blocked requires the same concrete condition in the last three rounds"
            )

    def start_round(
        self,
        goal_id: str,
        *,
        expected_revision: int | None = None,
        condition: str | None = None,
    ) -> Goal:
        return self._update(
            goal_id,
            phase=GoalPhase.ACTIVE,
            activation="armed",
            expected_revision=expected_revision,
            blocked_reason=condition,
            start_round=True,
        )

    def pause(self, goal_id: str, *, expected_revision: int | None = None) -> Goal:
        return self._update(
            goal_id,
            phase=GoalPhase.PAUSED,
            activation="disarmed",
            expected_revision=expected_revision,
        )

    def resume(self, goal_id: str, *, expected_revision: int | None = None) -> Goal:
        return self._update(
            goal_id,
            phase=GoalPhase.ACTIVE,
            activation="armed",
            expected_revision=expected_revision,
        )

    def complete(self, goal_id: str, *, expected_revision: int | None = None) -> Goal:
        return self._update(
            goal_id,
            phase=GoalPhase.COMPLETE,
            activation="disarmed",
            expected_revision=expected_revision,
        )

    def block(
        self, goal_id: str, reason: str, *, expected_revision: int | None = None
    ) -> Goal:
        return self._update(
            goal_id,
            phase=GoalPhase.BLOCKED,
            activation="disarmed",
            expected_revision=expected_revision,
            blocked_reason=reason,
        )

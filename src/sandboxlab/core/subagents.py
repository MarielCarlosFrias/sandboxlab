"""Isolated subagent tree with messages, cancellation and final results."""

from __future__ import annotations

import json
import math
import os
import re
import stat
import tempfile
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any

from ..policy import (
    Action,
    ApprovalManager,
    ApprovalRequiredError,
    Decision,
    Policy,
    PolicyDeniedError,
)
from ..policy._paths import canonical_path


class AgentStatus(str, Enum):
    RUNNING = "running"
    INACTIVE = "inactive"
    STOPPING = "stopping"
    CORRUPT = "corrupt"
    UNSUPPORTED = "unsupported"
    UNAVAILABLE = "unavailable"


@dataclass
class AgentMessage:
    id: str
    sender: str
    recipient: str
    content: str
    created_at: str
    delivered: bool = False


@dataclass
class Subagent:
    name: str
    description: str
    cwd: Path
    parent: str | None
    status: AgentStatus = AgentStatus.INACTIVE
    result: Any = None
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    finished_at: str | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event)
    messages: list[AgentMessage] = field(default_factory=list)


class SubagentError(Exception):
    pass


class SubagentStateError(SubagentError, ValueError):
    """The optional persisted registry state is unsafe or invalid."""


class SubagentNotFoundError(SubagentError, KeyError):
    pass


class SubagentRegistry:
    """Thread-safe agent registry; no LLM calls or implicit actions are made."""

    def __init__(
        self,
        cwd: str | Path,
        policy: Policy | None = None,
        approvals: ApprovalManager | None = None,
        *,
        approval_manager: ApprovalManager | None = None,
        state_path: str | Path | None = None,
    ) -> None:
        if policy is not None and not isinstance(policy, Policy):
            raise TypeError("policy must be a Policy")
        if approval_manager is not None:
            if approvals is not None and approvals is not approval_manager:
                raise ValueError(
                    "approvals and approval_manager must be the same manager"
                )
            approvals = approval_manager
        if approvals is not None and not isinstance(approvals, ApprovalManager):
            raise TypeError("approvals must be an ApprovalManager")
        self.policy = policy
        self.approvals = approvals
        self._root = canonical_path(Path(cwd).expanduser())
        self._root.mkdir(parents=True, exist_ok=True)
        self._root = canonical_path(self._root)
        self._agents: dict[str, Subagent] = {
            "lead": Subagent(
                name="lead",
                description="root agent",
                cwd=self._root,
                parent=None,
            )
        }
        self._workers: dict[str, Callable[[Subagent], Any]] = {}
        self._threads: dict[str, threading.Thread] = {}
        self._lock = threading.RLock()
        self._state_path: Path | None = None
        if state_path is not None:
            path = canonical_path(Path(state_path).expanduser())
            path.parent.mkdir(parents=True, exist_ok=True)
            self._state_path = canonical_path(path)
            self._load_state()

    def _load_state(self) -> None:
        """Load a complete snapshot, never falling back after invalid state."""
        assert self._state_path is not None
        try:
            raw = self._state_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            self._persist()
            return
        except (OSError, UnicodeError) as exc:
            raise SubagentStateError(
                f"Cannot read subagent state {self._state_path}: {exc}"
            ) from exc
        try:
            data = json.loads(
                raw,
                object_pairs_hook=self._unique_object,
                parse_constant=self._reject_json_constant,
            )
            agents, recovered = self._decode_state(data)
        except SubagentStateError:
            raise
        except (TypeError, ValueError, OSError, OverflowError, RecursionError) as exc:
            raise SubagentStateError(
                f"Invalid subagent state {self._state_path}: {exc}"
            ) from exc
        self._agents = agents
        if recovered:
            self._persist()

    @staticmethod
    def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key!r}")
            result[key] = value
        return result

    @staticmethod
    def _reject_json_constant(value: str) -> None:
        raise ValueError(f"non-finite JSON number: {value}")

    @staticmethod
    def _state_keys(
        value: Any, expected: set[str], *, where: str
    ) -> dict[str, Any]:
        if not isinstance(value, dict) or set(value) != expected:
            raise SubagentStateError(f"invalid fields for {where}")
        return value

    @staticmethod
    def _state_text(value: Any, *, where: str, nonempty: bool = True) -> str:
        if not isinstance(value, str) or (nonempty and not value):
            raise SubagentStateError(f"invalid text for {where}")
        return value

    @classmethod
    def _state_timestamp(cls, value: Any, *, where: str) -> str:
        text = cls._state_text(value, where=where)
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise SubagentStateError(f"invalid timestamp for {where}") from exc
        if parsed.tzinfo is None:
            raise SubagentStateError(f"naive timestamp for {where}")
        return text

    @classmethod
    def _json_safe(cls, value: Any, *, where: str = "result") -> Any:
        """Return a copy made exclusively of finite, interoperable JSON values."""
        if value is None or isinstance(value, (str, bool)):
            return value
        if isinstance(value, int):
            return value
        if isinstance(value, float):
            if not math.isfinite(value):
                raise TypeError(f"{where} contains a non-finite number")
            return value
        if isinstance(value, list):
            return [cls._json_safe(item, where=where) for item in value]
        if isinstance(value, dict):
            clean: dict[str, Any] = {}
            for key, item in value.items():
                if not isinstance(key, str):
                    raise TypeError(f"{where} contains a non-string object key")
                clean[key] = cls._json_safe(item, where=where)
            return clean
        raise TypeError(f"{where} contains a non-JSON value: {type(value).__name__}")

    @classmethod
    def _error_result(cls, error: Exception) -> dict[str, str]:
        return cls._json_safe(
            {"error": str(error), "type": type(error).__name__}
        )

    def _persistent_result(self, value: Any) -> Any:
        if self._state_path is None:
            return value
        if isinstance(value, Exception):
            return self._error_result(value)
        return self._json_safe(value)

    def _decode_state(self, data: Any) -> tuple[dict[str, Subagent], bool]:
        state = self._state_keys(
            data, {"schema_version", "agents"}, where="registry state"
        )
        version = state["schema_version"]
        if (
            isinstance(version, bool)
            or not isinstance(version, int)
            or version != 1
        ):
            raise SubagentStateError("unsupported subagent state schema_version")
        raw_agents = state["agents"]
        if not isinstance(raw_agents, list) or not raw_agents:
            raise SubagentStateError("agents must be a non-empty list")

        decoded: dict[str, Subagent] = {}
        message_ids: set[str] = set()
        recovered = False
        for raw in raw_agents:
            item = self._state_keys(
                raw,
                {
                    "name",
                    "description",
                    "cwd",
                    "parent",
                    "status",
                    "result",
                    "created_at",
                    "finished_at",
                    "cancel_requested",
                    "messages",
                },
                where="agent",
            )
            name = self._state_text(item["name"], where="agent.name")
            if name in decoded:
                raise SubagentStateError(f"duplicate agent: {name}")
            if name != "lead":
                for part in name.split("/"):
                    self._validate_name(part)
            description = self._state_text(
                item["description"], where=f"{name}.description", nonempty=False
            )
            raw_cwd = self._state_text(item["cwd"], where=f"{name}.cwd")
            path = Path(raw_cwd)
            if not path.is_absolute():
                raise SubagentStateError(f"relative cwd for {name}")
            path = canonical_path(path)
            parent = item["parent"]
            if parent is not None and not isinstance(parent, str):
                raise SubagentStateError(f"invalid parent for {name}")
            expected_parent = name.rpartition("/")[0] or None
            if name != "lead" and expected_parent is None:
                expected_parent = "lead"
            if parent != expected_parent:
                raise SubagentStateError(f"invalid parent for {name}")
            try:
                status = AgentStatus(item["status"])
            except (TypeError, ValueError) as exc:
                raise SubagentStateError(f"invalid status for {name}") from exc
            if status in (AgentStatus.RUNNING, AgentStatus.STOPPING):
                status = AgentStatus.INACTIVE
                recovered = True
            created_at = self._state_timestamp(
                item["created_at"], where=f"{name}.created_at"
            )
            raw_finished = item["finished_at"]
            finished_at = (
                None
                if raw_finished is None
                else self._state_timestamp(
                    raw_finished, where=f"{name}.finished_at"
                )
            )
            cancelled = item["cancel_requested"]
            if not isinstance(cancelled, bool):
                raise SubagentStateError(f"invalid cancellation for {name}")
            raw_messages = item["messages"]
            if not isinstance(raw_messages, list):
                raise SubagentStateError(f"invalid messages for {name}")
            messages: list[AgentMessage] = []
            for raw_message in raw_messages:
                message = self._state_keys(
                    raw_message,
                    {
                        "id",
                        "sender",
                        "recipient",
                        "content",
                        "created_at",
                        "delivered",
                    },
                    where=f"{name}.message",
                )
                message_id = self._state_text(
                    message["id"], where=f"{name}.message.id"
                )
                if message_id in message_ids:
                    raise SubagentStateError(f"duplicate message id: {message_id}")
                message_ids.add(message_id)
                sender = self._state_text(
                    message["sender"], where=f"{name}.message.sender"
                )
                recipient = self._state_text(
                    message["recipient"], where=f"{name}.message.recipient"
                )
                if recipient != name or sender == recipient:
                    raise SubagentStateError(f"invalid message route for {name}")
                content = self._state_text(
                    message["content"], where=f"{name}.message.content"
                )
                if not content.strip():
                    raise SubagentStateError(f"empty message for {name}")
                delivered = message["delivered"]
                if not isinstance(delivered, bool):
                    raise SubagentStateError(f"invalid delivery flag for {name}")
                messages.append(
                    AgentMessage(
                        id=message_id,
                        sender=sender,
                        recipient=recipient,
                        content=content,
                        created_at=self._state_timestamp(
                            message["created_at"], where=f"{name}.message.created_at"
                        ),
                        delivered=delivered,
                    )
                )
            row = Subagent(
                name=name,
                description=description,
                cwd=path,
                parent=parent,
                status=status,
                result=self._json_safe(item["result"]),
                created_at=created_at,
                finished_at=finished_at,
                messages=messages,
            )
            if cancelled:
                row.cancel_event.set()
            decoded[name] = row

        lead = decoded.get("lead")
        if lead is None or lead.cwd != self._root:
            raise SubagentStateError("state lead does not match the registry root")
        for name, row in decoded.items():
            if row.parent is not None and row.parent not in decoded:
                raise SubagentStateError(f"missing parent for {name}")
            for message in row.messages:
                if message.sender not in decoded:
                    raise SubagentStateError(f"missing message sender for {name}")
        return decoded, recovered

    def _snapshot(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "agents": [
                {
                    "name": row.name,
                    "description": row.description,
                    "cwd": str(canonical_path(row.cwd)),
                    "parent": row.parent,
                    "status": row.status.value,
                    "result": self._json_safe(row.result),
                    "created_at": row.created_at,
                    "finished_at": row.finished_at,
                    "cancel_requested": row.cancel_event.is_set(),
                    "messages": [
                        {
                            "id": message.id,
                            "sender": message.sender,
                            "recipient": message.recipient,
                            "content": message.content,
                            "created_at": message.created_at,
                            "delivered": message.delivered,
                        }
                        for message in row.messages
                    ],
                }
                for row in sorted(self._agents.values(), key=lambda item: item.name)
            ],
        }

    def _persist(self) -> None:
        if self._state_path is None:
            return
        path = canonical_path(self._state_path)
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(mode):
                raise SubagentStateError("subagent state must be a regular file")
        payload = json.dumps(
            self._snapshot(), ensure_ascii=False, indent=2, allow_nan=False
        ) + "\n"
        descriptor, temporary_name = tempfile.mkstemp(
            dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
        )
        temporary = Path(temporary_name)
        replaced = False
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            canonical_path(path)
            os.replace(temporary, path)
            replaced = True
            canonical_path(path)
        finally:
            if not replaced:
                try:
                    temporary.unlink()
                except FileNotFoundError:
                    pass

    def _get(self, name: str) -> Subagent:
        try:
            return self._agents[name]
        except KeyError as exc:
            raise SubagentNotFoundError(name) from exc

    @staticmethod
    def _validate_name(name: str) -> None:
        if name == "lead" or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", name):
            raise ValueError(f"invalid subagent name: {name!r}")

    def _authorize(self, action: Action, path: Path, approval_id: str | None) -> None:
        """Authorize one action without creating or approving requests implicitly."""
        if self.policy is None:
            return
        decision = self.policy.evaluate(action, path=path)
        if decision is Decision.DENY:
            raise PolicyDeniedError(f"{action.value.upper()} denied for {path}")
        if decision is Decision.ASK:
            if self.approvals is None or approval_id is None:
                raise ApprovalRequiredError(
                    "An explicit approved one-shot approval_id is required"
                )
            if not self.approvals.consume(approval_id, action, path=path):
                raise ApprovalRequiredError(
                    "Approval is missing, expired, consumed or out of scope"
                )

    def create(
        self,
        name: str,
        description: str,
        *,
        parent: str = "lead",
        cwd: str | Path | None = None,
        worker: Callable[[Subagent], Any] | None = None,
        sender: str | None = None,
        approval_id: str | None = None,
    ) -> Subagent:
        self._validate_name(name)
        with self._lock:
            parent_row = self._get(parent)
            sender = parent if sender is None else sender
            self._get(sender)
            if sender != parent:
                raise SubagentError("sender must be the parent creating the subagent")
            full_name = name if parent == "lead" else f"{parent}/{name}"
            if full_name in self._agents:
                raise ValueError(f"subagent already exists: {full_name}")
            if parent_row.status in (
                AgentStatus.CORRUPT,
                AgentStatus.UNSUPPORTED,
                AgentStatus.UNAVAILABLE,
            ):
                raise SubagentError(f"parent unavailable: {parent_row.status.value}")
            if cwd is None:
                path = parent_row.cwd / ".sandboxlab-agents" / name
            else:
                path = Path(cwd).expanduser()
            path = canonical_path(path)
            self._authorize(Action.DELEGATE, path, approval_id)
            path.mkdir(parents=True, exist_ok=True)
            path = canonical_path(path)
            row = Subagent(
                name=full_name,
                description=description,
                cwd=path,
                parent=parent,
            )
            self._agents[full_name] = row
            if worker is not None:
                self._workers[full_name] = worker
            self._persist()
            return row

    def get(self, name: str) -> Subagent:
        with self._lock:
            return self._get(name)

    def list(self) -> list[Subagent]:
        with self._lock:
            return sorted(self._agents.values(), key=lambda row: row.name)

    def send_message(
        self,
        agent: str,
        content: str,
        *,
        sender: str = "lead",
        approval_id: str | None = None,
    ) -> str:
        if not content.strip():
            raise ValueError("message must not be empty")
        with self._lock:
            row = self._get(agent)
            self._get(sender)
            if sender == agent:
                raise SubagentError("sender and recipient must be different")
            canonical_path(row.cwd)
            self._authorize(Action.EXECUTE, row.cwd, approval_id)
            message = AgentMessage(
                id=uuid.uuid4().hex,
                sender=sender,
                recipient=agent,
                content=content,
                created_at=datetime.now(UTC).isoformat(),
            )
            row.messages.append(message)
            worker = self._workers.get(agent)
            if worker is not None and agent not in self._threads:
                row.cancel_event.clear()
                row.status = AgentStatus.RUNNING
                row.result = None
                row.finished_at = None
                thread = threading.Thread(
                    target=self._run_worker,
                    args=(row, worker),
                    daemon=True,
                )
                self._threads[agent] = thread
                thread.start()
            self._persist()
            return message.id

    def _run_worker(self, row: Subagent, worker: Callable[[Subagent], Any]) -> None:
        try:
            canonical_path(row.cwd)
            result = self._persistent_result(worker(row))
        except Exception as exc:  # noqa: BLE001 -- erros do worker são dados
            result = self._persistent_result(exc)
        with self._lock:
            # A manually completed round may already have started a new thread.
            if self._threads.get(row.name) is not threading.current_thread():
                return
            row.result = result
            row.status = AgentStatus.INACTIVE
            row.finished_at = datetime.now(UTC).isoformat()
            self._threads.pop(row.name, None)
            self._persist()

    def messages(self, agent: str) -> list[AgentMessage]:
        with self._lock:
            row = self._get(agent)
            return list(row.messages)

    def complete(self, agent: str, result: Any = None) -> Subagent:
        result = self._persistent_result(result)
        with self._lock:
            row = self._get(agent)
            row.result = result
            row.status = AgentStatus.INACTIVE
            row.finished_at = datetime.now(UTC).isoformat()
            self._threads.pop(agent, None)
            self._persist()
            return row

    def cancel(self, agent: str, *, recursive: bool = False) -> list[str]:
        with self._lock:
            row = self._get(agent)
            targets = [row]
            if recursive:
                prefix = agent + "/"
                targets.extend(
                    item
                    for item in self._agents.values()
                    if item.name.startswith(prefix)
                )
            for item in targets:
                item.cancel_event.set()
                if item.status is AgentStatus.RUNNING:
                    item.status = AgentStatus.STOPPING
            self._persist()
            return [item.name for item in targets]

    def mark(self, agent: str, status: AgentStatus) -> Subagent:
        with self._lock:
            row = self._get(agent)
            row.status = status
            self._persist()
            return row

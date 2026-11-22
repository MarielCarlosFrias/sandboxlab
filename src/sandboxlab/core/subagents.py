"""Isolated subagent tree with messages, cancellation and final results."""

from __future__ import annotations

import re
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
            return message.id

    def _run_worker(self, row: Subagent, worker: Callable[[Subagent], Any]) -> None:
        try:
            canonical_path(row.cwd)
            result = worker(row)
        except Exception as exc:  # noqa: BLE001 -- erros do worker são dados
            result = exc
        with self._lock:
            # A manually completed round may already have started a new thread.
            if self._threads.get(row.name) is not threading.current_thread():
                return
            row.result = result
            row.status = AgentStatus.INACTIVE
            row.finished_at = datetime.now(UTC).isoformat()
            self._threads.pop(row.name, None)

    def messages(self, agent: str) -> list[AgentMessage]:
        with self._lock:
            row = self._get(agent)
            return list(row.messages)

    def complete(self, agent: str, result: Any = None) -> Subagent:
        with self._lock:
            row = self._get(agent)
            row.result = result
            row.status = AgentStatus.INACTIVE
            row.finished_at = datetime.now(UTC).isoformat()
            self._threads.pop(agent, None)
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
            return [item.name for item in targets]

    def mark(self, agent: str, status: AgentStatus) -> Subagent:
        with self._lock:
            row = self._get(agent)
            row.status = status
            return row

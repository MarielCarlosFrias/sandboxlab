"""Thread-safe, explicit, one-shot approvals with tamper-evident auditing."""

from __future__ import annotations

import hashlib
import json
import math
import os
import secrets
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from enum import Enum
from typing import Any

from ._paths import canonical_path, normalize_host
from .errors import ApprovalDeniedError
from .policy import Action, Decision, Policy, _action, _decision, _port


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    CONSUMED = "consumed"
    EXPIRED = "expired"


@dataclass(frozen=True, slots=True)
class ApprovalRequest:
    """Immutable snapshot; changing it cannot change manager state."""

    id: str
    action: Action
    path: str | None
    host: str | None
    port: int | None
    created_at: float
    expires_at: float
    status: ApprovalStatus

    @property
    def request_id(self) -> str:
        return self.id


@dataclass(frozen=True, slots=True)
class AuditEvent:
    sequence: int
    timestamp: float
    event: str
    request_id: str | None
    action: str | None
    path: str | None
    host: str | None
    port: int | None
    reason: str | None
    previous_hash: str
    hash: str


@dataclass(slots=True)
class _Entry:
    request: ApprovalRequest
    approved: bool = False
    consumed: bool = False


_GENESIS_HASH = "0" * 64


def _seconds(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a finite positive number")
    result = float(value)
    if not math.isfinite(result) or result <= 0:
        raise ValueError(f"{name} must be a finite positive number")
    return result


def _request_id(value: str | ApprovalRequest) -> str:
    request_id = value.id if isinstance(value, ApprovalRequest) else value
    if not isinstance(request_id, str) or not request_id:
        return ""
    return request_id


class ApprovalManager:
    """Issue and consume scoped one-shot approvals; never approve implicitly.

    With a policy, only an effective ASK can be requested. DENY and ALLOW are
    both rejected: one is not approvable and the other does not need a token.
    Without a policy, request is an explicitly standalone ASK workflow.
    """

    def __init__(
        self,
        policy: Policy | None = None,
        *,
        default_ttl_s: float = 300.0,
        max_ttl_s: float = 3600.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if policy is not None and not isinstance(policy, Policy):
            raise TypeError("policy must be a Policy")
        self.policy = policy
        self.default_ttl_s = _seconds(default_ttl_s, "default_ttl_s")
        self.max_ttl_s = _seconds(max_ttl_s, "max_ttl_s")
        if self.default_ttl_s > self.max_ttl_s:
            raise ValueError("default_ttl_s cannot exceed max_ttl_s")
        self._clock = clock or time.monotonic
        self._lock = threading.RLock()
        self._entries: dict[str, _Entry] = {}
        self._audit: list[AuditEvent] = []
        self._audit_head = _GENESIS_HASH

    @staticmethod
    def _scope(
        path: str | os.PathLike[str] | None,
        host: str | None,
        port: int | None,
    ) -> tuple[str | None, str | None, int | None]:
        return (
            str(canonical_path(path, reject_root=True)) if path is not None else None,
            normalize_host(host) if host is not None else None,
            _port(port) if port is not None else None,
        )

    def request(
        self,
        action: Action | str,
        *,
        path: str | os.PathLike[str] | None = None,
        host: str | None = None,
        port: int | None = None,
        ttl_s: float | None = None,
        decision: Decision | str | None = None,
    ) -> ApprovalRequest:
        """Create a PENDING token; this never approves it."""
        action = _action(action)
        path_text, host_text, port = self._scope(path, host, port)
        evaluated = (
            self.policy.evaluate(action, path=path_text, host=host_text, port=port)
            if self.policy is not None
            else Decision.ASK
        )
        if decision is not None and _decision(decision) != evaluated:
            if self.policy is not None:
                raise ApprovalDeniedError("Explicit decision conflicts with policy")
            evaluated = _decision(decision)
        if evaluated is not Decision.ASK:
            with self._lock:
                self._record(
                    "request_rejected",
                    reason=f"decision_{evaluated.value}",
                    action=action,
                    path=path_text,
                    host=host_text,
                    port=port,
                )
            raise ApprovalDeniedError(f"{evaluated.value.upper()} is not approvable")
        ttl = self.default_ttl_s if ttl_s is None else _seconds(ttl_s, "ttl_s")
        if ttl > self.max_ttl_s:
            raise ValueError("ttl_s cannot exceed max_ttl_s")
        now = float(self._clock())
        request = ApprovalRequest(
            id=secrets.token_hex(32),
            action=action,
            path=path_text,
            host=host_text,
            port=port,
            created_at=now,
            expires_at=now + ttl,
            status=ApprovalStatus.PENDING,
        )
        with self._lock:
            self._entries[request.id] = _Entry(request)
            self._record("requested", request)
        return request

    def _snapshot(self, entry: _Entry, now: float) -> ApprovalRequest:
        if entry.consumed:
            status = ApprovalStatus.CONSUMED
        elif now >= entry.request.expires_at:
            status = ApprovalStatus.EXPIRED
        elif entry.approved:
            status = ApprovalStatus.APPROVED
        else:
            status = ApprovalStatus.PENDING
        return replace(entry.request, status=status)

    def get(self, request_id: str | ApprovalRequest) -> ApprovalRequest | None:
        with self._lock:
            entry = self._entries.get(_request_id(request_id))
            return self._snapshot(entry, float(self._clock())) if entry else None

    def approve(self, request_id: str | ApprovalRequest) -> bool:
        """Explicitly approve one unexpired PENDING token."""
        with self._lock:
            request_id = _request_id(request_id)
            entry = self._entries.get(request_id)
            now = float(self._clock())
            if entry is None:
                self._record(
                    "approve_rejected", reason="unknown", request_id=request_id
                )
                return False
            if now >= entry.request.expires_at:
                self._record("approve_rejected", entry.request, "expired")
                return False
            if entry.consumed:
                self._record("approve_rejected", entry.request, "consumed")
                return False
            if entry.approved:
                self._record("approve_rejected", entry.request, "already_approved")
                return False
            entry.approved = True
            self._record("approved", entry.request)
            return True

    def consume(
        self,
        request_id: str | ApprovalRequest,
        action: Action | str | None = None,
        *,
        path: str | os.PathLike[str] | None = None,
        host: str | None = None,
        port: int | None = None,
    ) -> bool:
        """Atomically consume an approved token, optionally checking its scope."""
        with self._lock:
            request_id = _request_id(request_id)
            entry = self._entries.get(request_id)
            now = float(self._clock())
            if entry is None:
                self._record(
                    "consume_rejected", reason="unknown", request_id=request_id
                )
                return False
            reason = None
            if not entry.approved:
                reason = "not_approved"
            elif entry.consumed:
                reason = "already_consumed"
            elif now >= entry.request.expires_at:
                reason = "expired"
            elif action is not None and _action(action) != entry.request.action:
                reason = "action_mismatch"
            if reason is None and path is not None:
                scoped_path, _scoped_host, _scoped_port = self._scope(path, None, None)
                if scoped_path != entry.request.path:
                    reason = "path_mismatch"
            if (
                reason is None
                and host is not None
                and normalize_host(host) != entry.request.host
            ):
                reason = "host_mismatch"
            if (
                reason is None
                and port is not None
                and _port(port) != entry.request.port
            ):
                reason = "port_mismatch"
            if reason is not None:
                self._record("consume_rejected", entry.request, reason)
                return False
            entry.consumed = True
            self._record("consumed", entry.request)
            return True

    @property
    def audit_log(self) -> tuple[AuditEvent, ...]:
        with self._lock:
            return tuple(self._audit)

    @property
    def audit_head(self) -> str:
        with self._lock:
            return self._audit_head

    @staticmethod
    def _payload(event: AuditEvent) -> bytes:
        return json.dumps(
            {
                "sequence": event.sequence,
                "timestamp": event.timestamp,
                "event": event.event,
                "request_id": event.request_id,
                "action": event.action,
                "path": event.path,
                "host": event.host,
                "port": event.port,
                "reason": event.reason,
                "previous_hash": event.previous_hash,
            },
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")

    @classmethod
    def _hash(cls, event: AuditEvent) -> str:
        return hashlib.sha256(cls._payload(event)).hexdigest()

    def _record(
        self,
        event: str,
        request: ApprovalRequest | None = None,
        reason: str | None = None,
        *,
        request_id: str | None = None,
        action: Action | None = None,
        path: str | None = None,
        host: str | None = None,
        port: int | None = None,
    ) -> None:
        unsigned = AuditEvent(
            sequence=len(self._audit) + 1,
            timestamp=float(self._clock()),
            event=event,
            request_id=request.id if request else request_id,
            action=request.action.value
            if request
            else action.value
            if action
            else None,
            path=request.path if request else path,
            host=request.host if request else host,
            port=request.port if request else port,
            reason=reason,
            previous_hash=self._audit_head,
            hash="",
        )
        recorded = replace(unsigned, hash=self._hash(unsigned))
        self._audit.append(recorded)
        self._audit_head = recorded.hash

    def verify_audit(self, events: Iterable[AuditEvent] | None = None) -> bool:
        """Verify every link and hash; internal verification also detects truncation."""
        with self._lock:
            internal = events is None
            chain = list(self._audit) if internal else list(events)
            previous = _GENESIS_HASH
            try:
                for sequence, event in enumerate(chain, 1):
                    if not isinstance(event, AuditEvent):
                        return False
                    if event.sequence != sequence or event.previous_hash != previous:
                        return False
                    if event.hash != self._hash(event):
                        return False
                    previous = event.hash
            except (TypeError, ValueError):
                return False
            return not internal or previous == self._audit_head

    def verify_audit_chain(self, events: Iterable[AuditEvent] | None = None) -> bool:
        return self.verify_audit(events)

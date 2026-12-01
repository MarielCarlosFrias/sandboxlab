"""Fail-closed policy model and rule evaluation."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Self

from ._paths import canonical_path, host_matches, normalize_host
from .errors import PathSecurityError, PolicyConfigError


class Decision(str, Enum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


class Action(str, Enum):
    RUN = "run"
    READ = "read"
    WRITE = "write"
    EDIT = "edit"
    DELETE = "delete"
    MOVE = "move"
    NETWORK = "network"
    EXECUTE = "execute"
    SCHEDULE = "schedule"
    DELEGATE = "delegate"
    WEB_FETCH = "web_fetch"
    WEB_SEARCH = "web_search"
    SETTINGS = "settings"


def _decision(value: Decision | str) -> Decision:
    if isinstance(value, Decision):
        return value
    if isinstance(value, str):
        try:
            return Decision(value.lower())
        except ValueError:
            pass
    raise PolicyConfigError(f"Unknown decision: {value!r}")


def _action(value: Action | str) -> Action:
    if isinstance(value, Action):
        return value
    if isinstance(value, str):
        try:
            return Action(value.lower())
        except ValueError:
            pass
    raise PolicyConfigError(f"Unknown action: {value!r}")


def _port(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise PolicyConfigError(
            f"port must be an integer between 1 and 65535: {value!r}"
        )
    return value


@dataclass(frozen=True, slots=True)
class PolicyRule:
    """One action rule; all supplied scope selectors must match."""

    action: Action
    decision: Decision
    path: str | None = None
    host: str | None = None
    port: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "action", _action(self.action))
        object.__setattr__(self, "decision", _decision(self.decision))
        if self.path is not None:
            try:
                path = canonical_path(self.path, reject_root=True)
            except PathSecurityError as exc:
                raise PolicyConfigError(str(exc)) from exc
            object.__setattr__(self, "path", str(path))
        if self.host is not None:
            object.__setattr__(self, "host", normalize_host(self.host, wildcard=True))
        if self.port is not None:
            object.__setattr__(self, "port", _port(self.port))

    @classmethod
    def from_dict(
        cls, data: dict[str, Any], *, base_path: str | os.PathLike[str] | None = None
    ) -> Self:
        if not isinstance(data, dict):
            raise PolicyConfigError("Each rule must be a JSON object")
        known = {"action", "decision", "path", "host", "port"}
        unknown = set(data) - known
        if unknown:
            raise PolicyConfigError(f"Unknown rule keys: {sorted(unknown)!r}")
        missing = {"action", "decision"} - set(data)
        if missing:
            raise PolicyConfigError(f"Missing rule keys: {sorted(missing)!r}")
        values = dict(data)
        path = values.get("path")
        if path is not None:
            if not isinstance(path, (str, os.PathLike)):
                raise PolicyConfigError("path must be a string")
            try:
                values["path"] = str(
                    canonical_path(path, base=base_path, reject_root=True)
                )
            except PathSecurityError as exc:
                raise PolicyConfigError(str(exc)) from exc
        try:
            return cls(**values)
        except TypeError as exc:
            raise PolicyConfigError(f"Invalid rule: {exc}") from exc

    def matches(
        self, action: Action, path: Path | None, host: str | None, port: int | None
    ) -> bool:
        if self.action != action:
            return False
        if self.path is not None:
            if path is None:
                return False
            scope = Path(self.path)
            if path != scope and scope not in path.parents:
                return False
        if self.host is not None and (
            host is None or not host_matches(self.host, host)
        ):
            return False
        return self.port is None or self.port == port


@dataclass(frozen=True, slots=True)
class Policy:
    """An immutable policy with DENY as its safe default."""

    default_decision: Decision = Decision.DENY
    rules: tuple[PolicyRule, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "default_decision", _decision(self.default_decision))
        if not isinstance(self.rules, (tuple, list)):
            raise PolicyConfigError("rules must be a list or tuple")
        normalized = []
        for rule in self.rules:
            if not isinstance(rule, PolicyRule):
                raise PolicyConfigError("rules must contain PolicyRule instances")
            normalized.append(rule)
        object.__setattr__(self, "rules", tuple(normalized))

    @classmethod
    def from_dict(
        cls, data: dict[str, Any], *, base_path: str | os.PathLike[str] | None = None
    ) -> Self:
        if not isinstance(data, dict):
            raise PolicyConfigError("Policy JSON must contain an object")
        unknown = set(data) - {"default_decision", "rules"}
        if unknown:
            raise PolicyConfigError(f"Unknown policy keys: {sorted(unknown)!r}")
        raw_rules = data.get("rules", [])
        if not isinstance(raw_rules, list):
            raise PolicyConfigError("rules must be a JSON array")
        try:
            rules = tuple(
                PolicyRule.from_dict(rule, base_path=base_path) for rule in raw_rules
            )
        except PathSecurityError as exc:
            raise PolicyConfigError(str(exc)) from exc
        return cls(
            default_decision=data.get("default_decision", Decision.DENY),
            rules=rules,
        )

    @classmethod
    def from_json(
        cls,
        raw: str | bytes | bytearray,
        *,
        base_path: str | os.PathLike[str] | None = None,
    ) -> Self:
        def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            result = {}
            for key, value in pairs:
                if key in result:
                    raise PolicyConfigError(f"Duplicate JSON key: {key!r}")
                result[key] = value
            return result

        def no_constant(value: str) -> None:
            raise PolicyConfigError(f"Invalid JSON number: {value}")

        try:
            data = json.loads(
                raw, object_pairs_hook=no_duplicates, parse_constant=no_constant
            )
        except PolicyConfigError:
            raise
        except (ValueError, UnicodeError) as exc:
            raise PolicyConfigError(f"Invalid policy JSON: {exc}") from exc
        return cls.from_dict(data, base_path=base_path)

    def evaluate(
        self,
        action: Action | str,
        *,
        path: str | os.PathLike[str] | None = None,
        host: str | None = None,
        port: int | None = None,
    ) -> Decision:
        """Evaluate all matches with DENY > ASK > ALLOW precedence."""
        action = _action(action)
        canonical = canonical_path(path, reject_root=True) if path is not None else None
        normalized_host = normalize_host(host) if host is not None else None
        if port is not None:
            port = _port(port)
        rank = {Decision.ALLOW: 1, Decision.ASK: 2, Decision.DENY: 3}
        matches = [
            rule.decision
            for rule in self.rules
            if rule.matches(action, canonical, normalized_host, port)
        ]
        return max(matches, key=rank.__getitem__) if matches else self.default_decision

    def decide(self, action: Action | str, **scope: Any) -> Decision:
        """Alias for evaluate."""
        return self.evaluate(action, **scope)

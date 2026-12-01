"""Core policy and path-confinement tests."""

from __future__ import annotations

import json

import pytest

from sandboxlab.policy import (
    Action,
    Decision,
    PathGuard,
    PathSecurityError,
    Policy,
    PolicyConfigError,
    PolicyRule,
)


def test_all_actions_and_safe_default_deny():
    assert {action.name for action in Action} == {
        "RUN",
        "READ",
        "WRITE",
        "EDIT",
        "DELETE",
        "MOVE",
        "NETWORK",
        "EXECUTE",
        "SCHEDULE",
        "DELEGATE",
        "WEB_FETCH",
        "WEB_SEARCH",
        "SETTINGS",
    }
    assert Policy().evaluate(Action.RUN) is Decision.DENY
    assert Policy.from_json("{}").default_decision is Decision.DENY


def test_path_scope_is_canonical_and_precedence_is_order_independent(tmp_path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    target = allowed / "artifact.bin"
    target.write_bytes(b"data")
    rules = [
        PolicyRule(Action.READ, Decision.ALLOW, path=str(allowed)),
        PolicyRule(Action.READ, Decision.ASK, path=str(target)),
        PolicyRule(Action.READ, Decision.DENY, path=str(target)),
    ]
    policy = Policy(rules=tuple(reversed(rules)))
    assert policy.evaluate(Action.READ, path=target) is Decision.DENY
    assert policy.evaluate(Action.WRITE, path=target) is Decision.DENY
    assert policy.evaluate(Action.READ, path=tmp_path / "other") is Decision.DENY


def test_host_port_scope_and_ask_precedence():
    policy = Policy(
        rules=(
            PolicyRule(Action.NETWORK, Decision.ALLOW, host="*.Example.test", port=443),
            PolicyRule(Action.NETWORK, Decision.ASK, host="api.example.test"),
        )
    )
    assert (
        policy.evaluate(Action.NETWORK, host="API.EXAMPLE.TEST.", port=443)
        is Decision.ASK
    )
    assert (
        policy.evaluate(Action.NETWORK, host="other.example.test", port=443)
        is Decision.ALLOW
    )
    assert (
        policy.evaluate(Action.NETWORK, host="other.example.test", port=80)
        is Decision.DENY
    )
    assert (
        policy.evaluate(Action.NETWORK, host="example.test", port=443) is Decision.DENY
    )


@pytest.mark.parametrize(
    "raw",
    [
        "not json",
        "[]",
        '{"unknown": true}',
        '{"rules": [{"action": "read", "decision": "allow", "typo": 1}]}',
        '{"rules": [{"action": "read", "decision": "allow", "path": "/"}]}',
        '{"default_decision": "allow", "default_decision": "deny"}',
        '{"default_decision": NaN}',
        '{"rules": [{"action": "read", "decision": "allow", "port": true}]}',
        '{"rules": [{"action": "delete", "decision": "maybe"}]}',
    ],
)
def test_invalid_config_is_fail_closed(raw):
    with pytest.raises(PolicyConfigError):
        Policy.from_json(raw)


def test_json_relative_scope_uses_explicit_base(tmp_path):
    policy = Policy.from_json(
        json.dumps(
            {
                "rules": [
                    {"action": "read", "decision": "allow", "path": "scope"},
                ]
            }
        ),
        base_path=tmp_path,
    )
    assert (
        policy.evaluate(Action.READ, path=tmp_path / "scope" / "file") is Decision.ALLOW
    )
    assert policy.evaluate(Action.READ, path=tmp_path / "elsewhere") is Decision.DENY


def test_guard_rejects_traversal_escape_root_and_symlink(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.write_bytes(b"secret")
    guard = PathGuard(root)
    assert guard.resolve("new.bin") == root / "new.bin"
    for unsafe in ("../outside", root / ".." / "outside", outside, "."):
        with pytest.raises(PathSecurityError):
            guard.resolve(unsafe)
    link = root / "link"
    link.symlink_to(outside)
    with pytest.raises(PathSecurityError):
        guard.resolve(link)
    directory_link = root / "directory"
    directory_link.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(PathSecurityError):
        guard.resolve(directory_link / "outside")
    with pytest.raises(PathSecurityError):
        PathGuard(PathGuard(root).root.anchor)

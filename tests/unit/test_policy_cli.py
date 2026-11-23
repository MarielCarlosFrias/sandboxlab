"""Fluxos reais da CLI de políticas com SQLite em tmp_path."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from sandboxlab.cli.policy import policy_app
from sandboxlab.core import config
from sandboxlab.policy import ApprovalStatus, PersistentApprovalManager, Policy


@pytest.fixture
def local_data(tmp_path, monkeypatch):
    path = tmp_path / "data"
    monkeypatch.setattr(config, "data_dir", lambda: path)
    return path


def invoke(args, expected=0):
    result = CliRunner().invoke(policy_app, args)
    assert result.exit_code == expected, result.output
    return result


def test_evaluate_explicit_policy_and_default_deny(local_data, tmp_path):
    target = tmp_path / "secret.txt"
    target.write_text("data", encoding="utf-8")
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "default_decision": "deny",
                "rules": [
                    {"action": "read", "decision": "ask", "path": str(tmp_path)}
                ],
            }
        ),
        encoding="utf-8",
    )

    denied = invoke(["evaluate", "read", "--path", str(target), "--json"])
    assert json.loads(denied.stdout) == {"decision": "deny"}
    asking = invoke(
        [
            "evaluate",
            "read",
            "--path",
            str(target),
            "--policy",
            str(policy_path),
            "--json",
        ]
    )
    assert json.loads(asking.stdout) == {"decision": "ask"}
    # A omissão também é fail-closed para pedidos: standalone ASK não é usado.
    refused = invoke(["request", "read", "--path", str(target), "--json"], 2)
    assert json.loads(refused.stderr)["error"]["type"] == "ApprovalDeniedError"


def test_persistent_approval_is_explicit_scoped_and_one_shot(local_data, tmp_path):
    target = tmp_path / "input.txt"
    target.write_text("data", encoding="utf-8")
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "rules": [
                    {"action": "read", "decision": "ask", "path": str(tmp_path)}
                ]
            }
        ),
        encoding="utf-8",
    )
    common = ["--path", str(target), "--policy", str(policy_path), "--json"]
    created = json.loads(invoke(["request", "read", *common]).stdout)
    request_id = created["id"]
    assert created["status"] == "pending"
    assert (local_data / "approvals.db").is_file()

    # Cada invocação reabrirá o manager; aprovação e scope nunca são implícitos.
    assert invoke(["consume", request_id, "read", "--path", str(target), "--json"], 2)
    approved = json.loads(invoke(["approve", request_id, "--json"]).stdout)
    assert approved == {"id": request_id, "approved": True, "status": "approved"}
    shown = json.loads(invoke(["show", request_id, "--json"]).stdout)
    assert shown["status"] == "approved"

    wrong_scope = invoke(
        ["consume", request_id, "read", "--path", str(tmp_path / "other"), "--json"],
        2,
    )
    assert json.loads(wrong_scope.stderr)["error"]["type"] == "ApprovalStateError"
    consumed = json.loads(
        invoke(["consume", request_id, "read", "--path", str(target), "--json"]).stdout
    )
    assert consumed["consumed"] is True
    assert json.loads(invoke(["show", request_id, "--json"]).stdout)["status"] == "consumed"
    second = invoke(
        ["consume", request_id, "read", "--path", str(target), "--json"], 2
    )
    assert json.loads(second.stderr)["error"]["type"] == "ApprovalStateError"

    manager = PersistentApprovalManager(
        Policy(), persistence_path=local_data / "approvals.db"
    )
    assert manager.get(request_id).status is ApprovalStatus.CONSUMED
    assert manager.verify_audit()
    events = json.loads(invoke(["audit", "--json"]).stdout)
    assert [event["event"] for event in events] == [
        "requested",
        "consume_rejected",
        "approved",
        "consume_rejected",
        "consumed",
        "consume_rejected",
    ]


def test_invalid_policy_has_typed_json_error(local_data, tmp_path):
    malformed = tmp_path / "bad.json"
    malformed.write_text("{not json", encoding="utf-8")
    result = invoke(["evaluate", "read", "--policy", str(malformed), "--json"], 2)
    error = json.loads(result.stderr)["error"]
    assert error["type"] == "PolicyConfigError"
    assert error["exit_code"] == 2

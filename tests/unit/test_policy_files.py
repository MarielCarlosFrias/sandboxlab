"""Confined byte-safe FileTools tests."""

from __future__ import annotations

import pytest

from sandboxlab.policy import (
    Action,
    ApprovalManager,
    ApprovalRequiredError,
    Decision,
    FileLimitError,
    FileTools,
    PathSecurityError,
    Policy,
    PolicyDeniedError,
    PolicyRule,
)


def allow_files(root):
    return Policy(
        rules=tuple(
            PolicyRule(action, Decision.ALLOW, path=root)
            for action in (Action.READ, Action.WRITE, Action.EDIT)
        )
    )


def test_binary_roundtrip_edit_and_limits(tmp_path):
    tools = FileTools(tmp_path, allow_files(tmp_path), max_bytes=8)
    tools.write_file("data.bin", b"\x00\xffold")
    assert tools.read_file("data.bin") == b"\x00\xffold"
    tools.edit_file("data.bin", b"old", b"new")
    assert tools.read_file("data.bin") == b"\x00\xffnew"
    with pytest.raises(FileLimitError):
        tools.write_file("large.bin", b"123456789")
    (tmp_path / "too-large").write_bytes(b"123456789")
    with pytest.raises(FileLimitError):
        tools.read_file("too-large")
    with pytest.raises(ValueError):
        tools.edit_file("data.bin", b"missing", b"x")


def test_file_tools_default_deny_and_ask_is_never_implicit(tmp_path):
    with pytest.raises(PolicyDeniedError):
        FileTools(tmp_path).write_file("denied", b"no")
    assert not (tmp_path / "denied").exists()

    policy = Policy(rules=(PolicyRule(Action.WRITE, Decision.ASK, path=tmp_path),))
    approvals = ApprovalManager(policy)
    tools = FileTools(tmp_path, policy, approvals)
    with pytest.raises(ApprovalRequiredError):
        tools.write_file("approved", b"yes")
    assert not (tmp_path / "approved").exists()

    request = approvals.request(Action.WRITE, path=tmp_path / "approved")
    with pytest.raises(ApprovalRequiredError):
        tools.write_file("approved", b"yes", approval_id=request.id)
    assert approvals.approve(request.id)
    tools.write_file("approved", b"yes", approval_id=request.id)
    assert (tmp_path / "approved").read_bytes() == b"yes"
    with pytest.raises(ApprovalRequiredError):
        tools.write_file("approved", b"twice", approval_id=request.id)
    assert (tmp_path / "approved").read_bytes() == b"yes"


def test_file_tools_reject_traversal_and_symlink(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.write_bytes(b"secret")
    tools = FileTools(root, allow_files(tmp_path))
    with pytest.raises(PathSecurityError):
        tools.read_file("../outside")
    link = root / "link"
    link.symlink_to(outside)
    with pytest.raises(PathSecurityError):
        tools.read_file("link")
    with pytest.raises(PathSecurityError):
        tools.write_file("link", b"changed")
    assert outside.read_bytes() == b"secret"

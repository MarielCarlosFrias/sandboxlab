"""Explicit, fail-closed policies, approvals and confined file tools."""

from .approvals import ApprovalManager, ApprovalRequest, ApprovalStatus, AuditEvent
from .errors import (
    ApprovalDeniedError,
    ApprovalError,
    ApprovalRequiredError,
    FileLimitError,
    PathSecurityError,
    PolicyConfigError,
    PolicyDeniedError,
    PolicyError,
)
from .files import FileTools
from .guard import PathGuard
from .policy import Action, Decision, Policy, PolicyRule

__all__ = [
    "Action",
    "ApprovalDeniedError",
    "ApprovalError",
    "ApprovalManager",
    "ApprovalRequest",
    "ApprovalRequiredError",
    "ApprovalStatus",
    "AuditEvent",
    "Decision",
    "FileLimitError",
    "FileTools",
    "PathGuard",
    "PathSecurityError",
    "Policy",
    "PolicyConfigError",
    "PolicyDeniedError",
    "PolicyError",
    "PolicyRule",
]

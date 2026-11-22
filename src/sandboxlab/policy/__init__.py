"""Explicit, fail-closed policies, approvals and confined file tools."""

from .approvals import (
    ApprovalManager,
    ApprovalRequest,
    ApprovalStatus,
    AuditEvent,
    PersistentApprovalManager,
)
from .errors import (
    ApprovalDeniedError,
    ApprovalError,
    ApprovalIntegrityError,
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
    "ApprovalIntegrityError",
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
    "PersistentApprovalManager",
    "Policy",
    "PolicyConfigError",
    "PolicyDeniedError",
    "PolicyError",
    "PolicyRule",
]

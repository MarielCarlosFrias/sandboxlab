"""Explicit, fail-closed policies, approvals and confined file tools."""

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
from .guard import PathGuard
from .policy import Action, Decision, Policy, PolicyRule

__all__ = [
    "Action",
    "ApprovalDeniedError",
    "ApprovalError",
    "ApprovalRequiredError",
    "Decision",
    "FileLimitError",
    "PathGuard",
    "PathSecurityError",
    "Policy",
    "PolicyConfigError",
    "PolicyDeniedError",
    "PolicyError",
    "PolicyRule",
]

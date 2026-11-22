"""Exceptions raised by the policy SDK."""


class PolicyError(Exception):
    """Base class for policy failures."""


class PolicyConfigError(PolicyError, ValueError):
    """A policy definition is malformed or unsafe."""


class PathSecurityError(PolicyError, ValueError):
    """A path is outside its scope or contains an unsafe component."""


class PolicyDeniedError(PolicyError, PermissionError):
    """The effective policy decision is DENY."""


class ApprovalError(PolicyError):
    """Base class for approval failures."""


class ApprovalIntegrityError(ApprovalError):
    """Persisted approval state or its audit chain was tampered with."""


class ApprovalDeniedError(ApprovalError, PermissionError):
    """An approval was requested for an action that is not ASK."""


class ApprovalRequiredError(ApprovalError, PermissionError):
    """An explicit, approved one-shot token is required."""


class FileLimitError(PolicyError, ValueError):
    """A file operation would exceed its configured byte limit."""

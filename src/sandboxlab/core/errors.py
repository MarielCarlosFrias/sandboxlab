"""SandboxLab errors and exit codes.

Exit codes (see spec section 11):
    0 = run completed (regardless of the program's own exit code)
    2 = invalid request
    3 = required isolation not available
    4 = internal error
    5 = SandboxLab's own timeout/limit
"""

EXIT_OK = 0
EXIT_INVALID_REQUEST = 2
EXIT_ISOLATION_UNAVAILABLE = 3
EXIT_INTERNAL_ERROR = 4
EXIT_TIMEOUT = 5


class SandboxLabError(Exception):
    """Base class for all SandboxLab errors."""

    exit_code = EXIT_INTERNAL_ERROR

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class InvalidRequestError(SandboxLabError):
    """The run request is invalid (missing binary, bad limits, ...)."""

    exit_code = EXIT_INVALID_REQUEST


class IsolationUnavailableError(SandboxLabError):
    """The isolation level required by the profile is not available."""

    exit_code = EXIT_ISOLATION_UNAVAILABLE


class InternalError(SandboxLabError):
    """Unexpected internal failure."""

    exit_code = EXIT_INTERNAL_ERROR

    def __init__(self, message: str, *args, **kwargs) -> None:
        super().__init__(message, *args, **kwargs)
        #: Hint for the backend: retry with a different staging strategy
        #: (the isolation is the same, only the preparation changes).
        self.fallback_copy_bundle = False

"""Explicit, policy-controlled OpenAI-compatible chat completions worker.

The endpoint is the full chat-completions URL. There are deliberately no
provider defaults: both endpoint and model must come from the constructor or
SANDBOXLAB_LLM_* environment variables before any network I/O is attempted.
Only Python's standard library is used for HTTP and JSON handling.
"""

from __future__ import annotations

import json
import math
import os
from collections.abc import Callable, Iterable, Mapping
from http.client import HTTPException
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    OpenerDirector,
    ProxyHandler,
    Request,
    build_opener,
)

from ..policy import (
    Action,
    ApprovalManager,
    ApprovalRequiredError,
    Decision,
    Policy,
    PolicyDeniedError,
)
from .subagents import Subagent

_DEFAULT_TIMEOUT_S = 30.0
_DEFAULT_MAX_RESPONSE_BYTES = 1_000_000
_DEFAULT_MAX_REQUEST_BYTES = 1_000_000
_DEFAULT_MAX_PROMPT_CHARS = 64_000
_DEFAULT_MAX_MESSAGES = 64


class LLMError(Exception):
    """Base class for explicit LLM configuration, transport and data errors."""


class LLMConfigurationError(LLMError, ValueError):
    """The adapter is missing explicit configuration or has unsafe settings."""


class LLMRequestError(LLMError, ValueError):
    """A prompt or message list cannot be sent safely."""


class LLMLimitError(LLMError, ValueError):
    """A configured request or response limit was exceeded."""


class LLMTransportError(LLMError):
    """The HTTP request failed without producing a valid response."""


class LLMTimeoutError(LLMTransportError):
    """The configured HTTP timeout expired."""


class LLMHTTPError(LLMTransportError):
    """The server returned a non-success HTTP status."""

    def __init__(self, status_code: int) -> None:
        self.status_code = status_code
        super().__init__(f"LLM HTTP request failed with status {status_code}")


class LLMResponseError(LLMError, ValueError):
    """The response is not a supported chat-completions JSON response."""


LLMWorkerError = LLMError
LLMConfigError = LLMConfigurationError


class _NoRedirectHandler(HTTPRedirectHandler):
    """Never redirect an approved request to a different policy scope."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def _env_value(value: Any, name: str, default: Any = None) -> Any:
    if value is not None:
        return value
    return os.environ.get(name, default)


def _positive_float(value: Any, name: str) -> float:
    if isinstance(value, bool):
        raise LLMConfigurationError(f"{name} must be a finite positive number")
    try:
        result = float(value)
    except (TypeError, ValueError) as exc:
        raise LLMConfigurationError(f"{name} must be a finite positive number") from exc
    if not math.isfinite(result) or result <= 0:
        raise LLMConfigurationError(f"{name} must be a finite positive number")
    return result


def _positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise LLMConfigurationError(f"{name} must be a positive integer")
    try:
        result = int(value)
    except ValueError as exc:
        raise LLMConfigurationError(f"{name} must be a positive integer") from exc
    if isinstance(value, str) and str(result) != value.strip():
        raise LLMConfigurationError(f"{name} must be a positive integer")
    if result <= 0:
        raise LLMConfigurationError(f"{name} must be a positive integer")
    return result


def _optional_text(value: Any, name: str) -> str | None:
    if value is not None and not isinstance(value, str):
        raise LLMConfigurationError(f"{name} must be a string")
    return value


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON number: {value}")


class LLMWorker:
    """Synchronous OpenAI-compatible chat client and SubagentRegistry worker.

    Policy is optional, but when supplied its normal fail-closed semantics
    apply. ASK requires an already approved, exactly scoped one-shot token;
    this class never creates or approves approval requests itself.
    """

    def __init__(
        self,
        endpoint: str | None = None,
        model: str | None = None,
        api_key: str | None = None,
        *,
        timeout_s: float | None = None,
        max_response_bytes: int | None = None,
        max_request_bytes: int | None = None,
        max_prompt_chars: int | None = None,
        max_messages: int | None = None,
        max_tokens: int | None = None,
        policy: Policy | None = None,
        approvals: ApprovalManager | None = None,
        approval_manager: ApprovalManager | None = None,
    ) -> None:
        self.endpoint = _optional_text(
            _env_value(endpoint, "SANDBOXLAB_LLM_ENDPOINT"), "endpoint"
        )
        self.model = _optional_text(_env_value(model, "SANDBOXLAB_LLM_MODEL"), "model")
        self.api_key = _optional_text(
            _env_value(api_key, "SANDBOXLAB_LLM_API_KEY"), "api_key"
        )
        timeout = _env_value(timeout_s, "SANDBOXLAB_LLM_TIMEOUT_S")
        if timeout is None:
            timeout = os.environ.get("SANDBOXLAB_LLM_TIMEOUT", _DEFAULT_TIMEOUT_S)
        self.timeout_s = _positive_float(timeout, "timeout_s")
        self.max_response_bytes = _positive_int(
            _env_value(
                max_response_bytes,
                "SANDBOXLAB_LLM_MAX_RESPONSE_BYTES",
                _DEFAULT_MAX_RESPONSE_BYTES,
            ),
            "max_response_bytes",
        )
        self.max_request_bytes = _positive_int(
            _env_value(
                max_request_bytes,
                "SANDBOXLAB_LLM_MAX_REQUEST_BYTES",
                _DEFAULT_MAX_REQUEST_BYTES,
            ),
            "max_request_bytes",
        )
        self.max_prompt_chars = _positive_int(
            _env_value(
                max_prompt_chars,
                "SANDBOXLAB_LLM_MAX_PROMPT_CHARS",
                _DEFAULT_MAX_PROMPT_CHARS,
            ),
            "max_prompt_chars",
        )
        self.max_messages = _positive_int(
            _env_value(
                max_messages, "SANDBOXLAB_LLM_MAX_MESSAGES", _DEFAULT_MAX_MESSAGES
            ),
            "max_messages",
        )
        raw_max_tokens = _env_value(max_tokens, "SANDBOXLAB_LLM_MAX_TOKENS")
        self.max_tokens = (
            None
            if raw_max_tokens is None or raw_max_tokens == ""
            else _positive_int(raw_max_tokens, "max_tokens")
        )

        if policy is not None and not isinstance(policy, Policy):
            raise TypeError("policy must be a Policy")
        if approval_manager is not None:
            if approvals is not None and approvals is not approval_manager:
                raise ValueError(
                    "approvals and approval_manager must be the same manager"
                )
            approvals = approval_manager
        if approvals is not None and not isinstance(approvals, ApprovalManager):
            raise TypeError("approvals must be an ApprovalManager")
        self.policy = policy
        self.approvals = approvals

    def _configuration(self) -> tuple[str, str, str, int]:
        endpoint = self.endpoint.strip() if self.endpoint is not None else ""
        model = self.model.strip() if self.model is not None else ""
        if not endpoint:
            raise LLMConfigurationError(
                "Explicit LLM endpoint is required (constructor or "
                "SANDBOXLAB_LLM_ENDPOINT)"
            )
        if not model:
            raise LLMConfigurationError(
                "Explicit LLM model is required (constructor or SANDBOXLAB_LLM_MODEL)"
            )
        if any(character in endpoint for character in "\x00\r\n"):
            raise LLMConfigurationError("LLM endpoint contains invalid characters")
        try:
            parsed = urlsplit(endpoint)
            host = parsed.hostname
            port = parsed.port
        except ValueError as exc:
            raise LLMConfigurationError("Invalid LLM endpoint") from exc
        scheme = parsed.scheme.lower()
        if (
            scheme not in {"http", "https"}
            or not parsed.netloc
            or not host
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
        ):
            raise LLMConfigurationError(
                "LLM endpoint must be an HTTP(S) URL without credentials or fragment"
            )
        port = port if port is not None else (443 if scheme == "https" else 80)
        host = host.lower().rstrip(".")
        if not host or not 1 <= port <= 65535:
            raise LLMConfigurationError("LLM endpoint host or port is invalid")
        return endpoint, model, host, port

    def _message_list(
        self, messages: Iterable[Mapping[str, str]], system_prompt: str | None
    ) -> list[dict[str, str]]:
        if isinstance(messages, (str, bytes, bytearray)):
            raise LLMRequestError("messages must be an iterable of message objects")
        normalized: list[dict[str, str]] = []
        if system_prompt is not None:
            if not isinstance(system_prompt, str) or not system_prompt.strip():
                raise LLMRequestError("system_prompt must be a non-empty string")
            normalized.append({"role": "system", "content": system_prompt})
        try:
            iterator = iter(messages)
        except TypeError as exc:
            raise LLMRequestError("messages must be iterable") from exc
        for message in iterator:
            if len(normalized) >= self.max_messages:
                raise LLMLimitError("LLM message count exceeds max_messages")
            if not isinstance(message, Mapping):
                raise LLMRequestError("each message must be a mapping")
            role = message.get("role")
            content = message.get("content")
            if not isinstance(role, str) or role not in {
                "system",
                "user",
                "assistant",
            }:
                raise LLMRequestError("message role must be system, user or assistant")
            if not isinstance(content, str) or not content.strip():
                raise LLMRequestError("message content must be a non-empty string")
            normalized.append({"role": role, "content": content})
        if not normalized:
            raise LLMRequestError("at least one message is required")
        return normalized

    def _payload(
        self,
        messages: Iterable[Mapping[str, str]],
        system_prompt: str | None,
    ) -> bytes:
        _endpoint, model, _host, _port = self._configuration()
        normalized = self._message_list(messages, system_prompt)
        if (
            sum(len(message["content"]) for message in normalized)
            > self.max_prompt_chars
        ):
            raise LLMLimitError("LLM prompt exceeds max_prompt_chars")
        body: dict[str, Any] = {"model": model, "messages": normalized}
        if self.max_tokens is not None:
            body["max_tokens"] = self.max_tokens
        try:
            encoded = json.dumps(
                body, ensure_ascii=False, allow_nan=False, separators=(",", ":")
            ).encode("utf-8")
        except (UnicodeError, ValueError) as exc:
            raise LLMRequestError("LLM request is not valid UTF-8 JSON") from exc
        if len(encoded) > self.max_request_bytes:
            raise LLMLimitError("LLM request exceeds max_request_bytes")
        return encoded

    def _authorize_network(self, host: str, port: int, approval_id: str | None) -> None:
        if self.policy is None:
            return
        decision = self.policy.evaluate(Action.NETWORK, host=host, port=port)
        if decision is Decision.DENY:
            raise PolicyDeniedError(f"NETWORK denied for {host}:{port}")
        if decision is Decision.ASK:
            if self.approvals is None or approval_id is None:
                raise ApprovalRequiredError(
                    "An explicit approved one-shot NETWORK approval_id is required"
                )
            if not self.approvals.consume(
                approval_id, Action.NETWORK, host=host, port=port
            ):
                raise ApprovalRequiredError(
                    "NETWORK approval is missing, expired, consumed or out of scope"
                )

    @staticmethod
    def _opener() -> OpenerDirector:
        # Ambient proxies and redirects must not silently change the approved
        # destination or forward Authorization elsewhere.
        return build_opener(ProxyHandler({}), _NoRedirectHandler())

    def _read_response(self, response: Any) -> bytes:
        content_length = response.headers.get("Content-Length")
        if content_length is not None:
            try:
                declared = int(content_length)
            except ValueError as exc:
                raise LLMResponseError("Invalid LLM Content-Length") from exc
            if declared < 0:
                raise LLMResponseError("Invalid LLM Content-Length")
            if declared > self.max_response_bytes:
                raise LLMLimitError("LLM response exceeds max_response_bytes")
        raw = response.read(self.max_response_bytes + 1)
        if len(raw) > self.max_response_bytes:
            raise LLMLimitError("LLM response exceeds max_response_bytes")
        return raw

    @staticmethod
    def _extract_content(raw: bytes) -> str:
        try:
            text = raw.decode("utf-8")
            data = json.loads(
                text,
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_json_constant,
            )
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise LLMResponseError("LLM response is not valid strict JSON") from exc
        if not isinstance(data, dict) or "error" in data:
            raise LLMResponseError("LLM response must be a successful JSON object")
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise LLMResponseError("LLM response must contain a non-empty choices list")
        choice = choices[0]
        if not isinstance(choice, dict):
            raise LLMResponseError("LLM response choice must be an object")
        if choice.get("finish_reason") in {"length", "content_filter"}:
            raise LLMResponseError("LLM response was truncated or filtered")
        message = choice.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise LLMResponseError("LLM response message content must be a string")
        return message["content"]

    def chat(
        self,
        messages: Iterable[Mapping[str, str]],
        *,
        system_prompt: str | None = None,
        approval_id: str | None = None,
    ) -> str:
        """Return the first assistant message after one bounded HTTP POST."""
        endpoint, _model, host, port = self._configuration()
        payload = self._payload(messages, system_prompt)
        headers = {
            "Accept": "application/json",
            "Accept-Encoding": "identity",
            "Content-Type": "application/json",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = Request(endpoint, data=payload, headers=headers, method="POST")

        # Consume only after all local validation succeeds and immediately
        # before I/O. DENY/ASK failures therefore cause no network request.
        self._authorize_network(host, port, approval_id)
        try:
            with self._opener().open(request, timeout=self.timeout_s) as response:
                raw = self._read_response(response)
        except HTTPError as exc:
            status = exc.code
            exc.close()
            raise LLMHTTPError(status) from None
        except URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise LLMTimeoutError("LLM HTTP request timed out") from None
            raise LLMTransportError("LLM HTTP transport failed") from None
        except TimeoutError:
            raise LLMTimeoutError("LLM HTTP request timed out") from None
        except (OSError, HTTPException):
            raise LLMTransportError("LLM HTTP transport failed") from None
        return self._extract_content(raw)

    def complete(
        self,
        prompt: str,
        *,
        system_prompt: str | None = None,
        approval_id: str | None = None,
    ) -> str:
        """Complete one user prompt; there is no implicit provider or retry."""
        if not isinstance(prompt, str) or not prompt.strip():
            raise LLMRequestError("prompt must be a non-empty string")
        return self.chat(
            [{"role": "user", "content": prompt}],
            system_prompt=system_prompt,
            approval_id=approval_id,
        )

    def as_worker(
        self,
        *,
        approval_id: str | None = None,
        system_prompt: str | None = None,
    ) -> Callable[[Subagent], str]:
        """Adapt this client to SubagentRegistry.create(worker=...).

        DELEGATE and EXECUTE remain the registry's responsibility. The optional
        token here is exclusively for this worker's NETWORK action and is
        one-shot, so later rounds need a newly approved token.
        """

        def worker(agent: Subagent) -> str:
            if agent.cancel_event.is_set():
                raise LLMError("Subagent was cancelled before the LLM request")
            messages: list[dict[str, str]] = []
            for item in agent.messages:
                if item.sender == agent.name:
                    role = "assistant"
                elif item.recipient == agent.name:
                    role = "user"
                else:
                    raise LLMRequestError("Subagent contains an out-of-scope message")
                messages.append({"role": role, "content": item.content})
            if not messages:
                raise LLMRequestError("Subagent has no prompt message")
            return self.chat(
                messages, system_prompt=system_prompt, approval_id=approval_id
            )

        return worker


OpenAICompatibleWorker = LLMWorker
OpenAICompatibleClient = LLMWorker

__all__ = [
    "LLMConfigError",
    "LLMConfigurationError",
    "LLMError",
    "LLMHTTPError",
    "LLMLimitError",
    "LLMRequestError",
    "LLMResponseError",
    "LLMTimeoutError",
    "LLMTransportError",
    "LLMWorker",
    "LLMWorkerError",
    "OpenAICompatibleClient",
    "OpenAICompatibleWorker",
]

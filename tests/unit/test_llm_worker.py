"""Local-only tests for the OpenAI-compatible subagent worker."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from sandboxlab.core.llm_worker import (
    LLMConfigurationError,
    LLMHTTPError,
    LLMLimitError,
    LLMResponseError,
    LLMTimeoutError,
    LLMWorker,
)
from sandboxlab.core.subagents import AgentStatus, SubagentRegistry
from sandboxlab.policy import (
    Action,
    ApprovalManager,
    ApprovalRequiredError,
    ApprovalStatus,
    Decision,
    Policy,
    PolicyDeniedError,
    PolicyRule,
)

_ENV_NAMES = (
    "SANDBOXLAB_LLM_ENDPOINT",
    "SANDBOXLAB_LLM_MODEL",
    "SANDBOXLAB_LLM_API_KEY",
    "SANDBOXLAB_LLM_TIMEOUT_S",
    "SANDBOXLAB_LLM_TIMEOUT",
    "SANDBOXLAB_LLM_MAX_RESPONSE_BYTES",
    "SANDBOXLAB_LLM_MAX_REQUEST_BYTES",
    "SANDBOXLAB_LLM_MAX_PROMPT_CHARS",
    "SANDBOXLAB_LLM_MAX_MESSAGES",
    "SANDBOXLAB_LLM_MAX_TOKENS",
)


def completion(content: str) -> bytes:
    return json.dumps(
        {
            "id": "local-response",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": content},
                    "finish_reason": "stop",
                }
            ],
        }
    ).encode("utf-8")


class Reply:
    def __init__(
        self,
        body: bytes,
        *,
        status: int = 200,
        delay_s: float = 0.0,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.body = body
        self.status = status
        self.delay_s = delay_s
        self.headers = headers or {}


class LocalLLMServer:
    """Bounded request capture and scripted responses on IPv4 loopback."""

    def __init__(self) -> None:
        self.replies: list[Reply] = []
        self.requests: list[dict] = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                try:
                    body = json.loads(raw)
                except (UnicodeError, ValueError):
                    body = None
                owner.requests.append(
                    {
                        "path": self.path,
                        "headers": {
                            key.lower(): value for key, value in self.headers.items()
                        },
                        "body": body,
                    }
                )
                reply = (
                    owner.replies.pop(0)
                    if owner.replies
                    else Reply(b'{"error":"unexpected request"}', status=500)
                )
                if reply.delay_s:
                    time.sleep(reply.delay_s)
                try:
                    self.send_response(reply.status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(reply.body)))
                    for key, value in reply.headers.items():
                        self.send_header(key, value)
                    self.end_headers()
                    self.wfile.write(reply.body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, _format: str, *_args: object) -> None:
                return

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def host(self) -> str:
        return "127.0.0.1"

    @property
    def port(self) -> int:
        return self.httpd.server_address[1]

    @property
    def endpoint(self) -> str:
        return f"http://{self.host}:{self.port}/v1/chat/completions"

    def queue(
        self,
        body: bytes | str = b"",
        *,
        content: str | None = None,
        status: int = 200,
        delay_s: float = 0.0,
        headers: dict[str, str] | None = None,
    ) -> None:
        if content is not None:
            body = completion(content)
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.replies.append(
            Reply(body, status=status, delay_s=delay_s, headers=headers)
        )

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


@pytest.fixture(autouse=True)
def clear_llm_environment(monkeypatch):
    for name in _ENV_NAMES:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def local_server():
    server = LocalLLMServer()
    try:
        yield server
    finally:
        server.close()


def client_for(server: LocalLLMServer, **kwargs) -> LLMWorker:
    return LLMWorker(endpoint=server.endpoint, model="local-test-model", **kwargs)


def test_success_real_local_http_auth_and_request_contract(local_server):
    local_server.queue(content="olá, worker")
    client = client_for(local_server, api_key="local-secret", max_tokens=123)

    assert client.complete("Diz olá") == "olá, worker"

    assert len(local_server.requests) == 1
    request = local_server.requests[0]
    assert request["path"] == "/v1/chat/completions"
    assert request["headers"]["authorization"] == "Bearer local-secret"
    assert request["headers"]["content-type"] == "application/json"
    assert request["headers"]["accept-encoding"] == "identity"
    assert request["body"] == {
        "model": "local-test-model",
        "messages": [{"role": "user", "content": "Diz olá"}],
        "max_tokens": 123,
    }


def test_constructor_configuration_can_come_from_environment(local_server, monkeypatch):
    monkeypatch.setenv("SANDBOXLAB_LLM_ENDPOINT", local_server.endpoint)
    monkeypatch.setenv("SANDBOXLAB_LLM_MODEL", "environment-model")
    monkeypatch.setenv("SANDBOXLAB_LLM_API_KEY", "environment-key")
    monkeypatch.setenv("SANDBOXLAB_LLM_TIMEOUT_S", "2.5")
    monkeypatch.setenv("SANDBOXLAB_LLM_MAX_RESPONSE_BYTES", "4096")
    local_server.queue(content="from environment")

    client = LLMWorker()

    assert client.complete("environment") == "from environment"
    assert client.timeout_s == 2.5
    assert client.max_response_bytes == 4096
    assert local_server.requests[0]["headers"]["authorization"] == (
        "Bearer environment-key"
    )
    assert local_server.requests[0]["body"]["model"] == "environment-model"


def test_missing_explicit_endpoint_or_model_never_makes_http_request(local_server):
    with pytest.raises(LLMConfigurationError, match="endpoint"):
        LLMWorker(model="configured-model").complete("no endpoint")
    with pytest.raises(LLMConfigurationError, match="model"):
        LLMWorker(endpoint=local_server.endpoint).complete("no model")
    with pytest.raises(LLMConfigurationError, match="endpoint"):
        LLMWorker(endpoint="", model="configured-model").complete("empty endpoint")

    assert local_server.requests == []


@pytest.mark.parametrize(
    "raw",
    [
        b"{not-json",
        b"[]",
        b"{}",
        b'{"choices":[]}',
        b'{"choices":[{"message":{}}]}',
        b'{"choices":[{"message":{"content":null}}]}',
        b'{"choices":[{"message":{"content":"ok"}}],"value":NaN}',
        b'{"choices":[{"message":{"content":"a"},"message":{"content":"b"}}]}',
        b'{"error":{"message":"provider failure"}}',
    ],
)
def test_invalid_or_untrusted_json_response_is_fail_closed(local_server, raw):
    local_server.queue(raw)
    with pytest.raises(LLMResponseError):
        client_for(local_server).complete("validate response")
    assert len(local_server.requests) == 1


@pytest.mark.parametrize("status", [401, 403, 500, 503])
def test_http_error_is_typed_and_does_not_leak_response_or_key(local_server, status):
    local_server.queue(b"sensitive-provider-detail", status=status)
    client = client_for(local_server, api_key="never-leak-this")

    with pytest.raises(LLMHTTPError) as caught:
        client.complete("request")

    assert caught.value.status_code == status
    assert "sensitive-provider-detail" not in str(caught.value)
    assert "never-leak-this" not in str(caught.value)


def test_timeout_is_enforced_by_local_server(local_server):
    local_server.queue(content="too late", delay_s=0.2)
    client = client_for(local_server, timeout_s=0.02)

    with pytest.raises(LLMTimeoutError):
        client.complete("timeout")


def test_request_and_response_limits_are_fail_closed(local_server):
    with pytest.raises(LLMLimitError, match="max_prompt_chars"):
        client_for(local_server, max_prompt_chars=4).complete("12345")
    with pytest.raises(LLMLimitError, match="max_request_bytes"):
        client_for(local_server, max_request_bytes=16).complete("small")
    with pytest.raises(LLMLimitError, match="max_messages"):
        client_for(local_server, max_messages=1).chat(
            [
                {"role": "user", "content": "one"},
                {"role": "user", "content": "two"},
            ]
        )
    assert local_server.requests == []

    local_server.queue(content="this valid response is over the byte limit")
    with pytest.raises(LLMLimitError, match="max_response_bytes"):
        client_for(local_server, max_response_bytes=32).complete("bounded")
    assert len(local_server.requests) == 1


@pytest.mark.parametrize(
    "kwargs",
    [
        {"timeout_s": 0},
        {"timeout_s": float("nan")},
        {"max_response_bytes": 0},
        {"max_request_bytes": False},
        {"max_prompt_chars": -1},
        {"max_messages": 0},
        {"max_tokens": -2},
    ],
)
def test_invalid_limits_are_rejected_at_construction(local_server, kwargs):
    with pytest.raises(LLMConfigurationError):
        client_for(local_server, **kwargs)
    assert local_server.requests == []


def network_policy(server: LocalLLMServer, decision: Decision) -> Policy:
    return Policy(
        rules=(
            PolicyRule(
                Action.NETWORK,
                decision,
                host=server.host,
                port=server.port,
            ),
        )
    )


def test_network_deny_and_allow_policy(local_server):
    denied = client_for(
        local_server, policy=network_policy(local_server, Decision.DENY)
    )
    with pytest.raises(PolicyDeniedError):
        denied.complete("denied")
    assert local_server.requests == []

    local_server.queue(content="allowed")
    allowed = client_for(
        local_server, policy=network_policy(local_server, Decision.ALLOW)
    )
    assert allowed.complete("allowed") == "allowed"
    assert len(local_server.requests) == 1


def test_network_ask_requires_approved_scoped_one_shot_token(local_server):
    policy = network_policy(local_server, Decision.ASK)
    approvals = ApprovalManager(policy)
    client = client_for(local_server, policy=policy, approvals=approvals)

    with pytest.raises(ApprovalRequiredError):
        client.complete("missing token")
    request = approvals.request(
        Action.NETWORK, host=local_server.host, port=local_server.port
    )
    with pytest.raises(ApprovalRequiredError):
        client.complete("pending token", approval_id=request.id)
    assert request.status is ApprovalStatus.PENDING
    assert local_server.requests == []

    assert approvals.approve(request.id)
    local_server.queue(content="approved once")
    assert client.complete("approved", approval_id=request.id) == "approved once"
    assert approvals.get(request.id).status is ApprovalStatus.CONSUMED

    with pytest.raises(ApprovalRequiredError):
        client.complete("reuse token", approval_id=request.id)
    assert len(local_server.requests) == 1
    assert approvals.verify_audit()


def test_redirect_is_not_followed(local_server):
    local_server.queue(
        b"redirect",
        status=302,
        headers={"Location": local_server.endpoint},
    )
    local_server.queue(content="must not be fetched")

    with pytest.raises(LLMHTTPError) as caught:
        client_for(local_server).complete("no redirect")

    assert caught.value.status_code == 302
    assert len(local_server.requests) == 1


def test_subagent_registry_integration_with_all_one_shot_approvals(
    local_server, tmp_path
):
    policy = Policy(
        rules=(
            PolicyRule(Action.DELEGATE, Decision.ASK, path=str(tmp_path)),
            PolicyRule(Action.EXECUTE, Decision.ASK, path=str(tmp_path)),
            PolicyRule(
                Action.NETWORK,
                Decision.ASK,
                host=local_server.host,
                port=local_server.port,
            ),
        )
    )
    approvals = ApprovalManager(policy)
    registry = SubagentRegistry(tmp_path, policy=policy, approvals=approvals)
    client = client_for(local_server, policy=policy, approvals=approvals)
    agent_path = tmp_path / ".sandboxlab-agents" / "llm"

    with pytest.raises(ApprovalRequiredError):
        registry.create("llm", "local LLM")

    delegate = approvals.request(Action.DELEGATE, path=agent_path)
    execute_path = agent_path
    network = approvals.request(
        Action.NETWORK, host=local_server.host, port=local_server.port
    )
    assert approvals.approve(delegate.id)
    assert approvals.approve(network.id)
    row = registry.create(
        "llm",
        "local LLM",
        worker=client.as_worker(
            approval_id=network.id, system_prompt="Respond briefly"
        ),
        approval_id=delegate.id,
    )

    with pytest.raises(ApprovalRequiredError):
        registry.send_message("llm", "not approved")
    assert local_server.requests == []

    execute = approvals.request(Action.EXECUTE, path=execute_path)
    assert approvals.approve(execute.id)
    local_server.queue(content="registry-ok")
    registry.send_message("llm", "hello registry", approval_id=execute.id)
    thread = registry._threads.get("llm")
    if thread is not None:
        thread.join(timeout=2)
        assert not thread.is_alive()

    assert row.result == "registry-ok"
    assert row.status is AgentStatus.INACTIVE
    assert approvals.get(delegate.id).status is ApprovalStatus.CONSUMED
    assert approvals.get(execute.id).status is ApprovalStatus.CONSUMED
    assert approvals.get(network.id).status is ApprovalStatus.CONSUMED
    assert local_server.requests[0]["body"]["messages"] == [
        {"role": "system", "content": "Respond briefly"},
        {"role": "user", "content": "hello registry"},
    ]
    assert approvals.verify_audit()

"""Wiring tests for the MCP server with a fake SDK (no network, no SDK install)."""

from __future__ import annotations

import sys
import types

import pytest

from sandboxlab.mcp_server import server, tools


class _FakeToolAnnotations:
    def __init__(self, **hints) -> None:
        self.hints = hints
        for key, value in hints.items():
            setattr(self, key, value)


class _FakeMCP:
    def __init__(self, name: str) -> None:
        self.name = name
        self.registered: dict[str, object] = {}
        self.annotations: dict[str, object] = {}
        self.run_called = False

    def tool(self, *args, annotations=None, **kwargs):
        def decorator(func):
            self.registered[func.__name__] = func
            self.annotations[func.__name__] = annotations
            return func

        return decorator

    def run(self) -> None:
        self.run_called = True


@pytest.fixture
def fake_sdk(monkeypatch):
    mcp_module = types.ModuleType("mcp")
    server_module = types.ModuleType("mcp.server")
    fastmcp_module = types.ModuleType("mcp.server.fastmcp")
    fastmcp_module.FastMCP = _FakeMCP
    types_module = types.ModuleType("mcp.types")
    types_module.ToolAnnotations = _FakeToolAnnotations
    monkeypatch.setitem(sys.modules, "mcp", mcp_module)
    monkeypatch.setitem(sys.modules, "mcp.server", server_module)
    monkeypatch.setitem(sys.modules, "mcp.server.fastmcp", fastmcp_module)
    monkeypatch.setitem(sys.modules, "mcp.types", types_module)
    monkeypatch.setitem(sys.modules, "mcp.server.mcpserver", None)
    return fastmcp_module


EXPECTED_TOOLS = {
    "sandbox_run",
    "sandbox_settings",
    "sandbox_logs",
    "sandbox_cancel",
    "sandbox_list_runs",
    "sandbox_get_report",
    "sandbox_diff_fs",
    "sandbox_probe",
}


def test_create_server_registers_every_tool(fake_sdk):
    mcp = server.create_server()
    assert mcp.name == "sandboxlab"
    assert set(mcp.registered) == EXPECTED_TOOLS


def test_tools_delegate_to_the_tools_module(fake_sdk, monkeypatch):
    calls: list[tuple[str, tuple, dict]] = []

    def recorder(name):
        def fake(*args, **kwargs):
            calls.append((name, args, kwargs))
            return {"tool": name}

        return fake

    for name in (
        "tool_sandbox_run",
        "tool_sandbox_settings",
        "tool_sandbox_logs",
        "tool_sandbox_cancel",
        "tool_list_runs",
        "tool_get_report",
        "tool_diff_fs",
        "tool_probe",
    ):
        monkeypatch.setattr(tools, name, recorder(name))

    mcp = server.create_server()
    registered = mcp.registered

    assert registered["sandbox_run"](
        "app.bin",
        ["--x"],
        None,
        30,
        256,
        input_files=["dados.txt"],
        entrypoint="main",
        wait=False,
    ) == {"tool": "tool_sandbox_run"}
    assert registered["sandbox_settings"]("get", {"keep_runs": 5}) == {
        "tool": "tool_sandbox_settings"
    }
    assert registered["sandbox_logs"]("run-1") == {"tool": "tool_sandbox_logs"}
    assert registered["sandbox_cancel"]("run-1") == {"tool": "tool_sandbox_cancel"}
    assert registered["sandbox_list_runs"](7) == {"tool": "tool_list_runs"}
    assert registered["sandbox_get_report"]("run-1") == {"tool": "tool_get_report"}
    assert registered["sandbox_diff_fs"]("run-1") == {"tool": "tool_diff_fs"}
    assert registered["sandbox_probe"]() == {"tool": "tool_probe"}

    run_call = calls[0]
    assert run_call[0] == "tool_sandbox_run"
    assert run_call[1][:5] == ("app.bin", ["--x"], None, 30, 256)
    assert run_call[2] == {
        "input_files": ["dados.txt"],
        "entrypoint": "main",
        "wait": False,
        "monitor_syscalls": False,
        "detail": "normal",
    }
    assert calls[1] == ("tool_sandbox_settings", ("get", {"keep_runs": 5}), {})


def test_server_supports_mcp_v2_module_name(fake_sdk, monkeypatch):
    modern = types.ModuleType("mcp.server.mcpserver")
    created: list[_FakeMCP] = []

    class ModernServer(_FakeMCP):
        def __init__(self, name: str) -> None:
            super().__init__(name)
            created.append(self)

    modern.MCPServer = ModernServer
    monkeypatch.setitem(sys.modules, "mcp.server.mcpserver", modern)
    monkeypatch.setitem(sys.modules, "mcp.server.fastmcp", None)

    mcp = server.create_server()
    assert created == [mcp]
    assert set(mcp.registered) == EXPECTED_TOOLS


def test_missing_sdk_exits_with_install_hint(monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "mcp.server.fastmcp", None)
    monkeypatch.setitem(sys.modules, "mcp.server.mcpserver", None)
    with pytest.raises(SystemExit) as excinfo:
        server.create_server()
    assert server.SDK_HINT in str(excinfo.value)


def test_main_runs_the_server(fake_sdk, monkeypatch):
    instances: list[_FakeMCP] = []

    class TrackingMCP(_FakeMCP):
        def __init__(self, name: str) -> None:
            super().__init__(name)
            instances.append(self)

    fake_sdk.FastMCP = TrackingMCP
    server.main()
    assert len(instances) == 1
    assert instances[0].run_called is True

"""Every MCP tool must declare the four behaviour hints explicitly.

Lists the tools the way a client does (``tools/list``) when the real SDK
is installed; without the optional SDK extra, the same registration is
exercised through a fake double that captures the annotations.
"""

from __future__ import annotations

import asyncio
import inspect
import sys
import types

from sandboxlab.mcp_server import server

HINTS = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")

# name -> (readOnlyHint, destructiveHint, idempotentHint, openWorldHint)
EXPECTED: dict[str, tuple[bool, bool, bool, bool]] = {
    # Arbitrary program execution; new run/report each call, and network
    # profiles are allowed when the server config authorises them.
    "sandbox_run": (False, True, False, True),
    # get reads, set/reset persist (overwriting settings irreversibly).
    "sandbox_settings": (False, True, True, False),
    "sandbox_logs": (True, False, True, False),
    # Interrupting a run irreversibly loses its in-progress work.
    "sandbox_cancel": (False, True, True, False),
    "sandbox_list_runs": (True, False, True, False),
    "sandbox_get_report": (True, False, True, False),
    "sandbox_diff_fs": (True, False, True, False),
    # Capability probe runs fixed local system utilities when the cache
    # misses, so it is not confined to SandboxLab's own state.
    "sandbox_probe": (True, False, True, True),
}


def _hints_from(annotations) -> dict[str, object]:
    if annotations is None:
        return {}
    if isinstance(annotations, dict):
        data = dict(annotations)
    elif hasattr(annotations, "model_dump"):
        data = annotations.model_dump(by_alias=True, exclude_none=True)
    elif isinstance(getattr(annotations, "hints", None), dict):
        data = dict(annotations.hints)
    else:
        data = {
            alias: getattr(annotations, alias, getattr(annotations, snake, None))
            for alias, snake in (
                ("readOnlyHint", "read_only_hint"),
                ("destructiveHint", "destructive_hint"),
                ("idempotentHint", "idempotent_hint"),
                ("openWorldHint", "open_world_hint"),
            )
        }
    return {hint: data[hint] for hint in HINTS if hint in data}


def _list_with_real_sdk() -> dict[str, dict[str, object]]:
    mcp = server.create_server()
    tools = mcp.list_tools()
    if inspect.isawaitable(tools):
        tools = asyncio.run(tools)
    return {tool.name: _hints_from(tool.annotations) for tool in tools}


def _list_with_fake_sdk(monkeypatch) -> dict[str, dict[str, object]]:
    class FakeAnnotations:
        def __init__(self, **hints) -> None:
            self.hints = hints
            for key, value in hints.items():
                setattr(self, key, value)

    class FakeMCP:
        def __init__(self, name: str) -> None:
            self.name = name
            self.captured: dict[str, object] = {}

        def tool(self, *args, annotations=None, **kwargs):
            def decorator(func):
                self.captured[func.__name__] = annotations
                return func

            return decorator

        def run(self) -> None:
            pass

    fastmcp_module = types.ModuleType("mcp.server.fastmcp")
    fastmcp_module.FastMCP = FakeMCP
    types_module = types.ModuleType("mcp.types")
    types_module.ToolAnnotations = FakeAnnotations
    monkeypatch.setitem(sys.modules, "mcp", types.ModuleType("mcp"))
    monkeypatch.setitem(sys.modules, "mcp.server", types.ModuleType("mcp.server"))
    monkeypatch.setitem(sys.modules, "mcp.server.fastmcp", fastmcp_module)
    monkeypatch.setitem(sys.modules, "mcp.types", types_module)
    monkeypatch.setitem(sys.modules, "mcp.server.mcpserver", None)

    mcp = server.create_server()
    return {name: _hints_from(ann) for name, ann in mcp.captured.items()}


def test_all_tools_declare_explicit_boolean_hints(monkeypatch):
    try:
        listed = _list_with_real_sdk()
    except (ImportError, SystemExit):
        listed = _list_with_fake_sdk(monkeypatch)

    assert set(listed) == set(EXPECTED)
    for name, expected in EXPECTED.items():
        hints = listed[name]
        assert set(hints) == set(HINTS), f"{name}: missing/extra hints {hints!r}"
        for hint in HINTS:
            assert isinstance(hints[hint], bool), f"{name}.{hint} = {hints[hint]!r}"
        assert tuple(hints[h] for h in HINTS) == expected, name
        if hints["readOnlyHint"]:
            assert hints["destructiveHint"] is False, name

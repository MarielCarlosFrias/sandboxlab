"""Contract tests for the optional MCP SDK wiring."""

import ast
import inspect

from sandboxlab.mcp_server import server


def test_sandbox_run_profile_defaults_to_settings():
    """The SDK wrapper must not force strict ahead of default_profile."""
    tree = ast.parse(inspect.getsource(server.create_server))
    function = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "sandbox_run"
    )
    args = function.args.args
    defaults = [None] * (
        len(args) - len(function.args.defaults)
    ) + function.args.defaults
    profile_default = defaults[
        next(i for i, arg in enumerate(args) if arg.arg == "profile")
    ]

    assert isinstance(profile_default, ast.Constant)
    assert profile_default.value is None

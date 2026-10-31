"""Shared fixtures and the bwrap availability gate.

Tests marked @pytest.mark.needs_bwrap run real isolated executions and are
skipped automatically when bwrap cannot create namespaces. To run only the
suite that works anywhere:

    pytest -m "not needs_bwrap"
"""

import shutil
import subprocess

import pytest


@pytest.fixture(autouse=True)
def _isolate_run_store(tmp_path, monkeypatch):
    """Safety net (spec §8.4.5): NO test may touch the real data dir.

    Modules bound config helpers at import time
    (`from ..core.config import runs_dir`), so patching config alone is not
    enough: this fixture repoints config AND every module-level binding to
    tmp_path. Test-specific patches still override this fixture (they run
    afterwards), and new tests are isolated by default — the root-cause
    fix for "Read-only file system: ~/.local/share/sandboxlab/...".
    """
    from sandboxlab import probe as probe_mod
    from sandboxlab.backends import qemu_vm, windows_sandbox
    from sandboxlab.core import config, settings, staging
    from sandboxlab.mcp_server import tools
    from sandboxlab.profiles import loader as profiles_loader
    from sandboxlab.report import store
    from sandboxlab.vm import build as vm_build

    base = tmp_path / "data"
    (base / "runs").mkdir(parents=True)
    # config functions themselves (call-time imports resolve here)
    monkeypatch.setattr(config, "data_dir", lambda: base)
    monkeypatch.setattr(config, "runs_dir", lambda: base / "runs")
    monkeypatch.setattr(config, "vm_dir", lambda: base / "vm")
    monkeypatch.setattr(config, "probe_cache_path",
                        lambda: base / "probe_cache.json")
    monkeypatch.setattr(config, "mcp_config_path", lambda: base / "mcp.json")
    # module-level bindings (evaluated at import time)
    for module, name, target in (
        (store, "runs_dir", base / "runs"),
        (staging, "data_dir", base),
        (settings, "config_dir", base / "config"),
        (probe_mod, "probe_cache_path", base / "probe_cache.json"),
        (tools, "mcp_config_path", base / "mcp.json"),
        (profiles_loader, "user_profiles_dir", base / "config" / "profiles"),
        (vm_build, "vm_dir", base / "vm"),
        (qemu_vm, "vm_dir", base / "vm"),
        (windows_sandbox, "data_dir", base),
    ):
        if hasattr(module, name):
            monkeypatch.setattr(
                module, name, lambda target=target: target, raising=False
            )
    # runlog resolves runs_dir at call time via `from .config import ...`
    try:
        from sandboxlab.core import runlog

        monkeypatch.setattr(runlog, "runs_dir", lambda: base / "runs",
                            raising=False)
    except ImportError:  # pragma: no cover
        pass


def bwrap_functional() -> bool:
    """True only when bwrap can actually create namespaces on this host."""
    if shutil.which("bwrap") is None:
        return False
    try:
        return (
            subprocess.run(
                ["bwrap", "--unshare-all", "--ro-bind", "/", "/",
                 "--tmpfs", "/tmp", "--", "true"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=10,
            ).returncode
            == 0
        )
    except (OSError, subprocess.TimeoutExpired):
        return False


def _vm_functional() -> bool:
    """True only when a microVM can actually boot (KVM + qemu + image)."""
    import shutil
    import sys

    if not sys.platform.startswith("linux"):
        return False
    if shutil.which("qemu-system-x86_64") is None:
        return False
    try:
        import os

        if not os.access("/dev/kvm", os.R_OK | os.W_OK):
            return False
    except OSError:
        return False
    try:
        from sandboxlab.probe import get_capabilities

        caps = get_capabilities(refresh=False)
        return bool(caps.vm_installed)
    except Exception:
        return False


def pytest_collection_modifyitems(config, items):
    """Auto-skip by capability: needs_bwrap / needs_vm (never silently):
    skipped counts are always reported (spec §8.4.3)."""
    bwrap_ok = bwrap_functional()
    vm_ok = _vm_functional()
    for item in items:
        if "needs_bwrap" in item.keywords and not bwrap_ok:
            item.add_marker(pytest.mark.skip(
                reason="bwrap sem permissões de namespace nesta máquina"
            ))
        if "needs_vm" in item.keywords and not vm_ok:
            item.add_marker(pytest.mark.skip(
                reason="microVM indisponível (KVM/qemu/imagem em falta)"
            ))

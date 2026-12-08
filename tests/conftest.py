"""Shared fixtures and the bwrap availability gate.

Tests marked @pytest.mark.needs_bwrap run real isolated executions and are
skipped automatically when bwrap cannot create namespaces. To run only the
suite that works anywhere:

    pytest -m "not needs_bwrap"
"""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolate_run_store(tmp_path, monkeypatch, request):
    """Keep reports and settings temporary without hiding a real VM.

    Modules bind config helpers at import time, so patching config alone is
    not enough: repoint config AND every module-level binding to tmp_path.
    The exception is deliberate: ``needs_vm`` tests must see the installed
    image, the real probe/cache and the real CID-lock directory. Their run
    reports, logs, settings and staging data still stay in ``tmp_path``.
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
    needs_real_vm = request.node.get_closest_marker("needs_vm") is not None

    # config functions themselves (call-time imports resolve here). Do not
    # replace data_dir for real-VM tests: config.vm_dir() and the probe cache
    # derive from it. runs_dir remains temporary in either mode.
    if not needs_real_vm:
        monkeypatch.setattr(config, "data_dir", lambda: base)
        monkeypatch.setattr(config, "vm_dir", lambda: base / "vm")
        monkeypatch.setattr(
            config, "probe_cache_path", lambda: base / "probe_cache.json"
        )
    monkeypatch.setattr(config, "runs_dir", lambda: base / "runs")
    monkeypatch.setattr(config, "mcp_config_path", lambda: base / "mcp.json")

    # Module-level bindings (evaluated at import time). VM paths and the
    # probe cache are intentionally left untouched only for needs_vm.
    bindings = [
        (store, "runs_dir", base / "runs"),
        (staging, "data_dir", base),
        (settings, "config_dir", base / "config"),
        (tools, "mcp_config_path", base / "mcp.json"),
        (profiles_loader, "user_profiles_dir", base / "config" / "profiles"),
        (windows_sandbox, "data_dir", base),
    ]
    if not needs_real_vm:
        bindings += [
            (probe_mod, "probe_cache_path", base / "probe_cache.json"),
            (vm_build, "vm_dir", base / "vm"),
            (qemu_vm, "vm_dir", base / "vm"),
        ]
    for module, name, target in bindings:
        if hasattr(module, name):
            monkeypatch.setattr(
                module, name, lambda target=target: target, raising=False
            )
    # runlog resolves runs_dir at call time via `from .config import ...`
    try:
        from sandboxlab.core import runlog

        monkeypatch.setattr(runlog, "runs_dir", lambda: base / "runs", raising=False)
    except ImportError:  # pragma: no cover
        pass


def bwrap_functional() -> bool:
    """True only when bwrap can actually create namespaces on this host."""
    if shutil.which("bwrap") is None:
        return False
    try:
        return (
            subprocess.run(
                [
                    "bwrap",
                    "--unshare-all",
                    "--ro-bind",
                    "/",
                    "/",
                    "--tmpfs",
                    "/tmp",
                    "--",
                    "true",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            ).returncode
            == 0
        )
    except (OSError, subprocess.TimeoutExpired):
        return False


def _vm_unavailable_reason() -> str | None:
    """Explain missing real-VM prerequisites; never boot the VM here."""
    import os
    import sys

    if not sys.platform.startswith("linux"):
        return "microVM de teste requer Linux com KVM"
    if shutil.which("qemu-system-x86_64") is None:
        return "qemu-system-x86_64 indisponível"
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        return "KVM indisponível ou sem permissões de leitura/escrita em /dev/kvm"
    try:
        from sandboxlab.backends.qemu_vm import image_dir, initrd_path
        from sandboxlab.probe import get_capabilities

        # Refresh avoids a stale cache hiding an image installed after the
        # previous probe. This probes capabilities; it does not start QEMU.
        caps = get_capabilities(refresh=True)
        if not caps.vm_installed:
            return "imagem da microVM indisponível (corre: sandboxlab vm install)"
        image = image_dir(caps)
        if image is None:
            return "imagem da microVM sem image.json"
        if not (image / "vmlinuz").is_file() or not initrd_path(image).is_file():
            return f"imagem da microVM incompleta em {image}"
    except Exception as exc:  # noqa: BLE001 -- indisponibilidade vira skip explícito
        return f"probe da microVM falhou: {exc}"
    return None


# Test modules that exercise POSIX-only internals (bwrap, AF_UNIX, gcc
# guest probes, bash scripts, minisign). Windows CI runs its own scope:
# Windows backends, core models/settings, API and packaging are covered.
POSIX_ONLY_MODULES = {
    "test_backend_safety.py",
    "test_benchmark.py",
    "test_bundle.py",
    "test_bwrap_assembly.py",
    "test_bwrap_command.py",
    "test_ci_workflow.py",
    "test_core_bundle.py",
    "test_egress_broker.py",
    "test_egress_runtime.py",
    "test_engine.py",
    "test_full_syscalls_bwrap.py",
    "test_network_loopback.py",
    "test_phase8.py",
    "test_phase9.py",
    "test_phase10.py",
    "test_policy_files.py",
    "test_proxy_log.py",
    "test_qemu_vm_hardening.py",
    "test_seccomp_launch.py",
    "test_staging.py",
    "test_streaming.py",
    "test_syscall_trace.py",
    "test_vm_build.py",
    "test_vm_cli.py",
    "test_vm_protocol.py",
    "test_vm_remote.py",
    "test_vm_selftest.py",
    "test_vm_signing.py",
}


def _net_admin_usable() -> bool:
    """Can this host configure a loopback interface inside a new netns?"""
    if not bwrap_functional():
        return False
    try:
        result = subprocess.run(
            ["unshare", "-n", "sh", "-c", "ip link set lo up"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def pytest_collection_modifyitems(config, items):
    """Auto-skip by capability: needs_bwrap / needs_vm (never silently):
    skipped counts are always reported (spec §8.4.3)."""
    bwrap_ok = bwrap_functional()
    vm_reason = (
        _vm_unavailable_reason()
        if any("needs_vm" in item.keywords for item in items)
        else None
    )
    podman_available = (
        shutil.which("podman") is not None
        or (Path.home() / ".cache/sandboxlab/podman/root/usr/bin/podman").is_file()
    )
    windows_available = sys.platform.startswith("win")
    net_admin_ok = (
        _net_admin_usable()
        if any("needs_net_admin" in item.keywords for item in items)
        else True
    )
    for item in items:
        # On Windows these are covered by their Linux matrix counterparts.
        if (
            windows_available
            and Path(str(item.fspath)).name in POSIX_ONLY_MODULES
            and "needs_windows" not in item.keywords
        ):
            item.add_marker(
                pytest.mark.skip(reason="módulo POSIX; não corre em Windows")
            )
        if "needs_net_admin" in item.keywords and not net_admin_ok:
            item.add_marker(
                pytest.mark.skip(
                    reason="sem CAP_NET_ADMIN para configurar loopback neste host"
                )
            )
        if "needs_podman" in item.keywords and not podman_available:
            item.add_marker(
                pytest.mark.skip(reason="Podman não instalado nesta máquina")
            )
        if "needs_windows" in item.keywords and not windows_available:
            item.add_marker(
                pytest.mark.skip(
                    reason="Windows/WSL/WHPX não está disponível nesta máquina"
                )
            )
        if "needs_bwrap" in item.keywords and not bwrap_ok:
            item.add_marker(
                pytest.mark.skip(
                    reason="bwrap sem permissões de namespace nesta máquina"
                )
            )
        if "needs_vm" in item.keywords and vm_reason is not None:
            item.add_marker(pytest.mark.skip(reason=vm_reason))

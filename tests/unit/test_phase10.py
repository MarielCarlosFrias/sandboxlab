"""Phase 10 unit tests — pure parts of the Windows backends.

These run on ANY OS (they only build commands/strings/locks); real Windows
execution is validated by CI on windows-latest.
"""

import sys
from pathlib import Path

import pytest

from sandboxlab.backends.wsl import build_wsl_command, wsl_conf_text
from sandboxlab.core.models import (  # noqa: E402
    Capabilities,
    Profile,
    Report,
    ReportIsolation,
    ReportRequest,
    RunRequest,
)
from sandboxlab.backends.windows_sandbox import (
    build_wsb_content,
    sandbox_command,
)


# --- WSL2 + bwrap (§8.2) ------------------------------------------------------


def test_wsl_conf_locks_down_windows_access():
    conf = wsl_conf_text()
    assert "[automount]" in conf and "enabled = false" in conf
    assert "[interop]" in conf
    assert "enabled = false" in conf
    assert "appendWindowsPath = false" in conf
    # the point of the rule: no C:\ and no host .exe launching
    assert "automount" in conf and "interop" in conf


def test_build_wsl_command_uses_exec_not_shell():
    cmd = build_wsl_command(["bwrap", "--version"])
    assert cmd == ["wsl.exe", "-d", "sandboxlab", "--exec", "bwrap", "--version"]
    assert "sh" not in cmd and "-c" not in cmd


def test_bwrap_inner_without_status_fd():
    from sandboxlab.backends.base import RunContext
    from sandboxlab.backends.bwrap import build_bwrap_command
    from sandboxlab.core.models import Profile, RunRequest

    tmp = Path("/tmp/x-não-existe")
    tmp.mkdir(parents=True, exist_ok=True)
    (tmp / "input").mkdir(exist_ok=True)
    (tmp / "work").mkdir(exist_ok=True)
    ctx = RunContext(
        run_id="t", workdir=tmp,
        sandbox_dir=tmp / "input", writable_dir=tmp / "work",
    )
    ctx.extra["program_argv"] = ["/sandbox/prog"]
    binary = tmp / "prog"
    binary.write_bytes(b"\x7fELF")
    req = RunRequest(binary=binary)
    cmd = build_bwrap_command(req, ctx, Profile(name="strict"), status_fd=None)
    assert "--json-status-fd" not in cmd          # WSL: fds don't cross wsl.exe
    assert "--unshare-all" in cmd                  # §8.3 hardening intact


def test_wsl_backend_level_and_registration():
    from sandboxlab.backends.wsl import WslBackend

    b = WslBackend()
    assert b.isolation_level == 1
    # on Linux there is no wsl.exe → never available
    from sandboxlab.core.models import Capabilities

    caps = Capabilities(platform="win32", wsl2=True)
    if not sys.platform.startswith("win"):
        assert b.is_available(caps) is False


# --- Windows Sandbox (§8.2) ---------------------------------------------------


def test_wsb_disables_network_and_vgpu():
    xml = build_wsb_content(r"C:\in", r"C:\out", "cmd.exe /c x")
    assert "<Networking>Disable</Networking>" in xml
    assert "<VGpu>Disable</VGpu>" in xml


def test_wsb_input_readonly_output_writable():
    xml = build_wsb_content(r"C:\in", r"C:\out", "cmd.exe /c x")
    in_pos = xml.index(r"C:\in")
    out_pos = xml.index(r"C:\out")
    readonly_after_input = "<ReadOnly>true</ReadOnly>" in xml[in_pos:out_pos]
    readonly_after_output = "<ReadOnly>false</ReadOnly>" in xml[out_pos:]
    assert readonly_after_input and readonly_after_output


def test_wsb_escapes_xml_in_command():
    xml = build_wsb_content(r"C:\in", r"C:\out", 'cmd /c "a<b>&c"')
    assert "a<b>&c" not in xml                    # raw < > & would break the XML
    assert "a&lt;b&gt;&amp;c" in xml              # XML-escaped form present


def test_sandbox_command_captures_output():
    cmd = sandbox_command("prog.exe", ["--flag", "valor"], None)
    assert "sandboxlab-out\\stdout.txt" in cmd
    assert "sandboxlab-out\\stderr.txt" in cmd
    assert '"--flag"' in cmd and '"valor"' in cmd


def test_sandbox_command_with_interpreter():
    cmd = sandbox_command("prog.exe", [], "C:\\Python\\python.exe")
    assert "C:\\Python\\python.exe" in cmd


# --- Job Objects (weak, level 4) -----------------------------------------------


def test_job_objects_never_available_on_linux():
    from sandboxlab.backends.job_objects import JobObjectsBackend
    from sandboxlab.core.models import Capabilities

    if sys.platform.startswith("win"):
        pytest.skip("teste de ausência só corre fora do Windows")
    assert JobObjectsBackend().is_available(Capabilities()) is False


# --- registry -------------------------------------------------------------------


def test_windows_registry_order_and_availability(monkeypatch):
    from sandboxlab import backends

    monkeypatch.setattr(sys, "platform", "win32")
    import shutil as _shutil

    monkeypatch.setattr(_shutil, "which", lambda name: None)
    # must not crash even with no wsl.exe/qemu/pywin32 present
    result = backends._available_backends(
        __import__("sandboxlab.core.models", fromlist=["Capabilities"])
        .Capabilities(platform="win32")
    )
    assert result == []  # fail closed: nothing available, nothing selected


# --- §8.3.3: Windows program kinds (regression: .exe was refused) ---------


def test_detect_pe_and_batch(tmp_path):
    from sandboxlab.backends.bwrap import detect_program_kind, program_argv

    exe = tmp_path / "prog.exe"
    exe.write_bytes(b"MZ" + b"\x90\x00" * 20)   # PE/COFF header
    assert detect_program_kind(exe) == "pe"

    bat = tmp_path / "go.bat"
    bat.write_text("@echo off\r\necho oi\r\n")
    assert detect_program_kind(bat) == "batch"

    assert program_argv("pe", RunRequest(binary=exe)) == ["/sandbox/prog.exe"]
    argv = program_argv("batch", RunRequest(binary=bat, args=["a"]))
    assert argv[:2] == ["cmd.exe", "/c"]


def test_wsl_refuses_windows_programs(tmp_path, monkeypatch):
    """Interop is OFF in the dedicated distro: .exe/.bat must be refused
    with a clear message (exit 2), never executed."""
    from sandboxlab.backends.wsl import WslBackend
    from sandboxlab.core.errors import InvalidRequestError

    exe = tmp_path / "prog.exe"
    exe.write_bytes(b"MZ" + b"\x00" * 20)
    req = RunRequest(binary=exe)
    backend = WslBackend()

    # simulate availability so we reach the kind check
    import sandboxlab.backends.wsl as wslmod

    monkeypatch.setattr(wslmod.shutil, "which", lambda n: "wsl.exe")
    monkeypatch.setattr(
        wslmod, "_wsl",
        lambda args, timeout_s=30, stdin_data=None: type(
            "P", (), {"returncode": 0, "stdout": b"", "stderr": b""}
        )(),
    )
    caps = __import__(
        "sandboxlab.core.models", fromlist=["Capabilities"]
    ).Capabilities(platform="win32", wsl2=True)

    with pytest.raises(InvalidRequestError) as excinfo:
        backend.execute(
            req, caps, __import__(
                "sandboxlab.core.models", fromlist=["Profile"]
            ).Profile(name="strict"),
            __import__(
                "sandboxlab.core.models", fromlist=["Report", "ReportIsolation", "ReportRequest"]
            ).Report(
                run_id="t10",
                started_at="2026-01-01T00:00:00+00:00",
                request=__import__(
                    "sandboxlab.core.models", fromlist=["ReportRequest"]
                ).ReportRequest(binary="x", args=[], profile="strict"),
                isolation=__import__(
                    "sandboxlab.core.models", fromlist=["ReportIsolation"]
                ).ReportIsolation(level=1, backend="wsl"),
            ),
        )
    assert excinfo.value.exit_code == 2
    assert "interop" in excinfo.value.message


def test_wsb_accepts_pe(tmp_path, monkeypatch):
    """Windows Sandbox must now ACCEPT .exe (the whole point of the fix)."""
    from sandboxlab.backends.windows_sandbox import (
        WindowsSandboxBackend, _InstanceLock, windows_sandbox_exe,
    )
    from sandboxlab.core.models import (
        Capabilities, Profile, Report, ReportIsolation, ReportRequest,
    )

    exe = tmp_path / "prog.exe"
    exe.write_bytes(b"MZ" + b"\x00" * 20)
    req = RunRequest(binary=exe)

    # Isolated token/run store + no WindowsSandbox.exe on this Linux host;
    # we assert the kind check passes by faking the subprocess.
    from sandboxlab.report import store

    (tmp_path / "runs").mkdir()
    monkeypatch.setattr(store, "runs_dir", lambda: tmp_path / "runs")
    import sandboxlab.backends.windows_sandbox as wsbmod

    monkeypatch.setattr(wsbmod, "data_dir", lambda: tmp_path)
    monkeypatch.setattr(wsbmod, "windows_sandbox_exe", lambda: "fake.exe")

    class FakeProc:
        returncode = 0
        stdout = b""
        stderr = b""

    monkeypatch.setattr(wsbmod.subprocess, "run", lambda *a, **k: FakeProc())
    report = Report(
        run_id="wsb1",
        started_at="2026-01-01T00:00:00+00:00",
        request=ReportRequest(binary="x", args=[], profile="strict"),
        isolation=ReportIsolation(level=2, backend="windows-sandbox"),
    )
    out = WindowsSandboxBackend().execute(
        req, Capabilities(platform="win32", windows_sandbox=True),
        Profile(name="strict"), report,
    )
    assert out.result.exit_code is None  # honest: WSB does not propagate

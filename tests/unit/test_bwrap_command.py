"""Unit tests for the bwrap inner layer (spec §8.3.1, §8.3.3, §8.3.2)."""

import pytest

from sandboxlab.backends.base import RunContext
from sandboxlab.backends.bwrap import (
    build_bwrap_command,
    detect_program_kind,
    program_argv,
)
from sandboxlab.core.errors import InvalidRequestError
from sandboxlab.core.models import NetworkMode, Profile, RunRequest


def _ctx(tmp_path) -> RunContext:
    sandbox = tmp_path / "input"
    work = tmp_path / "work"
    sandbox.mkdir()
    work.mkdir()
    ctx = RunContext(
        run_id="t1", workdir=tmp_path, sandbox_dir=sandbox, writable_dir=work
    )
    ctx.extra["program_argv"] = ["/sandbox/prog", "arg1"]
    return ctx


def _req(tmp_path, name="prog", network=None) -> RunRequest:
    binary = tmp_path / name
    binary.write_bytes(b"\x7fELF-fake")
    return RunRequest(binary=binary, args=["arg1"], network=network)


def test_minimal_root_recipe(tmp_path):
    cmd = build_bwrap_command(
        _req(tmp_path), _ctx(tmp_path), Profile(name="strict"), 42
    )
    joined = " ".join(cmd)
    # never a full read-only root bind; the user's home is never exposed
    assert "--ro-bind / /" not in joined
    assert "--tmpfs /" in joined
    assert "--ro-bind /usr /usr" in joined
    assert "--clearenv" in joined
    assert "--cap-drop ALL" in joined
    for flag in (
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--unshare-net",
        "--proc /proc",
        "--dev /dev",
    ):
        assert flag in joined, f"{flag} em falta"


def test_symlinks_only_for_existing_targets(tmp_path, monkeypatch):
    import sandboxlab.backends.bwrap as bw

    class FakePath:
        def __init__(self, p):
            self._p = str(p)

        def __fspath__(self):
            return self._p

        def __str__(self):
            return self._p

        def exists(self):
            return self._p in ("/usr/bin", "/usr/lib")

        def is_file(self):
            return True

    monkeypatch.setattr(bw, "Path", FakePath)
    cmd = build_bwrap_command(_req(tmp_path), _ctx(tmp_path), Profile(name="strict"), 1)
    assert "usr/bin" in cmd and "usr/lib" in cmd
    assert "usr/sbin" not in cmd  # does not exist on this fake host
    assert "usr/lib64" not in cmd


def test_env_cleared_and_whitelisted(tmp_path):
    cmd = build_bwrap_command(_req(tmp_path), _ctx(tmp_path), Profile(name="strict"), 3)
    sets = cmd[cmd.index("--clearenv") :]
    assert "--setenv" in sets
    assert "PATH" in sets and "/usr/bin:/bin" in sets
    assert "HOME" in sets and "/tmp" in sets


def test_status_fd_next_to_bwrap(tmp_path):
    cmd = build_bwrap_command(
        _req(tmp_path), _ctx(tmp_path), Profile(name="strict"), 77
    )
    b = cmd.index("bwrap")
    assert cmd[b + 1 : b + 3] == ["--json-status-fd", "77"]


def test_prlimit_layer_inside_bwrap(tmp_path):
    req = _req(tmp_path).model_copy(
        update={"memory_mb": 128, "max_processes": 16, "timeout_s": 10}
    )
    cmd = build_bwrap_command(req, _ctx(tmp_path), Profile(name="strict"), 9)
    assert "prlimit" in cmd
    joined = " ".join(cmd)
    assert "--as=134217728" in joined
    assert "--nproc=16" in joined
    assert "--cpu=15" in joined
    assert cmd[-2:] == ["/sandbox/prog", "arg1"]


def test_network_allowed_keeps_net(tmp_path):
    req = _req(tmp_path).model_copy(update={"network": NetworkMode.ALLOW})
    cmd = build_bwrap_command(
        req,
        _ctx(tmp_path),
        Profile(name="lenient", network=NetworkMode.ALLOW),
        5,
    )
    assert "--unshare-net" not in cmd
    assert "--share-net" in cmd


# --- §8.3.3: program type detection ---------------------------------------


def test_detect_elf_and_shebang(tmp_path):
    elf = tmp_path / "bin"
    elf.write_bytes(b"\x7fELF........")
    assert detect_program_kind(elf) == "elf"
    script = tmp_path / "com_shebang.py"
    script.write_bytes(b"#!/usr/bin/python3\nprint('x')\n")
    assert detect_program_kind(script) == "shebang"


def test_detect_by_extension(tmp_path):
    py = tmp_path / "script.py"
    py.write_text("print('ola')")
    assert detect_program_kind(py) == "python"
    sh = tmp_path / "script.sh"
    sh.write_text("echo ola")
    assert detect_program_kind(sh) == "shell"


def test_unknown_type_refused(tmp_path):
    data = tmp_path / "dados.bin"
    data.write_bytes(b"\x00\x01\x02 aleatorio")
    with pytest.raises(InvalidRequestError) as exc:
        detect_program_kind(data)
    assert exc.value.exit_code == 2


def test_program_argv_python_uses_system_python(tmp_path):
    req = _req(tmp_path, name="ola.py")
    argv = program_argv("python", req)
    assert argv[0] == "/usr/bin/python3"  # never sys.executable (§8.3.3)
    assert argv[1] == "/sandbox/ola.py"


def test_program_argv_interpreter_override(tmp_path):
    req = _req(tmp_path, name="ola.py").model_copy(update={"interpreter": "perl"})
    assert program_argv("python", req)[0] == "/usr/bin/perl"
    req2 = _req(tmp_path, name="ola.py").model_copy(
        update={"interpreter": "/opt/bin/meu-perl"}
    )
    assert program_argv("python", req2)[0] == "/opt/bin/meu-perl"

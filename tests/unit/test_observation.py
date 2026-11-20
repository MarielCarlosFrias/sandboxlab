"""Unit tests: the observation layer (which data is used, which syscalls)."""

from sandboxlab.monitor.syscalls import (
    filter_by_pid,
    filter_from_program_exec,
    parse_accessed_files,
    parse_executed_syscalls,
    parse_failed_syscalls,
    syscall_trace_set,
)

LOG = """
87925 11:13:12.353488 execve("/usr/bin/bwrap", ["bwrap", ...], 0x7f) = 0
87926 11:13:12.361522 mount(NULL, "/", NULL, MS_REC|MS_SLAVE, NULL) = 0
87926 11:13:12.361580 mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID, NULL) = 0
87927 11:13:12.385342 execve("/sandbox/escape", ["/sandbox/escape"], 0x58) = 0
87927 11:13:12.392891 mount("tmpfs", "/tmp", "tmpfs", 0, NULL) = -1 EPERM (Operation not permitted)
87927 11:13:12.393065 unshare(CLONE_NEWUSER) = 0
87927 11:13:12.393121 ptrace(PTRACE_TRACEME) = -1 EPERM (Operation not permitted)
87927 11:13:12.400000 openat(AT_FDCWD, "/work/mygame/game/code/phone.rpy", O_RDONLY) = 3
87927 11:13:12.400100 openat(AT_FDCWD, "/usr/lib/python3/x.py", O_RDONLY) = 3
"""


def test_the_program_lines_start_at_its_execve():
    """bwrap's own setup (as root) is not the program's behaviour."""
    text = filter_from_program_exec(LOG, "/sandbox/escape")
    assert 'execve("/usr/bin/bwrap"' not in text
    assert "MS_REC|MS_SLAVE" not in text  # bwrap's own mounts
    assert 'mount("tmpfs", "/tmp", "tmpfs", 0, NULL) = -1 EPERM' in text


def test_filter_by_pid_keeps_only_that_pid():
    text = filter_by_pid(LOG, 87927)
    assert "87926" not in text
    assert "87927" in text


def test_failed_syscalls_are_the_escape_evidence():
    blocked = parse_failed_syscalls(LOG)
    assert "mount (EPERM)" in blocked
    assert "ptrace (EPERM)" in blocked


def test_executed_syscalls_are_not_hidden():
    executed = parse_executed_syscalls(LOG)
    assert "unshare" in executed
    assert any(x.startswith("execve") for x in executed)
    # the failed ones are not repeated here
    assert not any("EPERM" in x for x in executed)


def test_accessed_files_filters_the_system_noise():
    files, truncated = parse_accessed_files(LOG)
    assert "/work/mygame/game/code/phone.rpy" in files
    assert not any(f.startswith("/usr/") for f in files)
    assert truncated is False


def test_accessed_files_are_capped():
    big = "\n".join(
        f'1 openat(AT_FDCWD, "/work/f{i}.txt", O_RDONLY) = 3' for i in range(50)
    )
    files, truncated = parse_accessed_files(big, limit=10)
    assert len(files) == 10
    assert truncated is True


def test_trace_set_grows_with_the_observation():
    plain = syscall_trace_set(False)
    assert "openat" not in plain
    watched = syscall_trace_set(True, monitor_files=True)
    assert "openat" in watched
    assert "ptrace" in watched


# --- the shared graphical session ----------------------------------------


def test_display_sharing_is_off_by_default(tmp_path, monkeypatch):
    from sandboxlab.backends.bwrap import _display_sharing
    from sandboxlab.core.models import RunRequest

    monkeypatch.setenv("DISPLAY", ":0.0")
    ctx = _ctx(tmp_path)
    args, env, notes = _display_sharing(RunRequest(binary="/x/p"), ctx)
    assert args == [] and env == {}
    assert notes == []


def test_display_sharing_sets_the_software_renderer(tmp_path, monkeypatch):
    """Without a GPU in the sandbox, Mesa must use llvmpipe."""
    from sandboxlab.backends.bwrap import _display_sharing
    from sandboxlab.core.models import RunRequest

    monkeypatch.setenv("DISPLAY", ":0.0")
    monkeypatch.setenv("XAUTHORITY", str(tmp_path / "nope"))
    ctx = _ctx(tmp_path)
    req = RunRequest(binary="/x/p", share_display=True)
    _args, env, notes = _display_sharing(req, ctx)
    assert env.get("LIBGL_ALWAYS_SOFTWARE") == "1"
    assert env.get("GALLIUM_DRIVER") == "llvmpipe"
    assert any("ENFRAQUECIDO" in n for n in notes)


def test_display_sharing_without_a_session_explains_itself(tmp_path, monkeypatch):
    from sandboxlab.backends.bwrap import _display_sharing
    from sandboxlab.core.models import RunRequest

    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    ctx = _ctx(tmp_path)
    req = RunRequest(binary="/x/p", share_display=True)
    args, _env, notes = _display_sharing(req, ctx)
    assert args == []
    assert any("sessão gráfica" in n for n in notes)


def _ctx(tmp_path):
    from sandboxlab.backends.base import RunContext

    (tmp_path / "input").mkdir(exist_ok=True)
    (tmp_path / "work").mkdir(exist_ok=True)
    return RunContext(
        run_id="t",
        workdir=tmp_path,
        sandbox_dir=tmp_path / "input",
        writable_dir=tmp_path / "work",
    )


def test_audio_sharing_is_opt_in(tmp_path, monkeypatch):
    from pathlib import Path

    from sandboxlab.backends.bwrap import _audio_sharing
    from sandboxlab.core.models import RunRequest

    ctx = _ctx(tmp_path)
    args, notes = _audio_sharing(RunRequest(binary="/x/p"), ctx)
    assert args == [] and notes == []

    args, notes = _audio_sharing(RunRequest(binary="/x/p", share_audio=True), ctx)
    if Path("/dev/snd").is_dir():
        assert "/dev/snd" in args
        assert any("MICROFONE" in n for n in notes)
    else:
        assert any("/dev/snd" in n for n in notes)


def test_memory_exhaustion_is_reported(tmp_path):
    """A bad_alloc in the output must be visible in the risk."""
    from sandboxlab.backends.base import RawResult
    from sandboxlab.core.models import (
        Report,
        ReportIsolation,
        ReportRequest,
    )
    from sandboxlab.report.builder import finish_report

    report = Report(
        run_id="r1",
        started_at="2026-01-01T00:00:00+00:00",
        request=ReportRequest(binary="/x/p", args=[], profile="strict"),
        isolation=ReportIsolation(level=1, backend="bwrap"),
    )
    ctx = _ctx(tmp_path)
    raw = RawResult(
        exit_code=134,
        signal=6,
        timed_out=False,
        stdout=b"",
        stderr=b"terminate called: std::bad_alloc",
        wall_time_ms=10,
    )
    from sandboxlab.core.models import Profile

    report = finish_report(report, raw, _req(), Profile(name="strict"), ctx)
    assert any("memória" in r for r in report.risk.reasons), report.risk.reasons


def _req():
    from sandboxlab.core.models import RunRequest

    return RunRequest(binary="/x/p")

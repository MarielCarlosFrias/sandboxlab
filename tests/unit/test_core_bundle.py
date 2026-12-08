"""Unit tests: bundles (running a whole folder) and cancelling a run.

A *bundle* is a directory: the SandboxLab copies it into the sandbox and
runs its entry point. That is what makes real programs (a game, an app
with its resources, a jar) work instead of failing with cryptic errors.
"""

import threading
import time
from pathlib import Path

import pytest

from sandboxlab.core.bundle import (
    ENTRY_CANDIDATES,
    check_bundle_size,
    detect_entrypoint,
    is_bundle,
    stage_bundle,
)
from sandboxlab.core.errors import InvalidRequestError

# --- entry point detection ------------------------------------------------


def _bundle(tmp_path: Path, name: str = "jogo") -> Path:
    root = tmp_path / name
    (root / "lib").mkdir(parents=True)
    (root / "lib" / "data.txt").write_text("dados", encoding="utf-8")
    return root


def test_is_bundle_detects_a_folder(tmp_path):
    assert is_bundle(tmp_path) is True
    f = tmp_path / "prog"
    f.write_text("x")
    assert is_bundle(f) is False


def test_detect_entrypoint_explicit(tmp_path):
    root = _bundle(tmp_path)
    (root / "run.sh").write_text("#!/bin/sh\n")
    assert detect_entrypoint(root, "run.sh") == Path("run.sh")
    with pytest.raises(InvalidRequestError):
        detect_entrypoint(root, "nao-existe.sh")


def test_detect_entrypoint_refuses_to_escape(tmp_path):
    root = _bundle(tmp_path)
    with pytest.raises(InvalidRequestError):
        detect_entrypoint(root, "../fuga.sh")
    with pytest.raises(InvalidRequestError):
        detect_entrypoint(root, "/etc/passwd")


def test_detect_entrypoint_same_name_as_folder(tmp_path):
    root = _bundle(tmp_path)
    (root / "jogo").write_text("#!/bin/sh\n")
    assert detect_entrypoint(root) == Path("jogo")


def test_detect_entrypoint_well_known_names(tmp_path):
    """The first well-known launcher in the list wins."""
    root = _bundle(tmp_path)
    for candidate in ENTRY_CANDIDATES:
        (root / candidate).write_text("#!/bin/sh\n")
        assert detect_entrypoint(root) == Path(candidate)
        (root / candidate).unlink()


def test_detect_entrypoint_single_executable(tmp_path):
    root = _bundle(tmp_path)
    exe = root / "unico"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    assert detect_entrypoint(root) == Path("unico")


@pytest.mark.parametrize("name", ["jogo", "run.sh", "unico"])
def test_detect_entrypoint_automatic_refuses_symlinks(tmp_path, name):
    root = _bundle(tmp_path)
    external = tmp_path / "external"
    external.write_text("script")
    mode = 0o755 if name == "unico" else 0o600
    external.chmod(mode)
    (root / name).symlink_to(external)

    with pytest.raises(InvalidRequestError):
        detect_entrypoint(root)
    assert external.stat().st_mode & 0o777 == mode


def test_detect_entrypoint_explicit_refuses_even_an_internal_symlink(tmp_path):
    root = _bundle(tmp_path)
    (root / "real.sh").write_text("script")
    (root / "run.sh").symlink_to("real.sh")

    with pytest.raises(InvalidRequestError):
        detect_entrypoint(root, "run.sh")


def test_detect_entrypoint_refuses_a_symlinked_parent_directory(tmp_path):
    root = _bundle(tmp_path)
    real = root / "real"
    real.mkdir()
    (real / "run.sh").write_text("script")
    (root / "bin").symlink_to(real, target_is_directory=True)

    with pytest.raises(InvalidRequestError):
        detect_entrypoint(root, "bin/run.sh")


def test_detect_entrypoint_ambiguous(tmp_path):
    root = _bundle(tmp_path)
    (root / "a").write_text("x")
    (root / "b").write_text("y")
    with pytest.raises(InvalidRequestError) as excinfo:
        detect_entrypoint(root)
    assert "--entrypoint" in excinfo.value.message


# --- staging --------------------------------------------------------------


def test_stage_bundle_copies_the_whole_tree(tmp_path):
    root = _bundle(tmp_path)
    (root / "jogo").write_text("#!/bin/sh\n")
    dest = tmp_path / "sandbox"
    dest.mkdir()
    staged = stage_bundle(root, dest, Path("jogo"))
    assert staged.is_file()
    assert (dest / "jogo" / "lib" / "data.txt").read_text() == "dados"


def test_stage_bundle_keeps_symlinks(tmp_path):
    root = _bundle(tmp_path)
    (root / "jogo").write_text("#!/bin/sh\n")
    (root / "atalho").symlink_to("/etc/passwd")
    dest = tmp_path / "sandbox"
    dest.mkdir()
    stage_bundle(root, dest, Path("jogo"))
    # Non-entrypoint symlinks are copied as links, never dereferenced.
    link = dest / "jogo" / "atalho"
    assert link.is_symlink()


def test_stage_bundle_refuses_symlink_entry_without_touching_external_mode(
    tmp_path,
):
    """Regression: the backend's next chmod must never reach the host file."""
    root = _bundle(tmp_path)
    external = tmp_path / "external.sh"
    external.write_text("script")
    external.chmod(0o600)
    (root / "run.sh").symlink_to(external)
    dest = tmp_path / "sandbox"
    dest.mkdir()

    with pytest.raises(InvalidRequestError):
        stage_bundle(root, dest, Path("run.sh"))

    assert external.stat().st_mode & 0o777 == 0o600


def test_check_bundle_size_refuses_huge_bundles(tmp_path):
    root = _bundle(tmp_path)
    with pytest.raises(InvalidRequestError) as excinfo:
        check_bundle_size(root, max_bytes=1)
    assert "MB" in excinfo.value.message


def test_check_bundle_size_limits_come_from_the_settings(tmp_path):
    """The limits are NOT hardcoded: the user/agent can raise them."""
    root = _bundle(tmp_path)
    # 1 byte is refused…
    with pytest.raises(InvalidRequestError):
        check_bundle_size(root, max_bytes=1)
    # …and a generous limit accepts the same folder.
    check_bundle_size(root, max_bytes=10 * 1024 * 1024)


# --- the bwrap command with a bundle --------------------------------------


def test_bundle_argv_and_chdir(tmp_path):
    from sandboxlab.backends.base import RunContext
    from sandboxlab.backends.bwrap import build_bwrap_command, program_argv
    from sandboxlab.core.models import Profile, RunRequest

    root = _bundle(tmp_path)
    (root / "jogo").write_text("#!/bin/sh\n")
    req = RunRequest(binary=root, entrypoint="jogo")
    ctx = RunContext(
        run_id="t",
        workdir=tmp_path,
        sandbox_dir=tmp_path / "in",
        writable_dir=tmp_path / "work",
    )
    ctx.extra["chdir"] = "/work/jogo"
    ctx.extra["program_argv"] = program_argv("shell", req, "/work/jogo/jogo")
    cmd = build_bwrap_command(req, ctx, Profile(name="strict"), 5)
    joined = " ".join(cmd)
    assert "--chdir /work/jogo" in joined
    assert "/work/jogo/jogo" in joined


# --- cancelling -----------------------------------------------------------


def test_cancel_event_is_not_serialized():
    from sandboxlab.core.models import RunRequest

    req = RunRequest(binary="/bin/ls", cancel_event=threading.Event())
    assert "cancel_event" not in req.model_dump()


@pytest.mark.needs_bwrap
def test_run_can_be_cancelled(tmp_path, monkeypatch):
    from sandboxlab.core.engine import run as core_run
    from sandboxlab.core.models import RunRequest
    from sandboxlab.report import store

    monkeypatch.setattr(store, "runs_dir", lambda: tmp_path / "runs")
    prog = tmp_path / "dorme.py"
    prog.write_text("import time; time.sleep(60)")
    event = threading.Event()

    def cancel_soon():
        time.sleep(1.0)
        event.set()

    threading.Thread(target=cancel_soon, daemon=True).start()
    t0 = time.monotonic()
    report = core_run(RunRequest(binary=prog, timeout_s=30, cancel_event=event))
    elapsed = time.monotonic() - t0
    assert elapsed < 20, "o cancelamento demorou demasiado"
    assert any("cancelada" in w for w in report.warnings), report.warnings


@pytest.mark.needs_bwrap
@pytest.mark.needs_net_admin
def test_bundle_runs_with_a_setuid_bwrap(tmp_path, monkeypatch):
    """A setuid bwrap refuses --overlay-src (the user's machine).

    The backend must fall back to a private bwrap copy WITHOUT the
    setuid bit — otherwise every folder fails with exit 4 (D32).
    """
    from sandboxlab.core import engine
    from sandboxlab.core.models import Capabilities, RunRequest
    from sandboxlab.report import store

    monkeypatch.setattr(store, "runs_dir", lambda: tmp_path / "runs")
    root = _bundle(tmp_path)
    (root / "jogo").write_text("#!/bin/sh\ncat lib/data.txt\n")
    (root / "jogo").chmod(0o755)

    caps = Capabilities(
        platform="linux",
        bwrap=True,
        bwrap_works=True,
        overlay_works=False,  # setuid bwrap: no --overlay-src
        overlay_works_unprivileged=True,  # the private copy works
    )
    monkeypatch.setattr(engine.probe, "get_capabilities", lambda refresh=False: caps)
    report = engine.run(RunRequest(binary=root, entrypoint="jogo"))
    assert report.result.exit_code == 0, report.output.stderr
    assert "dados" in report.output.stdout


@pytest.mark.needs_bwrap
def test_bundle_falls_back_to_copy_when_overlay_is_refused(tmp_path, monkeypatch):
    """A bwrap that refuses --overlay-src must not kill the run.

    The backend retries with the folder copied into the work area (D34).
    """
    import os
    import shutil

    from sandboxlab.core import engine
    from sandboxlab.core.models import Capabilities, RunRequest
    from sandboxlab.report import store

    monkeypatch.setattr(store, "runs_dir", lambda: tmp_path / "runs")
    root = _bundle(tmp_path)
    (root / "jogo").write_text("#!/bin/sh\ncat lib/data.txt\n")
    (root / "jogo").chmod(0o755)

    # A bwrap that refuses the overlay (like the setuid one).
    fake_dir = tmp_path / "bin"
    fake_dir.mkdir()
    fake = fake_dir / "bwrap"
    fake.write_text(
        "#!/bin/sh\n"
        'for a in "$@"; do\n'
        '  if [ "$a" = "--overlay-src" ]; then\n'
        "    echo 'bwrap: The --overlay-src option is not permitted in "
        "setuid mode.' >&2\n"
        "    exit 1\n"
        "  fi\n"
        "done\n"
        'exec /usr/bin/bwrap "$@"\n'
    )
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake_dir}{os.pathsep}{os.environ.get('PATH', '')}")

    caps = Capabilities(
        platform="linux", bwrap=True, bwrap_works=True, overlay_works=True
    )
    monkeypatch.setattr(engine.probe, "get_capabilities", lambda refresh=False: caps)
    report = engine.run(RunRequest(binary=root, entrypoint="jogo"))
    assert report.result.exit_code == 0, report.output.stderr
    assert "dados" in report.output.stdout
    assert any("overlay" in n for n in report.isolation.notes), report.isolation.notes
    assert shutil.which("bwrap")  # sanity


@pytest.mark.needs_bwrap
def test_bundle_runs_end_to_end(tmp_path, monkeypatch):
    from sandboxlab.core.engine import run as core_run
    from sandboxlab.core.models import RunRequest
    from sandboxlab.report import store

    monkeypatch.setattr(store, "runs_dir", lambda: tmp_path / "runs")
    root = _bundle(tmp_path)
    (root / "jogo").write_text('#!/bin/sh\ncat lib/data.txt\necho "fim"\n')
    (root / "jogo").chmod(0o755)
    report = core_run(RunRequest(binary=root, entrypoint="jogo"))
    assert report.result.exit_code == 0
    assert "dados" in report.output.stdout
    assert "fim" in report.output.stdout

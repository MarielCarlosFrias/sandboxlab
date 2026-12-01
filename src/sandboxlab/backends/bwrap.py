"""bubblewrap backend — the lightest real isolation on Linux (spec §8, §8.3).

Command layering, outside-in (spec §8.3.2, fixed order):
  1. systemd-run --user --scope ... --      (only when the user bus works)
  2. strace -f -e trace=connect,sendto -o <host log> --   (network monitor,
     OUTSIDE the sandbox; the log lives in the host workdir, per §8.3.6)
  3. bwrap --json-status-fd <fd> <mounts> -- prlimit <limits> -- <program>

Other §8.3 rules implemented here:
  §8.3.1 minimal root on tmpfs (never `--ro-bind / /`, never the user's home);
         symlinks only when the target exists on the host
  §8.3.3 program chosen by content/extension: ELF and shebang run directly,
         .py via /usr/bin/python3, .sh via /bin/sh, anything else refuses
         (exit 2) unless --interpreter is given
  §8.3.4 no child-pid in --json-status-fd → InternalError (exit 4) with the
         bwrap stderr and the full argv — never a normal report
  §8.3.5 timed_out only from our own timer; killed_by_limit from cgroup
         memory.events (oom_kill) or from our rlimits, never from exit codes
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..core.errors import InternalError, InvalidRequestError
from ..core.models import (
    Capabilities,
    NetworkMode,
    Profile,
    Report,
    RunRequest,
)
from ..monitor.network import STRACE_LOG_NAME, parse_attempts, strace_available
from .base import RawResult, RunContext, timeout_of, truncate_output

_SANDBOX_ROOT = "/sandbox"  # read-only: program + input files
_WRITABLE_ROOT = "/work"  # the only writable area
_SECCOMP_SCRIPT = "/tmp/sandboxlab-seccomp.py"
_DEFAULT_SECCOMP_LAUNCHER = (
    Path(__file__).parent.parent / "monitor" / "seccomp_launch.py"
)

_INTERPRETER_MAP = {
    "python3": "/usr/bin/python3",
    "python": "/usr/bin/python3",
    "sh": "/bin/sh",
    "bash": "/bin/bash",
}


def _display_sharing(
    req: RunRequest, ctx: RunContext
) -> tuple[list[str], dict[str, str], list[str]]:
    """Opt-in: give the program the graphical session (X11/Wayland).

    A graphical program (a game) cannot open a window without a display:
    the sandbox has none. Sharing the host's display is a REAL weakening
    of the isolation (the program can read the screen, the clipboard and
    the other windows), so it is opt-in and always reported.

    Returns (bwrap args, extra env, notes).
    """
    import os

    if not getattr(req, "share_display", False):
        return [], {}, []

    args: list[str] = []
    env: dict[str, str] = {}
    notes: list[str] = []
    # Sharing the display is a REAL weakening — the report must say so
    # unconditionally, even when the session turns out to be unusable.
    notes.append(
        "A sessão gráfica do anfitrião foi partilhada com o programa: o "
        "isolamento está ENFRAQUECIDO — o programa pode ver o ecrã, a área "
        "de transferência e as outras janelas."
    )
    # No GPU inside the sandbox: Mesa renders in software (llvmpipe).
    # Without this the game dies with "X_GLXCreateContext" (BadValue).
    env["LIBGL_ALWAYS_SOFTWARE"] = "1"
    env["GALLIUM_DRIVER"] = "llvmpipe"

    display = os.environ.get("DISPLAY", "")
    if display.startswith(":"):
        # X11: the socket lives in /tmp/.X11-unix (a tmpfs inside the
        # sandbox) — bind just the socket it needs.
        number = display.lstrip(":").split(".")[0]
        socket_path = Path(f"/tmp/.X11-unix/X{number}")
        if socket_path.exists():
            args += ["--bind", str(socket_path), f"/tmp/.X11-unix/X{number}"]
            env["DISPLAY"] = display
            notes.append(f"Sessão X11 {display} ligada dentro do sandbox.")
            # The X11 cookie has to travel with it.
            for candidate in (
                Path(os.environ.get("XAUTHORITY", ""))
                if os.environ.get("XAUTHORITY")
                else None,
                Path.home() / ".Xauthority",
            ):
                if candidate and candidate.is_file():
                    try:
                        target = ctx.sandbox_dir / ".Xauthority"
                        shutil.copy2(candidate, target)
                        env["XAUTHORITY"] = f"{_SANDBOX_ROOT}/.Xauthority"
                    except OSError:
                        pass
                    break

    wayland = os.environ.get("WAYLAND_DISPLAY", "")
    runtime = os.environ.get("XDG_RUNTIME_DIR", "")
    if wayland and runtime:
        socket_path = Path(runtime) / wayland
        if socket_path.exists():
            args += ["--bind", str(socket_path), f"/tmp/{wayland}"]
            env["WAYLAND_DISPLAY"] = wayland
            env["XDG_RUNTIME_DIR"] = "/tmp"
            notes.append(
                "A sessão gráfica Wayland foi partilhada com o programa: o "
                "isolamento está ENFRAQUECIDO."
            )

    if not args:
        notes.append(
            "Foi pedida a partilha do ecrã mas nenhuma sessão gráfica "
            "gráfica foi encontrada (DISPLAY/WAYLAND_DISPLAY)."
        )
    return args, env, notes


def _audio_sharing(req: RunRequest, ctx: RunContext) -> tuple[list[str], list[str]]:
    """Opt-in: give the program the sound devices (/dev/snd).

    Sound is a privacy risk too (the program can open the MICROPHONE),
    so it is opt-in and always reported.
    """
    if not getattr(req, "share_audio", False):
        return [], []
    snd = Path("/dev/snd")
    if not snd.is_dir():
        return [], [
            ("Foi pedida a partilha do som mas /dev/snd não existe nesta máquina.")
        ]
    return ["--bind", str(snd), "/dev/snd"], [
        (
            "O dispositivo de som foi partilhado com o programa: o isolamento "
            "está ENFRAQUECIDO — o programa também pode abrir o MICROFONE."
        )
    ]


#: Hard cap of the log files (a program must not fill the disk).
HARD_OUTPUT_CAP = 64 * 1024 * 1024


def _output_size(run_id: str) -> int:
    from ..core.runlog import stderr_path, stdout_path

    total = 0
    for path in (stdout_path(run_id), stderr_path(run_id)):
        try:
            total += path.stat().st_size
        except OSError:
            pass
    return total


def _read_log(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError:
        return b""


def _unprivileged_bwrap_copy(workdir: Path) -> str | None:
    """A private copy of bwrap WITHOUT the setuid bit (D32).

    A setuid bwrap runs privileged and refuses --overlay-src; the copy
    uses unprivileged user namespaces instead, which is enough for the
    overlay mount. The copy lives in the (0700) workdir and is used only
    for this run.
    """
    import stat

    system = shutil.which("bwrap")
    if system is None:
        return None
    target = workdir / "bwrap-unprivileged"
    try:
        shutil.copy2(system, target)
        target.chmod(
            stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH
        )
    except OSError:
        return None
    if target.stat().st_mode & stat.S_ISUID:
        return None
    return str(target)


def _default_settings():
    """The default settings (used when a backend is called directly)."""
    from ..core.settings import Settings

    return Settings.defaults()


def _interpreter_path(name: str) -> str:
    """Resolve --interpreter to an absolute path inside the sandbox."""
    name = name.strip()
    if "/" in name:
        return name
    return _INTERPRETER_MAP.get(name, f"/usr/bin/{name}")


def detect_program_kind(path: Path) -> str:
    """Classify the program by content, then extension (spec §8.3.3).

    Reads the real file header: test scripts intentionally have no shebang
    and no exec bit, like the files real users analyze. Kinds: elf, pe
    (Windows MZ), shebang, python, shell, batch (.bat/.cmd).
    """
    try:
        head = path.read_bytes()[:4096]
    except OSError as exc:
        raise InvalidRequestError(f"Programa ilegível: {exc}") from exc
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"MZ"):  # PE/COFF — Windows .exe
        return "pe"
    if head.startswith(b"#!"):
        return "shebang"
    suffix = path.suffix.lower()
    if suffix == ".py":
        return "python"
    if suffix == ".sh":
        return "shell"
    if suffix in (".bat", ".cmd"):
        return "batch"
    raise InvalidRequestError(
        f"O programa '{path}' não é ELF nem PE (exe), não tem shebang (#!) "
        "e não termina em .py, .sh, .bat ou .cmd. Indica um interpretador "
        "com --interpreter."
    )


def program_argv(kind: str, req: RunRequest, entry: str | None = None) -> list[str]:
    """Pure: build the in-sandbox program argv from its detected kind.

    `entry` is the absolute path of the program inside the sandbox:
    `/sandbox/<ficheiro>` for a single file, `/work/<pasta>/<entrada>` for
    a bundle (the bundle lives in the writable area so the program finds
    its data files and can write next to them).
    """
    target = entry or f"{_SANDBOX_ROOT}/{req.binary.name}"
    if req.interpreter and req.interpreter.strip():
        return [_interpreter_path(req.interpreter), target, *req.args]
    if kind in ("elf", "shebang", "pe"):
        return [target, *req.args]
    if kind == "batch":
        return ["cmd.exe", "/c", target, *req.args]
    if kind == "python":
        return ["/usr/bin/python3", target, *req.args]
    if kind == "shell":
        return ["/bin/sh", target, *req.args]
    raise InvalidRequestError(f"Tipo de programa desconhecido: {kind}")


def _minimal_root_executable(*candidates: str) -> str | None:
    """Find an executable that really exists below the read-only /usr bind."""
    for candidate in candidates:
        path = Path(candidate)
        if path.is_file() and os.access(str(path), os.X_OK):
            return candidate
    return None


def _seccomp_launcher(ctx: RunContext) -> str:
    path = ctx.extra.get("seccomp_launcher")
    if path is None:
        path = _DEFAULT_SECCOMP_LAUNCHER
    path = Path(path)
    if not path.is_file():
        raise InternalError(f"Launcher seccomp ausente: {path}")
    if _minimal_root_executable("/usr/bin/python3") is None:
        raise InternalError(
            "Seccomp indisponível: falta /usr/bin/python3 no root mínimo "
            "para carregar a política antes do payload."
        )
    return str(path)


def _loopback_tools() -> tuple[str, str, str, str]:
    """Resolve trusted setup tools, never payload-controlled PATH entries."""
    shell = "/bin/sh" if _minimal_root_executable("/usr/bin/sh") is not None else None
    ip = _minimal_root_executable("/usr/bin/ip", "/usr/sbin/ip")
    unshare = _minimal_root_executable("/usr/bin/unshare", "/usr/sbin/unshare")
    setpriv = _minimal_root_executable("/usr/bin/setpriv", "/usr/sbin/setpriv")
    missing = [
        name
        for name, path in (
            ("/bin/sh", shell),
            ("ip", ip),
            ("unshare", unshare),
            ("setpriv", setpriv),
        )
        if path is None
    ]
    if missing:
        raise InternalError(
            "LOOPBACK indisponível: faltam executáveis no root mínimo "
            f"({', '.join(missing)}). Recuso executar sem loopback configurado."
        )
    # The loop above proves all four values are strings.
    return shell, ip, unshare, setpriv  # type: ignore[return-value]


# Fixed text only: tool paths and every payload argument travel as positional
# parameters. No request data is interpolated into shell source.
_LOOPBACK_SETUP = """ip=$1
setpriv=$2
shift 2
"$ip" link set dev lo up || exit 126
exec "$setpriv" --bounding-set=-all --inh-caps=-all --ambient-caps=-all -- "$@"
"""

_EGRESS_SOCKET = "/tmp/sandboxlab-egress.sock"
_EGRESS_BRIDGE = "/tmp/sandboxlab-egress-bridge.py"
_EGRESS_READY = "/tmp/sandboxlab-egress.ready"
_EGRESS_SETUP = f"""ip=$1
setpriv=$2
bridge=$3
shift 3
"$ip" link set dev lo up || exit 126
"$setpriv" --bounding-set=-all --inh-caps=-all --ambient-caps=-all \
    /usr/bin/python3 "$bridge" --listen 127.0.0.1:18080 \
    --socket {_EGRESS_SOCKET} --ready {_EGRESS_READY} &
bridge_pid=$!
attempt=0
while [ ! -f {_EGRESS_READY} ]; do
    if ! kill -0 "$bridge_pid" 2>/dev/null; then
        exit 125
    fi
    attempt=$((attempt + 1))
    if [ "$attempt" -gt 100 ]; then
        kill "$bridge_pid" 2>/dev/null || true
        exit 124
    fi
    sleep 0.05
done
"$setpriv" --bounding-set=-all --inh-caps=-all --ambient-caps=-all -- "$@"
rc=$?
kill "$bridge_pid" 2>/dev/null || true
wait "$bridge_pid" 2>/dev/null || true
exit "$rc"
"""


def build_bwrap_command(
    req: RunRequest,
    ctx: RunContext,
    profile: Profile,
    status_fd: int | None = None,
    userns_block_fd: int | None = None,
) -> list[str]:
    """Inner layer: bwrap + mounts + prlimit + program. Pure, unit-testable.

    status_fd=None omits --json-status-fd (WSL backend: fds don't cross the
    wsl.exe boundary — documented in docs/DECISIONS.md).
    ctx.extra["bwrap_bin"] may point to a private bwrap copy (without the
    setuid bit) — a setuid bwrap refuses --overlay-src (D32)."""
    network = req.network or profile.network
    if network == NetworkMode.PROXY_LOG:
        egress = ctx.extra.get("egress")
        if not isinstance(egress, dict):
            raise InternalError(
                "PROXY_LOG exige um broker por execução; o runtime não foi "
                "configurado neste backend."
            )
        if not egress.get("socket_path") or not egress.get("bridge_path"):
            raise InternalError("Configuração incompleta do proxy de saída.")
    cmd: list[str] = [ctx.extra.get("bwrap_bin") or "bwrap"]
    if status_fd is not None:
        cmd += ["--json-status-fd", str(status_fd)]
    cmd += [
        "--unshare-all",  # includes --unshare-user; do not repeat it
        # D43: no NESTED user namespaces inside the sandbox (a known
        # escape technique): bwrap sets max_user_namespaces=0 there.
        # bwrap checks --unshare-user BEFORE expanding --unshare-all, so
        # the (otherwise redundant) flag has to be explicit here.
        "--unshare-user",
        "--disable-userns",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        # Minimal root (§8.3.1): tmpfs + /usr only. Never the user's home.
        "--tmpfs",
        "/",
        "--ro-bind",
        "/usr",
        "/usr",
    ]
    for target in ("bin", "sbin", "lib", "lib64"):
        if Path(f"/usr/{target}").exists():
            cmd += ["--symlink", f"usr/{target}", f"/{target}"]
    for name in ("ld.so.cache", "passwd", "group"):
        cmd += ["--ro-bind-try", f"/etc/{name}", f"/etc/{name}"]
    cmd += [
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        # Program + inputs read-only; single writable area.
        "--ro-bind",
        str(ctx.sandbox_dir),
        _SANDBOX_ROOT,
        "--bind",
        str(ctx.writable_dir),
        _WRITABLE_ROOT,
        # §9: extra writable host dirs (build profile), each under /work.
        *[
            flag
            for i, path in enumerate(req.fs_writable_paths or [])
            for flag in ("--bind", str(path), f"{_WRITABLE_ROOT}/extra{i}")
        ],
        # Locked-down environment (§8.3.1): clearenv + explicit whitelist.
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "HOME",
        "/tmp",
        "--setenv",
        "TMPDIR",
        "/tmp",
        "--setenv",
        "SANDBOX_INPUT",
        _SANDBOX_ROOT,
    ]
    # A bundle can be mounted as an overlayfs (D32): the folder is NOT
    # copied — the program reads the original and its writes land in the
    # upper layer, on the host, outside the program's reach. The mount
    # comes AFTER the /work bind, otherwise it would be hidden by it.
    overlay = ctx.extra.get("overlay")
    if overlay:
        cmd += [
            "--overlay-src",
            str(overlay["src"]),
            "--overlay",
            str(overlay["upper"]),
            str(overlay["workdir"]),
            overlay["dest"],
        ]
    cmd += ["--chdir", ctx.extra.get("chdir", _WRITABLE_ROOT)]
    display_args, display_env, _notes = _display_sharing(req, ctx)
    cmd += display_args
    audio_args, _audio_notes = _audio_sharing(req, ctx)
    cmd += audio_args
    for key, value in display_env.items():
        cmd += ["--setenv", key, value]
    if network == NetworkMode.PROXY_LOG:
        egress = ctx.extra["egress"]
        cmd += [
            "--bind",
            egress["socket_path"],
            _EGRESS_SOCKET,
            "--ro-bind",
            egress["bridge_path"],
            _EGRESS_BRIDGE,
        ]
        for variable in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            for name in (variable, variable.lower()):
                cmd += ["--setenv", name, "http://127.0.0.1:18080"]
        for name in ("NO_PROXY", "no_proxy"):
            cmd += ["--setenv", name, ""]
    cmd += ["--ro-bind", _seccomp_launcher(ctx), _SECCOMP_SCRIPT]
    if network == NetworkMode.NONE:
        cmd.append("--unshare-net")
    elif network in (NetworkMode.LOOPBACK, NetworkMode.PROXY_LOG):
        # --disable-userns enters a nested user namespace, while the netns
        # made by --unshare-all belongs to its parent. Create a second netns
        # from the nested namespace in the trusted launcher below. SYS_ADMIN
        # is required for CLONE_NEWNET; NET_ADMIN configures lo; SETPCAP lets
        # setpriv empty every capability set before prlimit/the payload exec.
        cmd += [
            "--unshare-net",
            "--cap-add",
            "CAP_NET_ADMIN",
            "--cap-add",
            "CAP_SYS_ADMIN",
            "--cap-add",
            "CAP_SETPCAP",
        ]
    elif network == NetworkMode.ALLOW:
        # --unshare-all includes --unshare-net. This explicit opt-in is
        # required to keep the host network namespace for ALLOW.
        cmd.append("--share-net")
    else:  # defensive: a new mode must never become unrestricted by default
        raise InvalidRequestError(f"Modo de rede não suportado pelo bwrap: {network}")
    cmd.append("--")

    # Resource limits via rlimits (prlimit) inside the sandbox. When the
    # systemd-run wrapper is active, cgroup limits are applied on top of
    # these (outer layer) — never silently weaker than the profile asks.
    limits: list[str] = ["prlimit"]
    if req.memory_mb:
        limits.append(f"--as={req.memory_mb * 1024 * 1024}")
    if req.max_processes:
        limits.append(f"--nproc={req.max_processes}")
    timeout_s = timeout_of(req, profile)
    if timeout_s:
        # CPU seconds slightly above the wall-clock timeout; reaching the
        # hard CPU limit kills with SIGKILL (our known rlimit source).
        limits.append(f"--cpu={timeout_s + 5}")
    limits += ["--nofile=1024", f"--fsize={256 * 1024 * 1024}", "--"]

    program = ctx.extra.get("program_argv") or program_argv("python", req)
    # Apply the static denylist only after namespace/network setup. prlimit
    # wraps this launcher, so limits are inherited by the final payload exec.
    program = ["/usr/bin/python3", _SECCOMP_SCRIPT, "--", *program]
    if network in (NetworkMode.LOOPBACK, NetworkMode.PROXY_LOG):
        shell, ip, unshare, setpriv = _loopback_tools()
    if network == NetworkMode.LOOPBACK:
        # Fail closed: unshare/ip/setpriv failures all prevent the payload.
        # setpriv empties Inh/Prm/Eff/Bnd/Amb on the subsequent exec; only the
        # fixed setup tools ever receive the temporary namespaced caps.
        return cmd + [
            unshare,
            "--net",
            "--",
            shell,
            "-c",
            _LOOPBACK_SETUP,
            "sandboxlab-loopback",
            ip,
            setpriv,
            *limits,
            *program,
        ]
    if network == NetworkMode.PROXY_LOG:
        if _minimal_root_executable("/usr/bin/python3") is None:
            raise InternalError(
                "PROXY_LOG indisponível: falta /usr/bin/python3 no root mínimo "
                "para o relay de loopback."
            )
        egress = ctx.extra["egress"]
        return cmd + [
            unshare,
            "--net",
            "--",
            shell,
            "-c",
            _EGRESS_SETUP,
            "sandboxlab-egress",
            ip,
            setpriv,
            _EGRESS_BRIDGE,
            *limits,
            *program,
        ]
    return cmd + limits + program


def _apply_cgroup_wrapper(cmd: list[str], req: RunRequest) -> list[str]:
    """Outermost layer: systemd-run user scope with cgroup limits."""
    props = ["systemd-run", "--user", "--scope", "--quiet", "--collect"]
    if req.memory_mb:
        props.append(f"-pMemoryMax={req.memory_mb}M")
    if req.cpu_percent:
        props.append(f"-pCPUQuota={req.cpu_percent}%")
    if req.max_processes:
        props.append(f"-pTasksMax={req.max_processes}")
    # The '--' keeps bwrap's own options away from systemd-run's parser.
    return props + ["--"] + cmd


def _strace_prefix(
    ctx: RunContext,
    monitor_syscalls: bool = False,
    monitor_files: bool = False,
    full_trace: bool = False,
) -> list[str]:
    """strace OUTSIDE the sandbox (§8.3.6): log on the host only.

    The trace set grows to the dangerous-syscall set when the profile (or
    the request) asks for syscall monitoring, and to the file set when
    the user wants to see WHICH data the program uses — one strace
    serves both parsers. ``detail=full`` instead selects every syscall.
    """
    from ..monitor.syscalls import syscall_trace_set

    trace_set = (
        "%all" if full_trace else syscall_trace_set(monitor_syscalls, monitor_files)
    )
    return [
        "strace",
        "-f",
        "-qq",
        "-s",
        "256",
        "-e",
        f"trace={trace_set}",
        "-o",
        str(ctx.workdir / STRACE_LOG_NAME),
    ]


@lru_cache(maxsize=1)
def _strace_percent_all_available() -> bool:
    """Some strace builds spell the complete set ``all``, not ``%all``.

    Probe only /bin/true, once per process. The payload is never executed for
    capability detection, and rejecting one spelling is not a monitor outage.
    """
    try:
        return (
            subprocess.run(
                [
                    "strace",
                    "-qq",
                    "-e",
                    "trace=%all",
                    "-o",
                    os.devnull,
                    "--",
                    "/bin/true",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            ).returncode
            == 0
        )
    except (OSError, subprocess.TimeoutExpired):
        return False


def build_argv(
    req: RunRequest,
    ctx: RunContext,
    profile: Profile,
    caps: Capabilities,
    status_fd: int,
    userns_block_fd: int | None = None,
) -> tuple[list[str], list[str]]:
    """Full argv in the fixed §8.3.2 order. Pure and unit-testable.

    Returns (argv, notes); notes feed `monitors_unavailable` when a monitor
    could not be attached. Never uses cmd[1:] or .index() on a wrapped
    command — each layer is built from its own list.
    """
    notes: list[str] = []
    monitor_syscalls = bool(
        getattr(req, "monitor_syscalls", False) or profile.monitor_syscalls
    )
    full_trace = req.detail == "full" and not req.light
    if req.light and monitor_syscalls and req.detail != "full":
        raise InvalidRequestError(
            "light=true é incompatível com monitor_syscalls: o modo leve "
            "desativa o strace necessário à monitorização."
        )
    if req.light and req.detail == "full":
        notes.append(
            "detail=full degradado por light=true: a captura integral de "
            "syscalls com strace foi desativada; syscalls_trace fica vazio."
        )

    # Layer 3 (inner): bwrap + prlimit + program.
    argv = build_bwrap_command(
        req, ctx, profile, status_fd, userns_block_fd=userns_block_fd
    )

    # Layer 2: strace outside the sandbox, network disabled only.
    monitor_files = bool(getattr(req, "monitor_syscalls", False))
    # Light mode (§15/§2.1) skips this heavy monitor — the network stays off.
    network = req.network or profile.network
    if req.light:
        if network == NetworkMode.NONE:
            notes.append(
                "modo leve: monitorização de rede por strace desativada "
                "(a rede continuou desligada)."
            )
    elif network == NetworkMode.NONE or monitor_syscalls or full_trace:
        if strace_available():
            argv = (
                _strace_prefix(
                    ctx, monitor_syscalls, monitor_files, full_trace=full_trace
                )
                + ["--"]
                + argv
            )
        else:
            notes.append(
                (
                    "detail=full degradado: captura integral de syscalls indisponível; "
                    if full_trace
                    else ""
                )
                + "strace/ptrace indisponíveis: observação pedida não foi "
                "recolhida"
                + (
                    " (a rede continuou desligada)."
                    if network == NetworkMode.NONE
                    else " (a rede ALLOW permaneceu ativa)."
                )
            )

    # Layer 1 (outermost): systemd-run cgroup scope.
    if caps.systemd_run_user:
        argv = _apply_cgroup_wrapper(argv, req)
    else:
        notes.append(
            "systemd-run --user indisponível: limites aplicados só por "
            "rlimits (nível de isolamento efetivo 2)."
        )
    return argv, notes


def _read_status(fd: int, timeout_s: float = 1.5) -> list[dict]:
    """Parse JSON lines from the bwrap --json-status-fd pipe.

    Non-blocking with a deadline: a hostile program could inherit the fd and
    keep the pipe open, so we never wait forever (bwrap closes it on exit).
    """
    import select

    collected: list[dict] = []
    data = b""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        wait = deadline - time.monotonic()
        ready, _, _ = select.select([fd], [], [], wait)
        if not ready:
            break
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            break
        if not chunk:  # EOF: bwrap closed the status fd
            break
        data += chunk
    for line in data.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            collected.append(obj)
    return collected


def _kill_tree(proc: subprocess.Popen) -> None:
    """Step 9: kill the whole tree. --die-with-parent and start_new_session
    make SIGTERM→SIGKILL on the process group reliable."""
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        pass
    time.sleep(0.3)
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


class BwrapBackend:
    name = "bwrap"
    isolation_level = 1

    def is_available(self, caps: Capabilities) -> bool:
        return caps.bwrap_works

    def execute(
        self,
        req: RunRequest,
        caps: Capabilities,
        profile: Profile,
        report: Report,
        settings: Any = None,
    ) -> Report:
        if shutil.which("prlimit") is None:
            raise InternalError("Falta o comando 'prlimit' (pacote util-linux).")

        # §8.3.3: classify the program before anything else (exit 2 if unknown).
        # For a bundle the entry point is the file that gets classified.
        from ..core.bundle import is_bundle

        bundle = is_bundle(req.binary)
        kind = detect_program_kind(
            (req.binary / req.entrypoint) if bundle else req.binary
        )

        workdir = Path(tempfile.mkdtemp(prefix=f"sandboxlab-{report.run_id}-"))
        workdir.chmod(0o700)
        ctx = RunContext(
            run_id=report.run_id,
            workdir=workdir,
            sandbox_dir=workdir / "input",
            writable_dir=workdir / "work",
        )
        settings = settings or _default_settings()
        overlay_ok = bool(
            getattr(settings, "use_overlay_for_bundles", True)
            and (caps.overlay_works or caps.overlay_works_unprivileged)
        )
        if (
            bundle
            and overlay_ok
            and not caps.overlay_works
            and caps.overlay_works_unprivileged
        ):
            # A setuid bwrap refuses --overlay-src: use a private copy
            # without the setuid bit (the user-namespace model).
            private = _unprivileged_bwrap_copy(workdir)
            if private is not None:
                ctx.extra["bwrap_bin"] = private
        if bundle and not overlay_ok:
            # Without overlayfs the folder is copied: the size limit bites.
            from ..core.bundle import check_bundle_size

            check_bundle_size(
                req.binary,
                max_bytes=getattr(settings, "max_bundle_bytes", 512 * 1024 * 1024),
                max_files=getattr(settings, "max_bundle_files", 20_000),
            )
        egress_runtime = None
        try:
            if (req.network or profile.network) in (
                NetworkMode.LOOPBACK,
                NetworkMode.PROXY_LOG,
            ):
                # Setuid bwrap rejects --cap-add for non-root users. A private
                # copy uses only unprivileged user namespaces; without it we
                # cannot prove the LOOPBACK setup, so refuse the run.
                private = _unprivileged_bwrap_copy(workdir)
                if private is None:
                    raise InternalError(
                        "LOOPBACK indisponível: não foi possível criar uma "
                        "cópia privada não-setuid do bwrap."
                    )
                ctx.extra["bwrap_bin"] = private
            if (req.network or profile.network) == NetworkMode.PROXY_LOG:
                from ..egress.runtime import EgressRuntime

                egress_runtime = EgressRuntime(workdir).start()
                ctx.extra["egress"] = {
                    "socket_path": str(egress_runtime.socket_path),
                    "bridge_path": str(egress_runtime.bridge_path),
                }
            entry = self._stage_inputs(
                req, ctx, overlay_ok, use_cache=getattr(settings, "staging_cache", True)
            )
            ctx.extra["program_argv"] = program_argv(kind, req, entry)
            # The display sharing is decided here (the X11 cookie has to
            # be staged before the command is built).
            _args, _env, display_notes = _display_sharing(req, ctx)
            _a, audio_notes = _audio_sharing(req, ctx)
            display_notes += audio_notes
            ctx.extra["display_notes"] = display_notes

            # Step 6: snapshot of the writable area before execution.
            from ..monitor.fs_diff import snapshot_dir

            if ctx.extra.get("bundle_upper"):
                # With overlayfs the program's writes are in the upper
                # layer: the diff is exactly that layer (D32).
                ctx.extra["fs_snapshot_before"] = {}
                ctx.extra["fs_diff_dir"] = ctx.extra["bundle_upper"]
            else:
                ctx.extra["fs_snapshot_before"] = snapshot_dir(ctx.writable_dir)

            # Steps 7-9: monitors + isolated execution + clean termination.
            try:
                raw = self._run_isolated(req, ctx, profile, caps, settings)
            except InternalError as exc:
                if not getattr(exc, "fallback_copy_bundle", False):
                    raise
                # A setuid bwrap refused --overlay-src (D34): redo the
                # staging as a copy and run again. The isolation is
                # identical — only the way the folder gets in changes.
                report.isolation.notes.append(
                    "O bwrap do sistema recusou o overlay (setuid): a pasta "
                    "foi copiada para a área de trabalho em vez de montada."
                )
                ctx.extra.pop("overlay", None)
                ctx.extra.pop("chdir", None)
                entry = self._stage_inputs(
                    req,
                    ctx,
                    overlay_ok=False,
                    use_cache=getattr(settings, "staging_cache", True),
                )
                ctx.extra["program_argv"] = program_argv(kind, req, entry)
                raw = self._run_isolated(req, ctx, profile, caps, settings)

            for note in ctx.extra.get("display_notes", []):
                report.isolation.notes.append(note)
            for note in ctx.extra.get("execution_notes", []):
                report.isolation.notes.append(note)

            # Honesty: writable host dirs are outside the /work diff scope.
            if req.fs_writable_paths:
                names = ", ".join(str(p) for p in req.fs_writable_paths)
                report.isolation.notes.append(
                    "Áreas graváveis do host montadas em /work/extra*: "
                    f"{names} — alterações aí NÃO entram no diff do relatório."
                )

            # Steps 10-13: collect results, finish and persist the report.
            from ..report.builder import finish_report

            report.duration_ms = raw.wall_time_ms
            report.syscalls_executed = list(ctx.extra.get("syscalls_executed", []))
            if ctx.extra.get("output_capped"):
                report.warnings.append(
                    "O programa escreveu mais de 64 MB de output e foi "
                    "terminado (o log está truncado)."
                )
            report.files_accessed = list(ctx.extra.get("files_accessed", []))
            report.files_accessed_truncated = bool(
                ctx.extra.get("files_accessed_truncated", False)
            )
            if egress_runtime is not None:
                from ..core.models import NetworkAttempt

                for event in egress_runtime.events():
                    if event.port:
                        raw.network_attempts.append(
                            NetworkAttempt(
                                destination=event.destination,
                                port=event.port,
                                protocol=event.protocol,
                                bytes_sent=event.bytes_sent,
                                bytes_received=event.bytes_received,
                            )
                        )
            return finish_report(report, raw, req, profile, ctx)
        finally:
            if egress_runtime is not None:
                egress_runtime.close()
            if not req.keep:
                shutil.rmtree(workdir, ignore_errors=True)

    def _stage_inputs(
        self,
        req: RunRequest,
        ctx: RunContext,
        overlay_ok: bool = False,
        use_cache: bool = True,
    ) -> str:
        """Step 5: stage program + inputs.

        A single file uses the hardlink cache; a bundle (folder) is copied
        as a whole, read-only. Returns the path of the program inside
        /sandbox (relative to it).
        """
        from ..core.bundle import is_bundle, stage_bundle
        from ..core.staging import stage_with_cache

        ctx.sandbox_dir.mkdir(parents=True, exist_ok=True)
        ctx.writable_dir.mkdir(parents=True, exist_ok=True)

        if is_bundle(req.binary):
            entry_rel = Path(req.entrypoint or "")
            for f in req.input_files:
                shutil.copy2(f, ctx.sandbox_dir / f.name)
            if overlay_ok:
                # No copy: the folder is mounted read-only under an
                # overlayfs and the program's writes go to the upper
                # layer (D32). Any size, instantly.
                upper = ctx.workdir / "bundle-upper"
                ovl_work = ctx.workdir / "bundle-work"
                upper.mkdir(parents=True, exist_ok=True)
                ovl_work.mkdir(parents=True, exist_ok=True)
                ctx.extra["overlay"] = {
                    "src": str(req.binary),
                    "upper": str(upper),
                    "workdir": str(ovl_work),
                    "dest": f"{_WRITABLE_ROOT}/{req.binary.name}",
                }
                ctx.extra["chdir"] = f"{_WRITABLE_ROOT}/{req.binary.name}"
                ctx.extra["bundle_upper"] = str(upper)
                return f"{_WRITABLE_ROOT}/{req.binary.name}/{entry_rel.as_posix()}"
            # Fallback: copy the folder into the writable area (slower and
            # limited by max_bundle_bytes).
            staged_root = ctx.writable_dir / req.binary.name
            stage_bundle(req.binary, ctx.writable_dir, entry_rel)
            staged_entry = staged_root / entry_rel
            staged_entry.chmod(0o755)
            ctx.extra["chdir"] = f"{_WRITABLE_ROOT}/{req.binary.name}"
            return f"{_WRITABLE_ROOT}/{req.binary.name}/{entry_rel.as_posix()}"

        if use_cache:
            stage_with_cache(req.binary, req.input_files, ctx.sandbox_dir)
        else:
            # An explicit staging_cache=false must not even populate/consult
            # the content-addressed cache.
            for src in (req.binary, *req.input_files):
                shutil.copy2(src, ctx.sandbox_dir / src.name)
        staged = ctx.sandbox_dir / req.binary.name
        staged.chmod(0o755)  # needed for ELF; harmless for scripts
        return f"{_SANDBOX_ROOT}/{req.binary.name}"

    def _run_isolated(
        self,
        req: RunRequest,
        ctx: RunContext,
        profile: Profile,
        caps: Capabilities,
        settings: Any = None,
    ) -> RawResult:
        """Steps 8-9: execute, capture output, timeout, kill tree."""
        from ..monitor.resources import ResourceSampler

        monitor_syscalls = bool(
            getattr(req, "monitor_syscalls", False) or profile.monitor_syscalls
        )
        full_trace = req.detail == "full" and not req.light

        max_out = profile.max_output_bytes
        if settings is not None:
            max_out = min(max_out, getattr(settings, "max_output_bytes", max_out))
        # D40: the output goes straight to the run's log files, so it can
        # be followed WHILE the program runs (GUI, API, MCP). The files
        # are opened BEFORE the status pipe, so closing the pipe can
        # never close them.
        from ..core.runlog import ensure_run_dir, stderr_path, stdout_path

        # D40 live logs. If the data dir is read-only/full, degrade
        # honestly (in-memory capture only) — never fail the run.
        log_unavailable: str | None = None
        try:
            ensure_run_dir(ctx.run_id)
            out_file = open(stdout_path(ctx.run_id), "wb")  # noqa: SIM115 -- fechado no finally
            err_file = open(stderr_path(ctx.run_id), "wb")  # noqa: SIM115 -- fechado no finally
        except OSError as exc:
            log_unavailable = (
                f"logs ao vivo indisponíveis ({exc}); a saída só fica no "
                "relatório final."
            )
            out_file = err_file = None
            use_logs = False
        status_r, status_w = os.pipe()
        try:
            argv, monitor_notes = build_argv(req, ctx, profile, caps, status_w)
            if full_trace and "strace" in argv and not _strace_percent_all_available():
                try:
                    all_index = argv.index("trace=%all", argv.index("strace"))
                except ValueError:
                    pass
                else:
                    argv[all_index] = "trace=all"
                    ctx.extra["execution_notes"] = [
                        (
                            "O strace não aceitou trace=%all; foi usado trace=all, "
                            "o nome equivalente para capturar TODAS as syscalls."
                        )
                    ]
            ctx.extra["command"] = list(argv)  # D42: for the replay block

            t0 = time.monotonic()
            use_logs = out_file is not None
            proc = subprocess.Popen(
                argv,
                stdout=out_file if use_logs else subprocess.PIPE,
                stderr=err_file if use_logs else subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
                pass_fds=(status_w,),
            )
        except BaseException:
            if out_file is not None:
                out_file.close()
            if err_file is not None:
                err_file.close()
            raise
        try:
            os.close(status_w)  # parent never needs the write end
        except OSError:
            pass

        timed_out = False
        cancelled = False
        deadline = time.monotonic() + timeout_of(req, profile)

        def _start_drain(stream, sink: list[bytes]) -> None:
            """Drain a subprocess pipe in a daemon thread (no deadlock)."""
            import threading

            def loop() -> None:
                while True:
                    try:
                        chunk = stream.read1(65536)
                    except (OSError, ValueError):
                        return
                    if not chunk:
                        return
                    sink.append(chunk)
                    if sum(len(c) for c in sink) > HARD_OUTPUT_CAP:
                        _kill_tree(proc)
                        return

            if stream is None:
                return
            threading.Thread(target=loop, daemon=True).start()

        stdout_sink: list[bytes] = []
        stderr_sink: list[bytes] = []
        if not use_logs:
            _start_drain(proc.stdout, stdout_sink)
            _start_drain(proc.stderr, stderr_sink)

        with ResourceSampler(proc.pid) as sampler:
            while True:
                try:
                    proc.wait(timeout=0.2)
                    break
                except subprocess.TimeoutExpired:
                    # The user asked to stop (GUI "Cancelar", Ctrl-C).
                    if req.cancel_event is not None and req.cancel_event.is_set():
                        cancelled = True
                        _kill_tree(proc)
                        try:
                            proc.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                        break
                    if time.monotonic() >= deadline:
                        timed_out = True  # §8.3.5: only our own timer sets this
                        _kill_tree(proc)
                        try:
                            proc.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                        break
                    if _output_size(ctx.run_id) > HARD_OUTPUT_CAP:
                        # A program writing GBs must not fill the disk.
                        ctx.extra["output_capped"] = True
                        _kill_tree(proc)
                        try:
                            proc.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                        break
        wall_ms = int((time.monotonic() - t0) * 1000)
        if out_file is not None:
            out_file.close()
        if err_file is not None:
            err_file.close()

        if use_logs:
            # Live logs hold everything the program wrote.
            out = _read_log(stdout_path(ctx.run_id))
            err = _read_log(stderr_path(ctx.run_id))
        else:
            # Degraded mode: pipes drained by daemon threads (cap applied).
            for _ in range(50):  # wait up to 5 s for the drains to finish
                if not stdout_sink and not stderr_sink:
                    break
                time.sleep(0.1)
            out = b"".join(stdout_sink)
            err = b"".join(stderr_sink)
        out, stdout_truncated = truncate_output(out, max_out)
        err, stderr_truncated = truncate_output(err, max_out)

        status_lines = _read_status(status_r)
        os.close(status_r)

        # §8.3.4: no child-pid → bwrap setup failed, the program never ran.
        if not any("child-pid" in obj for obj in status_lines):
            detail = err.decode("utf-8", errors="replace").strip()
            error = InternalError(
                "O bwrap não conseguiu preparar o sandbox (o programa não "
                f"chegou a executar): {detail}. argv: {argv}"
            )
            # A setuid bwrap refuses --overlay-src (D34): fall back to
            # copying the folder instead of failing the whole run.
            if "overlay-src" in detail and "setuid" in detail:
                error.fallback_copy_bundle = True
            raise error

        # Exit code / signal preferentially from the status fd (shell
        # encoding: n, or 128+n when killed by signal n).
        status_exit = next(
            (obj["exit-code"] for obj in status_lines if "exit-code" in obj),
            None,
        )
        sig: int | None = None
        exit_code: int | None = None
        if status_exit is not None:
            if status_exit >= 128:
                sig = status_exit - 128
            else:
                exit_code = status_exit
        else:
            if proc.returncode is not None and proc.returncode < 0:
                sig = -proc.returncode
            else:
                exit_code = proc.returncode

        # §8.3.5: killed_by_limit from cgroup oom_kill or from our rlimits,
        # never deduced from exit codes alone.
        killed_by_limit: str | None = None
        if (
            not (timed_out or cancelled or ctx.extra.get("output_capped"))
            and sig == signal.SIGKILL
        ):
            if sampler.oom_kills > 0:
                killed_by_limit = "memory (cgroup oom_kill)"
            else:
                killed_by_limit = "memory_or_cpu (rlimit)"

        # Network attempts + observed syscall failures: strace log lives in
        # the HOST workdir (§8.3.6).
        attempts = []
        syscalls: list[str] = []
        executed: list[str] = []
        accessed: list[str] = []
        accessed_truncated = False
        trace = []
        trace_truncated = False
        strace_log = ctx.workdir / STRACE_LOG_NAME
        ctx.extra["syscalls_trace"] = trace
        ctx.extra["syscalls_trace_truncated"] = trace_truncated
        if strace_log.is_file():
            try:
                text = strace_log.read_text(encoding="utf-8", errors="replace")
                attempts = parse_attempts(text)
                # Only the sandboxed PROGRAM's syscalls: the strace
                # layer also traces bwrap's own setup (as root).
                from ..monitor.syscalls import filter_by_pid

                child_pid = next(
                    (obj["child-pid"] for obj in status_lines if "child-pid" in obj),
                    None,
                )
                from ..monitor.syscalls import filter_from_program_exec

                argv = ctx.extra.get("program_argv") or []
                program_path = (argv[0] if full_trace else argv[-1]) if argv else None
                program_text = filter_from_program_exec(text, program_path)
                if program_text == text and child_pid:
                    # The execve marker was not found: fall back to the pid.
                    program_text = filter_by_pid(text, child_pid)
                if full_trace:
                    from ..monitor.syscalls import parse_syscall_trace

                    trace, trace_truncated = parse_syscall_trace(program_text)
                if monitor_syscalls or full_trace:
                    from ..monitor.syscalls import (
                        parse_accessed_files,
                        parse_executed_syscalls,
                        parse_failed_syscalls,
                    )

                    # Keep the established meanings: blocked failures and
                    # successfully executed DANGEROUS syscalls only.
                    syscalls = parse_failed_syscalls(program_text)
                    executed = parse_executed_syscalls(program_text)
                    accessed, accessed_truncated = parse_accessed_files(program_text)
            except OSError:
                pass
            ctx.extra["files_accessed"] = accessed
            ctx.extra["files_accessed_truncated"] = accessed_truncated
            ctx.extra["syscalls_executed"] = executed
            ctx.extra["syscalls_trace"] = trace
            ctx.extra["syscalls_trace_truncated"] = trace_truncated
            try:
                strace_log.unlink()  # keep --keep workdirs clean
            except OSError:
                pass

        return RawResult(
            exit_code=exit_code,
            signal=sig,
            timed_out=timed_out,
            cancelled=cancelled,
            stdout=out,
            stderr=err,
            stdout_truncated=stdout_truncated,
            stderr_truncated=stderr_truncated,
            wall_time_ms=wall_ms,
            cpu_time_ms=sampler.cpu_time_ms,
            peak_memory_mb=sampler.peak_memory_mb,
            processes=sampler.max_processes,
            killed_by_limit=killed_by_limit,
            network_attempts=attempts,
            syscalls_blocked=syscalls,
            monitors_unavailable=[
                *monitor_notes,
                *([log_unavailable] if log_unavailable else []),
            ],
        )

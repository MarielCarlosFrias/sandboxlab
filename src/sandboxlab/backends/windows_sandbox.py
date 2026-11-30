"""Windows Sandbox backend — level 2, Pro/Enterprise/Education (§8.2).

One .wsb file per run: networking and vGPU DISABLED; the input folder is
mapped read-only and the output folder is the ONLY writable share with the
host (small and verified before being read). Only one instance can run at a
time — enforced with a lock file (the report notes this limitation).

Windows Sandbox does not propagate the program's exit code, so result.
exit_code stays None and stdout/stderr are captured via redirection into
the output folder.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Self
from xml.sax.saxutils import escape as xml_escape

from ..core.config import data_dir
from ..core.errors import InternalError, InvalidRequestError
from ..core.models import (
    Capabilities,
    NetworkMode,
    Profile,
    Report,
    RunRequest,
)
from .base import (
    RawResult,
    RunContext,
    communicate_bounded,
    timeout_of,
    truncate_output,
)

OUTPUT_DIR_NAME = "sandboxlab-out"
LOCK_MAX_AGE_S = 3600


def build_wsb_content(
    input_dir: str,
    output_dir: str,
    command: str,
    memory_mb: int | None = None,
    bundle_dir: str | None = None,
) -> str:
    """Pure: the .wsb XML for one run (testable on any OS).

    Networking and vGPU disabled (§8.2); input read-only; output is the
    single writable mapping. An optional bundle folder is mapped read-only
    as well — the program's own folder is never writable. MemoryInMB is
    emitted only when requested.
    """
    memory = f"  <MemoryInMB>{int(memory_mb)}</MemoryInMB>\n" if memory_mb else ""
    bundle_xml = ""
    if bundle_dir:
        bundle_xml = (
            "    <MappedFolder>\n"
            f"      <HostFolder>{xml_escape(bundle_dir)}</HostFolder>\n"
            "      <ReadOnly>true</ReadOnly>\n"
            "    </MappedFolder>\n"
        )
    return f"""<Configuration>
  <Networking>Disable</Networking>
  <VGpu>Disable</VGpu>
{memory}  <MappedFolders>
    <MappedFolder>
      <HostFolder>{xml_escape(input_dir)}</HostFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
{bundle_xml}    <MappedFolder>
      <HostFolder>{xml_escape(output_dir)}</HostFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>{xml_escape(command)}</Command>
  </LogonCommand>
</Configuration>
"""


def sandbox_command(
    program_name: str,
    args: list[str],
    interpreter: str | None,
    *,
    bundle_mount_name: str | None = None,
    bundle_entry: str | None = None,
) -> str:
    """Pure: the cmd.exe line that runs the program and captures output.

    In the sandbox, mapped folders appear under the desktop
    (C:/Users/WDAGUtilityAccount/Desktop/<name>). A bundle is mapped under
    Desktop/<bundle folder name> and its entry point runs from there.
    """
    desktop = r"%USERPROFILE%\Desktop"
    out = rf"{desktop}\{OUTPUT_DIR_NAME}"
    if bundle_entry is not None:
        if not bundle_mount_name:
            raise ValueError("bundle_entry sem bundle_mount_name")
        entry_win = bundle_entry.replace("/", "\\")
        exe = rf"{desktop}\{bundle_mount_name}\{entry_win}"
    else:
        exe = rf"{desktop}\sandboxlab-in\{program_name}"
    invocation = f'"{exe}"'
    if interpreter and interpreter.strip():
        invocation = f'"{interpreter.strip()}" "{exe}"'
    argv = " ".join(f'"{a}"' for a in args)
    return (
        f'cmd.exe /c mkdir "{out}" 2>nul & '
        f'{invocation} {argv} > "{out}\\stdout.txt" 2> "{out}\\stderr.txt"'
    )


class _InstanceLock:
    """One Windows Sandbox at a time (§8.2), best-effort cross-process.

    FileExistsError → another run is active → refuse. Other OSErrors
    (e.g. read-only config dir) degrade honestly: the run proceeds
    WITHOUT the lock and the report carries a warning.
    """

    def __init__(self) -> None:
        self.path = data_dir() / "wsb.lock"
        self._acquired = False
        self.degraded_reason: str | None = None

    def __enter__(self) -> Self:
        try:
            if self.path.exists():
                age = time.time() - self.path.stat().st_mtime
                if age > LOCK_MAX_AGE_S:
                    self.path.unlink(missing_ok=True)  # stale lock
        except OSError:
            pass
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            self._acquired = True
        except FileExistsError:
            raise InternalError(
                "Já existe uma execução do Windows Sandbox em curso "
                "(só corre uma instância de cada vez, §8.2)."
            )
        except OSError as exc:
            self.degraded_reason = (
                "não foi possível criar o lock de instância única "
                f"({exc}); a regra «uma instância de cada vez» ficou por "
                "impor nesta execução"
            )
        return self

    def __exit__(self, *exc) -> None:
        if self._acquired:
            try:
                self.path.unlink(missing_ok=True)
            except OSError:
                pass


def windows_sandbox_exe() -> str | None:
    sysroot = os.environ.get("SystemRoot", r"C:\Windows")
    exe = os.path.join(sysroot, "System32", "WindowsSandbox.exe")
    return exe if os.path.isfile(exe) else None


def _validate_options(req: RunRequest, profile: Profile) -> None:
    network = req.network or profile.network
    if network != NetworkMode.NONE:
        raise InvalidRequestError(
            f"Windows Sandbox só executa aqui com network=none; o modo "
            f"'{network.value}' não está implementado no .wsb desta execução."
        )
    unsupported = []
    if req.monitor_syscalls or profile.monitor_syscalls:
        unsupported.append("monitor_syscalls")
    # Adaptive profile defaults are not user requests. The engine does not
    # materialize CPU/process defaults for this backend; any value still
    # present here was explicitly requested and must fail closed.
    if req.cpu_percent is not None:
        unsupported.append("cpu_percent")
    if req.max_processes is not None:
        unsupported.append("max_processes")
    if req.fs_writable_paths:
        unsupported.append("fs_writable_paths")
    if req.share_display:
        unsupported.append("share_display")
    if req.share_audio:
        unsupported.append("share_audio")
    if req.light:
        unsupported.append("light")
    if unsupported:
        raise InvalidRequestError(
            "Opções não suportadas pelo backend Windows Sandbox: "
            + ", ".join(unsupported)
        )


def _read_capped(path: Path, max_out: int) -> tuple[bytes, bool]:
    try:
        with path.open("rb") as handle:
            data = handle.read(max_out + 1)
    except OSError:
        return b"", False
    return truncate_output(data, max_out)


class WindowsSandboxBackend:
    name = "windows-sandbox"
    isolation_level = 2

    def is_available(self, caps: Capabilities) -> bool:
        return caps.windows_sandbox and windows_sandbox_exe() is not None

    def execute(
        self,
        req: RunRequest,
        caps: Capabilities,
        profile: Profile,
        report: Report,
        settings: Any = None,
    ) -> Report:
        from .bwrap import detect_program_kind

        _validate_options(req, profile)
        from ..core.bundle import check_bundle_size, detect_entrypoint, is_bundle

        bundle = is_bundle(req.binary)
        bundle_dir: str | None = None
        bundle_mount_name: str | None = None
        bundle_entry: str | None = None
        program_name = req.binary.name
        if bundle:
            # A folder is mapped read-only into the sandbox (no copy, no
            # writable program area); only the output share is writable.
            max_bytes = getattr(settings, "max_bundle_bytes", 512 * 1024 * 1024)
            max_files = getattr(settings, "max_bundle_files", 20_000)
            check_bundle_size(req.binary, max_bytes=max_bytes, max_files=max_files)
            entry_rel = detect_entrypoint(req.binary, req.entrypoint)
            entry_path = req.binary / entry_rel
            kind = detect_program_kind(entry_path)  # classify the entry file
            bundle_dir = str(req.binary)
            bundle_mount_name = req.binary.name
            bundle_entry = entry_rel.as_posix()
            program_name = entry_rel.name
        else:
            kind = detect_program_kind(req.binary)  # same rules as §8.3.3
        if kind not in ("pe", "batch"):
            raise InternalError(
                "Windows Sandbox corre programas Windows (pe: .exe; batch: "
                f".bat/.cmd). O tipo detectado foi '{kind}' — para ELF/.py "
                "usa o backend WSL2+bwrap."
            )

        workdir = Path(tempfile.mkdtemp(prefix=f"sandboxlab-{report.run_id}-"))
        input_dir = workdir / "sandboxlab-in"
        output_dir = workdir / OUTPUT_DIR_NAME
        input_dir.mkdir()
        output_dir.mkdir()
        if not bundle:
            shutil.copy2(req.binary, input_dir / req.binary.name)
        for src in req.input_files:
            shutil.copy2(src, input_dir / src.name)

        command = sandbox_command(
            program_name,
            req.args,
            req.interpreter,
            bundle_mount_name=bundle_mount_name,
            bundle_entry=bundle_entry,
        )
        wsb = workdir / f"sandboxlab-{report.run_id}.wsb"
        memory_mb = req.memory_mb or profile.memory_mb
        wsb.write_text(
            build_wsb_content(
                str(input_dir),
                str(output_dir),
                command,
                memory_mb=memory_mb,
                bundle_dir=bundle_dir,
            ),
            encoding="utf-8",
        )

        from ..monitor.fs_diff import snapshot_dir

        before = snapshot_dir(output_dir)

        t0 = time.monotonic()
        timed_out = False
        cancelled = False
        lock_warnings: list[str] = []
        try:
            with _InstanceLock() as lock:
                if lock.degraded_reason:
                    lock_warnings.append(lock.degraded_reason)
                proc = subprocess.Popen(
                    [windows_sandbox_exe(), str(wsb)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    stdin=subprocess.DEVNULL,
                )

                def stop_sandbox(_reason: str) -> None:
                    try:
                        if os.name == "nt":
                            # Only this launcher tree; the instance lock
                            # prevents another Sandbox owned by this app.
                            subprocess.run(
                                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                timeout=10,
                                check=False,
                            )
                        else:  # useful for cross-platform tests
                            proc.kill()
                    except (OSError, subprocess.TimeoutExpired):
                        try:
                            proc.kill()
                        except OSError:
                            pass

                captured = communicate_bounded(
                    proc,
                    timeout_of(req, profile) + 30,
                    cancel_event=req.cancel_event,
                    on_stop=stop_sandbox,
                )
                timed_out = captured.timed_out
                cancelled = captured.cancelled
        finally:
            wall_ms = int((time.monotonic() - t0) * 1000)

        from ..monitor.fs_diff import diff_snapshots
        from ..report.builder import finish_report

        after = snapshot_dir(output_dir)
        diff = diff_snapshots(before, after)

        max_out = profile.max_output_bytes
        if settings is not None:
            max_out = min(max_out, getattr(settings, "max_output_bytes", max_out))
        stdout_bytes, stdout_truncated = _read_capped(
            output_dir / "stdout.txt", max_out
        )
        stderr_bytes, stderr_truncated = _read_capped(
            output_dir / "stderr.txt", max_out
        )

        raw = RawResult(
            exit_code=None,  # WSB does not propagate exit codes (honest)
            signal=None,
            timed_out=timed_out,
            cancelled=cancelled,
            stdout=stdout_bytes,
            stderr=stderr_bytes,
            stdout_truncated=stdout_truncated,
            stderr_truncated=stderr_truncated,
            wall_time_ms=wall_ms,
            monitors_unavailable=[
                *lock_warnings,
                "exit code do programa não é propagado pelo Windows Sandbox",
                (
                    "recursos e tentativas de rede não monitorizados neste "
                    "backend (rede desligada pelo .wsb)"
                ),
                "só corre uma instância de cada vez (§8.2)",
                (
                    "taskkill termina a árvore do launcher; o Windows Sandbox "
                    "não expõe um identificador de VM por execução a este backend"
                ),
            ],
        )
        ctx = RunContext(
            run_id=report.run_id,
            workdir=workdir,
            sandbox_dir=input_dir,
            writable_dir=output_dir,
        )
        ctx.extra["fs_snapshot_before"] = before
        ctx.extra["fs_diff_override"] = diff
        ctx.extra["command"] = [str(windows_sandbox_exe()), str(wsb)]
        ctx.extra["program_argv"] = [
            f"{bundle_mount_name}/{bundle_entry}" if bundle else req.binary.name,
            *req.args,
        ]
        report.duration_ms = wall_ms
        try:
            finished = finish_report(report, raw, req, profile, ctx)
        finally:
            if not req.keep:
                shutil.rmtree(workdir, ignore_errors=True)
        return finished

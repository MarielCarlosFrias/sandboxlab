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
from xml.sax.saxutils import escape as xml_escape

from ..core.config import data_dir
from ..core.errors import InternalError
from ..core.models import (
    Capabilities,
    Profile,
    Report,
    RunRequest,
)
from .base import RawResult, RunContext, reject_bundle, timeout_of
from typing import Any

OUTPUT_DIR_NAME = "sandboxlab-out"
LOCK_MAX_AGE_S = 3600


def build_wsb_content(input_dir: str, output_dir: str, command: str) -> str:
    """Pure: the .wsb XML for one run (testable on any OS).

    Networking and vGPU disabled (§8.2); input read-only; output is the
    single writable mapping.
    """
    return f"""<Configuration>
  <Networking>Disable</Networking>
  <VGpu>Disable</VGpu>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{xml_escape(input_dir)}</HostFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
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
    program_name: str, args: list[str], interpreter: str | None
) -> str:
    """Pure: the cmd.exe line that runs the program and captures output.

    In the sandbox, mapped folders appear under the desktop
    (C:\\Users\\WDAGUtilityAccount\\Desktop\\<name>).
    """
    desktop = r"%USERPROFILE%\Desktop"
    out = rf"{desktop}\{OUTPUT_DIR_NAME}"
    exe = rf"{desktop}\sandboxlab-in\{program_name}"
    if interpreter and interpreter.strip():
        exe = f"{interpreter.strip()} {exe}"
    argv = " ".join(f'"{a}"' for a in args)
    return (
        f'cmd.exe /c mkdir "{out}" 2>nul & '
        f'"{exe}" {argv} > "{out}\\stdout.txt" 2> "{out}\\stderr.txt"'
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

    def __enter__(self) -> "_InstanceLock":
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

        # A folder could be mapped natively (the .wsb maps a read-only
        # folder) — not implemented yet; refuse clearly (D32).
        reject_bundle(req)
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
        shutil.copy2(req.binary, input_dir / req.binary.name)
        for src in req.input_files:
            shutil.copy2(src, input_dir / src.name)

        command = sandbox_command(req.binary.name, req.args, req.interpreter)
        wsb = workdir / f"sandboxlab-{report.run_id}.wsb"
        wsb.write_text(
            build_wsb_content(str(input_dir), str(output_dir), command),
            encoding="utf-8",
        )

        from ..monitor.fs_diff import snapshot_dir

        before = snapshot_dir(output_dir)

        t0 = time.monotonic()
        timed_out = False
        lock_warnings: list[str] = []
        try:
            with _InstanceLock() as lock:
                if lock.degraded_reason:
                    lock_warnings.append(lock.degraded_reason)
                try:
                    subprocess.run(
                        [windows_sandbox_exe(), str(wsb)],
                        timeout=timeout_of(req, profile) + 30,
                        capture_output=True,
                    )
                except subprocess.TimeoutExpired:
                    timed_out = True
        finally:
            wall_ms = int((time.monotonic() - t0) * 1000)

        from ..monitor.fs_diff import diff_snapshots
        from ..report.builder import finish_report

        after = snapshot_dir(output_dir)
        diff = diff_snapshots(before, after)

        stdout_bytes = b""
        stderr_bytes = b""
        for entry in diff.created + diff.modified:
            if entry.path == "stdout.txt":
                stdout_bytes = (output_dir / entry.path).read_bytes()
            elif entry.path == "stderr.txt":
                stderr_bytes = (output_dir / entry.path).read_bytes()

        raw = RawResult(
            exit_code=None,  # WSB does not propagate exit codes (honest)
            signal=None,
            timed_out=timed_out,
            stdout=stdout_bytes,
            stderr=stderr_bytes,
            wall_time_ms=wall_ms,
            monitors_unavailable=[
                *lock_warnings,
                "exit code do programa não é propagado pelo Windows Sandbox",
                "recursos e tentativas de rede não monitorizados neste "
                "backend (rede desligada pelo .wsb)",
                "só corre uma instância de cada vez (§8.2)",
            ],
        )
        ctx = RunContext(
            run_id=report.run_id, workdir=workdir,
            sandbox_dir=input_dir, writable_dir=output_dir,
        )
        ctx.extra["fs_snapshot_before"] = before
        ctx.extra["fs_diff_override"] = diff
        report.duration_ms = wall_ms
        try:
            finished = finish_report(report, raw, req, profile, ctx)
        finally:
            if not req.keep:
                shutil.rmtree(workdir, ignore_errors=True)
        return finished

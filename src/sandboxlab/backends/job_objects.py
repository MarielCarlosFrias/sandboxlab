"""Job Objects backend — level 4, WEAK isolation (spec §8.2).

Limits: memory, process count, and KILL_ON_JOB_CLOSE so the whole tree dies.
NOT a sandbox: it does not stop the program from reading the user's files.
Only selectable with --allow-weak-isolation and always marked weak in the
report. Options that cannot be enforced are refused rather than ignored.
"""

from __future__ import annotations

import subprocess
import time
from typing import Any

from ..core.errors import InvalidRequestError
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
    reject_bundle,
    timeout_of,
    truncate_output,
)

_JOB_LIMIT_FLAGS = (
    "JOB_OBJECT_LIMIT_PROCESS_MEMORY",
    "JOB_OBJECT_LIMIT_ACTIVE_PROCESS",
    "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
)


def win32_available() -> bool:
    import sys

    if not sys.platform.startswith("win"):
        return False
    try:
        import win32job  # noqa: F401  (pywin32)

        return True
    except ImportError:
        return False


def _validate_options(req: RunRequest, profile: Profile) -> None:
    network = req.network or profile.network
    if network != NetworkMode.ALLOW:
        raise InvalidRequestError(
            f"Job Objects não consegue impor o modo de rede '{network.value}'. "
            "Só 'allow' é honesto neste backend; recuso executar com a rede "
            "aparentemente restringida mas realmente aberta."
        )
    unsupported = []
    if req.monitor_syscalls or profile.monitor_syscalls:
        unsupported.append("monitor_syscalls")
    if req.cpu_percent or profile.cpu_percent:
        unsupported.append("cpu_percent (não implementado com pywin32)")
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
            "Opções não suportadas pelo backend Job Objects: " + ", ".join(unsupported)
        )


class JobObjectsBackend:
    name = "job-objects"
    isolation_level = 4

    def is_available(self, caps: Capabilities) -> bool:
        return win32_available()

    def execute(
        self,
        req: RunRequest,
        caps: Capabilities,
        profile: Profile,
        report: Report,
        settings: Any = None,
    ) -> Report:
        import win32job

        from .bwrap import detect_program_kind

        _validate_options(req, profile)
        reject_bundle(req)
        kind = detect_program_kind(req.binary)
        if req.interpreter and req.interpreter.strip():
            argv = [req.interpreter.strip(), str(req.binary), *req.args]
        elif kind == "python":
            import sys

            argv = [sys.executable, str(req.binary), *req.args]
        elif kind in ("pe", "batch"):
            # pe → direct CreateProcess; batch via cmd.exe (§8.3.3 Windows)
            if kind == "batch":
                argv = ["cmd.exe", "/c", str(req.binary), *req.args]
            else:
                argv = [str(req.binary), *req.args]
        else:
            raise InvalidRequestError(
                "Job Objects corre programas Windows (pe/batch) e .py; "
                f"o tipo '{kind}' não é executável no Windows. "
                "Usa o backend WSL2+bwrap para programas Linux."
            )

        t0 = time.monotonic()
        proc = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
        )

        job = win32job.CreateJobObject(None, "")
        try:
            limits = win32job.QueryInformationJobObject(
                job, win32job.JobObjectExtendedLimitInformation
            )
            limits["BasicLimitInformation"]["LimitFlags"] = sum(
                getattr(win32job, flag) for flag in _JOB_LIMIT_FLAGS
            )
            if req.memory_mb or profile.memory_mb:
                memory_mb = req.memory_mb or profile.memory_mb
                limits["BasicLimitInformation"]["ProcessMemoryLimit"] = (
                    memory_mb * 1024 * 1024
                )
            if req.max_processes or profile.max_processes:
                limits["BasicLimitInformation"]["ActiveProcessLimit"] = (
                    req.max_processes or profile.max_processes
                )
            win32job.SetInformationJobObject(
                job, win32job.JobObjectExtendedLimitInformation, limits
            )
            win32job.AssignProcessToJobObject(job, int(proc._handle))
        except BaseException:
            try:
                proc.kill()
            except OSError:
                pass
            raise

        def stop_job(_reason: str) -> None:
            try:
                win32job.TerminateJobObject(job, 1)  # only this job's tree
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass

        captured = communicate_bounded(
            proc,
            timeout_of(req, profile),
            cancel_event=req.cancel_event,
            on_stop=stop_job,
        )
        wall_ms = int((time.monotonic() - t0) * 1000)
        max_out = profile.max_output_bytes
        if settings is not None:
            max_out = min(max_out, getattr(settings, "max_output_bytes", max_out))
        out, stdout_truncated = truncate_output(captured.stdout, max_out)
        err, stderr_truncated = truncate_output(captured.stderr, max_out)

        from ..report.builder import finish_report

        raw = RawResult(
            exit_code=proc.returncode if not captured.timed_out else None,
            signal=None,
            timed_out=captured.timed_out,
            cancelled=captured.cancelled,
            stdout=out,
            stderr=err,
            stdout_truncated=stdout_truncated,
            stderr_truncated=stderr_truncated,
            wall_time_ms=wall_ms,
            # A non-zero application exit is not evidence that a Job Object
            # limit fired. Limit-specific notifications are not monitored.
            killed_by_limit=None,
            monitors_unavailable=[
                (
                    "ISOLAMENTO FRACO (nível 4): o programa pode ler os teus "
                    "ficheiros — usa --allow-weak-isolation só se aceitares"
                ),
                "rede ALLOW sem restrições; tentativas não são registadas",
                (
                    "limites de memória/processos são aplicados, mas o motivo "
                    "exato de terminação não é atribuído sem notificação do Job"
                ),
            ],
        )
        report.duration_ms = wall_ms
        return finish_report(report, raw, req, profile, _ctx(report.run_id))


def _ctx(run_id: str) -> RunContext:
    import tempfile
    from pathlib import Path

    workdir = Path(tempfile.mkdtemp(prefix=f"sandboxlab-{run_id}-"))
    (workdir / "work").mkdir()
    return RunContext(
        run_id=run_id,
        workdir=workdir,
        sandbox_dir=workdir / "input",
        writable_dir=workdir / "work",
    )

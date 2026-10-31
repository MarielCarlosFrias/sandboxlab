"""Job Objects backend — level 4, WEAK isolation (spec §8.2).

Limits: memory, CPU rate (via JobObjectBasicLimitInformation), process
count, and KILL_ON_JOB_CLOSE so the whole tree dies. NOT a sandbox: it does
not stop the program from reading the user's files. Only selectable with
--allow-weak-isolation and always marked weak in the report.
"""

from __future__ import annotations

import subprocess
import time

from ..core.models import (
    Capabilities,
    Profile,
    Report,
    RunRequest,
)
from .base import RawResult, RunContext, reject_bundle, timeout_of
from typing import Any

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

        reject_bundle(req)
        kind = detect_program_kind(req.binary)
        if kind == "python":
            import sys

            argv = [sys.executable, str(req.binary), *req.args]
        elif kind in ("pe", "batch"):
            # pe → direct CreateProcess; batch via cmd.exe (§8.3.3 Windows)
            if kind == "batch":
                argv = ["cmd.exe", "/c", str(req.binary), *req.args]
            else:
                argv = [str(req.binary), *req.args]
        else:
            from ..core.errors import InvalidRequestError

            raise InvalidRequestError(
                "Job Objects corre programas Windows (pe/batch) e .py; "
                f"o tipo '{kind}' não é executável no Windows. "
                "Usa o backend WSL2+bwrap para programas Linux."
            )

        t0 = time.monotonic()
        proc = subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
        )

        job = win32job.CreateJobObject(None, "")
        limits = win32job.QueryInformationJobObject(
            job, win32job.JobObjectExtendedLimitInformation
        )
        limits["BasicLimitInformation"]["LimitFlags"] = sum(
            getattr(win32job, flag) for flag in _JOB_LIMIT_FLAGS
        )
        if req.memory_mb:
            limits["BasicLimitInformation"][
                "ProcessMemoryLimit"
            ] = req.memory_mb * 1024 * 1024
        if req.max_processes:
            limits["BasicLimitInformation"][
                "ActiveProcessLimit"
            ] = req.max_processes
        win32job.SetInformationJobObject(
            job, win32job.JobObjectExtendedLimitInformation, limits
        )
        win32job.AssignProcessToJobObject(job, int(proc._handle))

        timed_out = False
        try:
            out, err = proc.communicate(timeout=timeout_of(req, profile))
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                win32job.TerminateJobObject(job, 1)  # kills the whole tree
            except OSError:
                proc.kill()
            out, err = proc.communicate()
        wall_ms = int((time.monotonic() - t0) * 1000)

        from ..report.builder import finish_report

        raw = RawResult(
            exit_code=proc.returncode if not timed_out else None,
            signal=None,
            timed_out=timed_out,
            stdout=out[: profile.max_output_bytes],
            stderr=err[: profile.max_output_bytes],
            wall_time_ms=wall_ms,
            killed_by_limit="memory_or_processes (job object)"
            if not timed_out and proc.returncode not in (0, None)
            else None,
            monitors_unavailable=[
                "ISOLAMENTO FRACO (nível 4): o programa pode ler os teus "
                "ficheiros — usa --allow-weak-isolation só se aceitares",
                "rede não é bloqueada por Job Objects (usa perfis sem rede "
                "à mesma: tentativas não são registadas)",
            ],
        )
        return finish_report(report, raw, req, profile, _ctx(report.run_id))


def _ctx(run_id: str) -> RunContext:
    import tempfile
    from pathlib import Path

    workdir = Path(tempfile.mkdtemp(prefix=f"sandboxlab-{run_id}-"))
    (workdir / "work").mkdir()
    return RunContext(
        run_id=run_id, workdir=workdir,
        sandbox_dir=workdir / "input", writable_dir=workdir / "work",
    )

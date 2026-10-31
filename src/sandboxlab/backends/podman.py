"""Podman backend — level 3 fallback (spec section 8).

Same limits as bwrap; network 'none' by default. Rootless only: refuses
to run if podman is not usable rootless (spec: never run as root).
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from ..core.models import (
    Capabilities,
    NetworkMode,
    Profile,
    Report,
    RunRequest,
)
from .base import RawResult, RunContext, reject_bundle, timeout_of
from typing import Any

_SANDBOX_ROOT = "/sandbox"
_WRITABLE_ROOT = "/work"

_IMAGE = "docker.io/library/alpine:latest"  # documented; pulled on demand


class PodmanBackend:
    name = "podman"
    isolation_level = 3

    def is_available(self, caps: Capabilities) -> bool:
        if not (caps.podman or caps.docker):
            return False
        if caps.platform.startswith("linux") and caps.is_admin:
            return False  # rootless only
        if shutil.which("podman") is None:
            return False
        try:
            return (
                subprocess.run(
                    ["podman", "info"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=20,
                ).returncode
                == 0
            )
        except (OSError, subprocess.TimeoutExpired):
            return False

    def execute(
        self,
        req: RunRequest,
        caps: Capabilities,
        profile: Profile,
        report: Report,
        settings: Any = None,
    ) -> Report:
        workdir = Path(tempfile.mkdtemp(prefix=f"sandboxlab-{report.run_id}-"))
        workdir.chmod(0o700)
        ctx = RunContext(
            run_id=report.run_id,
            workdir=workdir,
            sandbox_dir=workdir / "input",
            writable_dir=workdir / "work",
        )
        ctx.sandbox_dir.mkdir()
        ctx.writable_dir.mkdir()

        reject_bundle(req)
        try:
            shutil.copy2(req.binary, ctx.sandbox_dir / req.binary.name)
            for src in req.input_files:
                shutil.copy2(src, ctx.sandbox_dir / Path(src).name)

            from ..monitor.fs_diff import snapshot_dir

            ctx.extra["fs_snapshot_before"] = snapshot_dir(ctx.writable_dir)
            raw = self._run_isolated(req, ctx, profile)

            from ..report.builder import finish_report

            report.duration_ms = raw.wall_time_ms
            report.isolation.notes.append(
                "Backend container (nível 3): menos isolamento que bwrap."
            )
            return finish_report(report, raw, req, profile, ctx)
        finally:
            if not req.keep:
                shutil.rmtree(workdir, ignore_errors=True)

    def _run_isolated(
        self, req: RunRequest, ctx: RunContext, profile: Profile
    ) -> RawResult:
        network = req.network or profile.network
        cmd = [
            "podman", "run", "--rm", "--read-only",
            "--network", "none" if network == NetworkMode.NONE else "bridge",
            "--pids-limit", str(req.max_processes or 128),
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "-v", f"{ctx.sandbox_dir}:{_SANDBOX_ROOT}:ro",
            "-v", f"{ctx.writable_dir}:{_WRITABLE_ROOT}:rw",
            "-w", _WRITABLE_ROOT,
            "-e", "HOME=/work",
        ]
        if req.memory_mb:
            cmd += ["--memory", f"{req.memory_mb}m"]
        if req.cpu_percent:
            cmd += ["--cpus", f"{(req.cpu_percent or 100) / 100:.2f}"]
        # The image is pulled by podman on demand (with user-visible output).
        cmd += [_IMAGE, f"{_SANDBOX_ROOT}/{req.binary.name}", *req.args]

        t0 = time.monotonic()
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
        )
        timed_out = False
        try:
            out, err = proc.communicate(timeout=timeout_of(req, profile))
        except subprocess.TimeoutExpired:
            timed_out = True
            subprocess.run(["podman", "kill", "--all"], capture_output=True)
            proc.kill()
            out, err = proc.communicate()
        wall_ms = int((time.monotonic() - t0) * 1000)

        return RawResult(
            exit_code=proc.returncode,
            signal=None,
            timed_out=timed_out,
            stdout=out[: profile.max_output_bytes],
            stderr=err[: profile.max_output_bytes],
            wall_time_ms=wall_ms,
            monitors_unavailable=[
                "recursos e rede detalhados não monitorizados neste backend",
            ],
        )

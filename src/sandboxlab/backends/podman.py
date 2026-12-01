"""Podman backend — level 3 fallback (spec section 8).

Same limits as bwrap; network 'none' by default. Rootless only: refuses
to run if podman is not usable rootless (spec: never run as root).
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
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

_SANDBOX_ROOT = "/sandbox"
_WRITABLE_ROOT = "/work"

_IMAGE = "docker.io/library/alpine:latest"  # documented; pulled on demand


def _validate_options(req: RunRequest, profile: Profile) -> None:
    """Refuse options that Podman cannot enforce or observe truthfully."""
    network = req.network or profile.network
    if network in (NetworkMode.LOOPBACK, NetworkMode.PROXY_LOG):
        raise InvalidRequestError(
            f"O modo de rede '{network.value}' não está implementado no "
            "backend Podman. 'bridge' daria acesso externo e não é uma "
            "implementação de loopback nem de proxy/log. Usa 'none' ou 'allow'."
        )
    if network not in (NetworkMode.NONE, NetworkMode.ALLOW):
        raise InvalidRequestError(f"Modo de rede não suportado pelo Podman: {network}")
    if req.monitor_syscalls or profile.monitor_syscalls:
        raise InvalidRequestError(
            "monitor_syscalls não está disponível no backend Podman; "
            "recuso ignorar a monitorização pedida. Usa bwrap ou WSL2+bwrap."
        )
    if req.light:
        raise InvalidRequestError("light=true não está implementado no backend Podman.")
    unsupported = []
    if req.fs_writable_paths:
        unsupported.append("fs_writable_paths")
    if req.share_display:
        unsupported.append("share_display")
    if req.share_audio:
        unsupported.append("share_audio")
    if unsupported:
        raise InvalidRequestError(
            "Opções não suportadas pelo backend Podman: "
            + ", ".join(unsupported)
            + ". Recuso executar ignorando restrições/partilhas pedidas."
        )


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
                    check=False,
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
        _validate_options(req, profile)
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
            raw = self._run_isolated(req, ctx, profile, settings)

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
        self,
        req: RunRequest,
        ctx: RunContext,
        profile: Profile,
        settings: Any = None,
    ) -> RawResult:
        _validate_options(req, profile)
        network = req.network or profile.network
        if network == NetworkMode.PROXY_LOG:
            raise InvalidRequestError(
                "PROXY_LOG só está disponível no backend bwrap; Podman não "
                "oferece isolamento de proxy nesta execução."
            )
        # A UUID prevents one run from killing another run's container. The
        # generated name is also the only identifier ever passed to kill.
        container_name = f"sandboxlab-{uuid.uuid4().hex}"
        cmd = [
            "podman",
            "run",
            "--rm",
            "--read-only",
            "--name",
            container_name,
            "--network",
            "none" if network == NetworkMode.NONE else "bridge",
            "--pids-limit",
            str(req.max_processes or profile.max_processes),
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "-v",
            f"{ctx.sandbox_dir}:{_SANDBOX_ROOT}:ro",
            "-v",
            f"{ctx.writable_dir}:{_WRITABLE_ROOT}:rw",
            "-w",
            _WRITABLE_ROOT,
            "-e",
            "HOME=/work",
        ]
        memory_mb = req.memory_mb or profile.memory_mb
        cpu_percent = req.cpu_percent or profile.cpu_percent
        if memory_mb:
            cmd += ["--memory", f"{memory_mb}m"]
        if cpu_percent:
            cmd += ["--cpus", f"{cpu_percent / 100:.2f}"]
        # The image is pulled by podman on demand (with user-visible output).
        target = f"{_SANDBOX_ROOT}/{req.binary.name}"
        program = [target, *req.args]
        if req.interpreter and req.interpreter.strip():
            program = [req.interpreter.strip(), target, *req.args]
        cmd += [_IMAGE, *program]
        ctx.extra["command"] = list(cmd)
        ctx.extra["program_argv"] = list(program)

        t0 = time.monotonic()
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
        )

        def stop_container(_reason: str) -> None:
            # Never use --all: concurrent and unrelated containers are not
            # owned by this execution and must survive timeout/cancellation.
            try:
                subprocess.run(
                    ["podman", "kill", container_name],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                # The bounded helper will kill only the CLI if it remains
                # stuck; it still never broadens the container kill scope.
                pass

        captured = communicate_bounded(
            proc,
            timeout_of(req, profile),
            cancel_event=req.cancel_event,
            on_stop=stop_container,
        )
        wall_ms = int((time.monotonic() - t0) * 1000)
        max_out = profile.max_output_bytes
        if settings is not None:
            max_out = min(max_out, getattr(settings, "max_output_bytes", max_out))
        out, stdout_truncated = truncate_output(captured.stdout, max_out)
        err, stderr_truncated = truncate_output(captured.stderr, max_out)
        returncode = proc.returncode

        return RawResult(
            exit_code=returncode if returncode is None or returncode >= 0 else None,
            signal=-returncode if returncode is not None and returncode < 0 else None,
            timed_out=captured.timed_out,
            cancelled=captured.cancelled,
            stdout=out,
            stderr=err,
            stdout_truncated=stdout_truncated,
            stderr_truncated=stderr_truncated,
            wall_time_ms=wall_ms,
            monitors_unavailable=[
                "recursos e rede detalhados não monitorizados neste backend",
            ],
        )

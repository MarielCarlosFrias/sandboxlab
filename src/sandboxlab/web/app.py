"""Reusable authenticated FastAPI web console.

The HTML shell and static assets contain no privileged data. Every jobs,
logs, events, cancellation and artifact endpoint uses the same header/Bearer
authentication as the REST API. Mount the returned app, for example at /web;
no routes are installed into api.app itself.
"""

from __future__ import annotations

import tempfile
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, NoReturn

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, StreamingResponse
from starlette.concurrency import run_in_threadpool

from ..api.app import _check_token, _header_token, get_or_create_token
from ..core.artifacts import (
    Artifact,
    ArtifactError,
    ArtifactIntegrityError,
    ArtifactNotFoundError,
    ArtifactQuotaExceededError,
    ArtifactStore,
    ArtifactTooLargeError,
    InvalidArtifactNameError,
    sanitize_filename,
)
from ..core.job_runner import JobRunner
from ..core.jobs import (
    InvalidTransitionError,
    Job,
    JobNotFoundError,
    JobStatus,
    JobStore,
)

CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "connect-src 'self'; img-src 'self'; font-src 'self'; object-src 'none'; "
    "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}
_STATIC = Path(__file__).with_name("static")
_TERMINAL = {JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.CANCELLED}


def _primitive(value: Any) -> str | int | float | bool | None:
    return (
        value if value is None or isinstance(value, (str, int, float, bool)) else None
    )


def _report_projection(report: Any) -> dict[str, Any] | None:
    """Expose report outcome only, never request/files/replay host paths."""
    if not isinstance(report, dict):
        return None
    projected: dict[str, Any] = {}
    for key in ("run_id", "started_at", "duration_ms", "sandboxlab_exit_code"):
        if key in report:
            projected[key] = _primitive(report.get(key))
    result = report.get("result")
    if isinstance(result, dict):
        projected["result"] = {
            key: _primitive(result.get(key))
            for key in ("exit_code", "signal", "timed_out", "killed_by_limit")
            if key in result
        }
    resources = report.get("resources")
    if isinstance(resources, dict):
        projected["resources"] = {
            key: _primitive(resources.get(key))
            for key in ("peak_memory_mb", "cpu_time_ms", "wall_time_ms", "processes")
            if key in resources
        }
    risk = report.get("risk")
    if isinstance(risk, dict) and isinstance(risk.get("level"), str):
        projected["risk"] = {"level": risk["level"]}
    isolation = report.get("isolation")
    if isinstance(isolation, dict):
        projected["isolation"] = {
            key: _primitive(isolation.get(key))
            for key in ("level", "backend")
            if key in isolation
        }
    return projected


def _report_id(job: Job) -> str | None:
    if isinstance(job.report, dict) and isinstance(job.report.get("run_id"), str):
        return job.report["run_id"]
    return None


def _job_projection(job: Job, *, detail: bool = False) -> dict[str, Any]:
    result: dict[str, Any] = {
        "id": job.id,
        "profile": job.profile,
        "status": job.status.value,
        "created_at": job.created_at,
        "updated_at": job.updated_at,
        "started_at": job.started_at,
        "finished_at": job.finished_at,
        "has_report": job.report is not None,
        "report_id": _report_id(job),
    }
    if detail:
        result["report"] = _report_projection(job.report)
    return result


def _artifact_projection(artifact: Artifact, job: Job) -> dict[str, Any]:
    result = artifact.to_dict()
    result["report_id"] = _report_id(job)
    return result


def _event_projection(event: Any) -> dict[str, Any]:
    """Keep audit structure but drop free-form reasons (which may hold paths)."""
    data = event.to_dict()
    raw_details = data.get("details")
    details: dict[str, Any] = {}
    if isinstance(raw_details, dict):
        for key in ("profile", "from", "to"):
            if isinstance(raw_details.get(key), str):
                details[key] = raw_details[key]
    return {
        "id": data["id"],
        "job_id": data["job_id"],
        "action": data["action"],
        "details": details,
        "created_at": data["created_at"],
        "previous_hash": data["previous_hash"],
        "hash": data["hash"],
    }


def _artifact_error(exc: ArtifactError) -> NoReturn:
    if isinstance(exc, ArtifactNotFoundError):
        raise HTTPException(404, "Artefacto não encontrado.") from exc
    if isinstance(exc, ArtifactTooLargeError):
        raise HTTPException(
            413, "Artefacto excede o tamanho máximo permitido."
        ) from exc
    if isinstance(exc, ArtifactQuotaExceededError):
        raise HTTPException(429, "Quota de artefactos excedida.") from exc
    if isinstance(exc, ArtifactIntegrityError):
        raise HTTPException(
            410, "Artefacto ausente ou falhou a verificação SHA256."
        ) from exc
    if isinstance(exc, InvalidArtifactNameError):
        raise HTTPException(400, "Nome de artefacto inválido.") from exc
    raise HTTPException(500, "Falha no armazenamento de artefactos.") from exc


def create_app(
    *,
    job_runner: JobRunner | None = None,
    artifact_store: ArtifactStore | None = None,
    token: str | None = None,
) -> FastAPI:
    """Build an independent app suitable for mounting under an API server."""
    owns_runner = job_runner is None
    if job_runner is None:
        from ..core.config import data_dir

        job_runner = JobRunner(JobStore(data_dir() / "jobs.db"))
    if artifact_store is None:
        from ..core.config import data_dir

        artifact_store = ArtifactStore(data_dir() / "artifacts")
    runner = job_runner
    store = artifact_store
    expected_token = get_or_create_token() if token is None else token
    if not isinstance(expected_token, str) or not expected_token:
        raise ValueError("web console token must be a non-empty string")

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            if owns_runner:
                runner.close()

    app = FastAPI(
        title="SandboxLab Web Console",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.job_runner = runner
    app.state.artifact_store = store

    def auth(supplied: str = Depends(_header_token)) -> None:
        _check_token(supplied, expected_token)

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Callable) -> Any:
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers[name] = value
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        return FileResponse(_STATIC / "index.html", media_type="text/html")

    @app.get("/static/app.js", include_in_schema=False)
    def javascript() -> FileResponse:
        return FileResponse(_STATIC / "app.js", media_type="application/javascript")

    @app.get("/static/app.css", include_in_schema=False)
    def stylesheet() -> FileResponse:
        return FileResponse(_STATIC / "app.css", media_type="text/css")

    def get_job(job_id: str) -> Job:
        try:
            return runner.get(job_id)
        except JobNotFoundError as exc:
            raise HTTPException(404, "Job não encontrado.") from exc

    @app.get("/jobs", dependencies=[Depends(auth)])
    def list_jobs(
        status: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=100),
    ) -> list[dict[str, Any]]:
        try:
            selected = None if status is None else JobStatus(status)
        except ValueError as exc:
            raise HTTPException(400, "Estado de job inválido.") from exc
        jobs = runner.store.list(status=selected, limit=limit)
        return [_job_projection(job) for job in jobs]

    @app.get("/jobs/{job_id}", dependencies=[Depends(auth)])
    def job_detail(job_id: str) -> dict[str, Any]:
        job = get_job(job_id)
        result = _job_projection(job, detail=True)
        result["artifacts"] = [
            _artifact_projection(artifact, job)
            for artifact in store.list(job_id=job.id)
        ]
        return result

    @app.get("/jobs/{job_id}/events", dependencies=[Depends(auth)])
    def job_events(job_id: str) -> list[dict[str, Any]]:
        try:
            return [_event_projection(event) for event in runner.events(job_id)]
        except JobNotFoundError as exc:
            raise HTTPException(404, "Job não encontrado.") from exc

    @app.get("/jobs/{job_id}/logs", dependencies=[Depends(auth)])
    def job_logs(
        job_id: str,
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=200_000, ge=1, le=200_000),
    ) -> dict[str, Any]:
        from ..core.runlog import stderr_path, stdout_path, tail

        job = get_job(job_id)
        stdout, stdout_offset = tail(stdout_path(job_id), offset, limit=limit)
        stderr, stderr_offset = tail(stderr_path(job_id), offset, limit=limit)
        truncated = False
        # A runner can persist an in-memory report without live log files.
        # Replay its output once; later offset requests do not duplicate it.
        if offset == 0 and not stdout and not stderr and isinstance(job.report, dict):
            output = job.report.get("output")
            if isinstance(output, dict):
                stdout = (
                    output.get("stdout")
                    if isinstance(output.get("stdout"), str)
                    else ""
                )
                stderr = (
                    output.get("stderr")
                    if isinstance(output.get("stderr"), str)
                    else ""
                )
                stdout_offset = len(stdout.encode("utf-8"))
                stderr_offset = len(stderr.encode("utf-8"))
                truncated = bool(output.get("truncated"))
        return {
            "job_id": job.id,
            "stdout": stdout,
            "stderr": stderr,
            "offsets": {"stdout": stdout_offset, "stderr": stderr_offset},
            "truncated": truncated,
            "done": job.status in _TERMINAL,
            "untrusted": True,
        }

    @app.post("/jobs/{job_id}/cancel", dependencies=[Depends(auth)])
    def cancel_job(job_id: str) -> dict[str, Any]:
        try:
            job = runner.cancel(job_id, reason="cancelled through web console")
        except JobNotFoundError as exc:
            raise HTTPException(404, "Job não encontrado.") from exc
        except InvalidTransitionError as exc:
            raise HTTPException(409, "Job já está num estado terminal.") from exc
        return _job_projection(job, detail=True)

    @app.get("/jobs/{job_id}/artifacts", dependencies=[Depends(auth)])
    def list_artifacts(job_id: str) -> list[dict[str, Any]]:
        job = get_job(job_id)
        return [
            _artifact_projection(artifact, job)
            for artifact in store.list(job_id=job.id)
        ]

    @app.post("/jobs/{job_id}/artifacts", status_code=201, dependencies=[Depends(auth)])
    async def upload_artifact(
        job_id: str,
        request: Request,
        name: str | None = Query(default=None, max_length=1024),
        x_artifact_name: str | None = Header(default=None),
        content_length: int | None = Header(default=None, ge=0),
    ) -> dict[str, Any]:
        job = get_job(job_id)
        supplied_name = name or x_artifact_name
        if not supplied_name:
            raise HTTPException(400, "Indique o nome do artefacto em 'name'.")
        if content_length is not None and content_length > store.max_size:
            raise HTTPException(413, "Artefacto excede o tamanho máximo permitido.")
        with tempfile.TemporaryFile(mode="w+b") as temporary:
            size = 0
            try:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > store.max_size:
                        raise HTTPException(
                            413, "Artefacto excede o tamanho máximo permitido."
                        )
                    await run_in_threadpool(temporary.write, chunk)
                temporary.seek(0)
                artifact = await run_in_threadpool(
                    store.upload,
                    job.id,
                    supplied_name,
                    temporary,
                    mime=request.headers.get("content-type"),
                    declared_size=size,
                )
            except HTTPException:
                raise
            except ArtifactError as exc:
                _artifact_error(exc)
            except ValueError as exc:
                raise HTTPException(400, "Nome ou MIME de artefacto inválido.") from exc
            except OSError as exc:
                raise HTTPException(
                    500, "Não foi possível receber o artefacto."
                ) from exc

        return _artifact_projection(artifact, job)

    @app.get("/artifacts/{artifact_id}/download", dependencies=[Depends(auth)])
    def download_artifact(artifact_id: str) -> StreamingResponse:
        try:
            artifact = store.get(artifact_id)
            get_job(artifact.job_id)
            # Opening verifies the complete blob before response headers are
            # committed and records the download in the audit hash chain.
            stream = store.open(artifact_id)
        except ArtifactError as exc:
            _artifact_error(exc)

        def chunks() -> Iterator[bytes]:
            with stream:
                while chunk := stream.read(store.chunk_size):
                    yield chunk

        safe_name = sanitize_filename(artifact.name)
        return StreamingResponse(
            chunks(),
            media_type=artifact.mime,
            headers={
                "Content-Length": str(artifact.size),
                "Content-Disposition": f'attachment; filename="{safe_name}"',
                "X-Artifact-SHA256": artifact.sha256,
            },
        )

    return app


create_web_app = create_app

__all__ = [
    "CONTENT_SECURITY_POLICY",
    "SECURITY_HEADERS",
    "create_app",
    "create_web_app",
]

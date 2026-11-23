"""Fila local de jobs duráveis, com worker síncrono e opt-in."""

# ruff: noqa: B008 -- Option/Argument são metadados declarativos do Typer.
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import typer

from ..core.job_runner import JobRunner
from ..core.jobs import (
    AuditEvent,
    InvalidTransitionError,
    JobError,
    JobNotFoundError,
    JobStatus,
    JobStore,
    QuotaExceededError,
)
from ..core.models import RunRequest

jobs_app = typer.Typer(
    help="Submete jobs persistentes e processa a fila apenas com jobs work.",
    no_args_is_help=True,
    rich_markup_mode=None,
)


class JobAuditIntegrityError(JobError):
    """A cadeia de auditoria persistente não é válida."""


def _emit(value: Any, json_output: bool) -> None:
    if json_output:
        typer.echo(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False))
        return
    if isinstance(value, list):
        if not value:
            typer.echo("Sem resultados.")
        for item in value:
            if isinstance(item, dict):
                typer.echo(
                    "  ".join(
                        f"{key}={item[key]}"
                        for key in (
                            "id",
                            "job_id",
                            "status",
                            "profile",
                            "action",
                            "created_at",
                        )
                        if key in item
                    )
                )
            else:
                typer.echo(str(item))
    elif isinstance(value, dict):
        for key, item in value.items():
            typer.echo(f"{key}: {item}")
    else:
        typer.echo(str(value))


def _fail(
    exc: Exception | str,
    *,
    code: int,
    json_output: bool,
    error_type: str | None = None,
) -> None:
    if json_output:
        typer.echo(
            json.dumps(
                {
                    "error": {
                        "type": error_type
                        or (
                            type(exc).__name__
                            if isinstance(exc, Exception)
                            else "CLIError"
                        ),
                        "message": str(exc),
                        "exit_code": code,
                    }
                },
                ensure_ascii=False,
            ),
            err=True,
        )
    else:
        typer.secho(f"Erro: {exc}", fg=typer.colors.RED, err=True)
    raise typer.Exit(code=code)


def _store() -> JobStore:
    from ..core.config import data_dir

    return JobStore(data_dir() / "jobs.db")


def _event_dict(event: AuditEvent) -> dict[str, Any]:
    return event.to_dict()


def _read_request_text(source: str) -> str:
    if source.startswith("@"):
        path = Path(source[1:]).expanduser()
    elif source.lstrip().startswith(("{", "[")):
        return source
    else:
        path = Path(source).expanduser()
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ValueError(f"Não consegui ler o pedido '{path}': {exc}") from exc


def _request_data(source: str | None) -> dict[str, Any]:
    if source is None:
        raise ValueError("Pedido RunRequest em JSON obrigatório")
    try:
        value = json.loads(_read_request_text(source))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Pedido RunRequest JSON inválido: {exc}") from exc
    if not isinstance(value, dict):
        raise TypeError("Pedido RunRequest tem de ser um objeto JSON")
    return value


def _build_request(
    *,
    source: str | None,
    binary: str | None,
    args: list[str] | None,
    profile: str | None,
    timeout: int | None,
    memory: int | None,
    network: str | None,
    entrypoint: str | None,
    interpreter: str | None,
    inputs: list[str] | None,
    writable: list[str] | None,
    keep: bool,
    light: bool,
    warm_pool: bool,
) -> RunRequest:
    # Um objeto JSON no primeiro argumento é aceite como conveniência para
    # automação, mas --request deixa a intenção explícita e suporta ficheiros.
    inline = (
        binary
        if source is None and binary and binary.lstrip().startswith("{")
        else None
    )
    selected_source = source or inline
    if selected_source is not None:
        if (source is not None and binary is not None) or args:
            raise ValueError("Pedido JSON não pode ser combinado com binary/args")
        data = _request_data(selected_source)
    else:
        if binary is None:
            raise ValueError("Indica BINARY ou --request com um RunRequest JSON")
        data = {"binary": binary, "args": args or []}
    overrides = {
        "profile": profile,
        "timeout_s": timeout,
        "memory_mb": memory,
        "network": network,
        "entrypoint": entrypoint,
        "interpreter": interpreter,
    }
    data.update({key: value for key, value in overrides.items() if value is not None})
    if inputs:
        data["input_files"] = inputs
    if writable:
        data["fs_writable_paths"] = writable
    for key, value in (("keep", keep), ("light", light), ("warm_pool", warm_pool)):
        if value:
            data[key] = value
    return RunRequest(**data)


def _job_not_found(job_id: str, exc: JobNotFoundError, json_output: bool) -> None:
    _fail(
        f"Job '{job_id}' não encontrado",
        code=2,
        json_output=json_output,
        error_type=type(exc).__name__,
    )


@jobs_app.command("submit")
def submit(
    binary: str | None = typer.Argument(
        None, help="Programa ou objeto RunRequest JSON."
    ),
    args: list[str] | None = typer.Argument(
        None, help="Argumentos do programa (após --)."
    ),
    request_json: str | None = typer.Option(
        None,
        "--request",
        "--request-json",
        help="RunRequest JSON inline, caminho ou @caminho.",
    ),
    profile: str | None = typer.Option(None, "--profile", "-p"),
    timeout: int | None = typer.Option(None, "--timeout", "-t", min=1, max=3600),
    memory: int | None = typer.Option(None, "--memory", "-m", min=16),
    network: str | None = typer.Option(None, "--network", "-n"),
    entrypoint: str | None = typer.Option(None, "--entrypoint"),
    interpreter: str | None = typer.Option(None, "--interpreter"),
    inputs: list[str] | None = typer.Option(None, "--input"),
    writable: list[str] | None = typer.Option(None, "--writable"),
    keep: bool = typer.Option(False, "--keep"),
    light: bool = typer.Option(False, "--light"),
    warm_pool: bool = typer.Option(False, "--warm-pool"),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Persiste um job QUEUED sem arrancar threads nem executar o programa."""
    runner: JobRunner | None = None
    try:
        request = _build_request(
            source=request_json,
            binary=binary,
            args=args,
            profile=profile,
            timeout=timeout,
            memory=memory,
            network=network,
            entrypoint=entrypoint,
            interpreter=interpreter,
            inputs=inputs,
            writable=writable,
            keep=keep,
            light=light,
            warm_pool=warm_pool,
        )
        runner = JobRunner(_store(), autostart=False, recover=False)
        job = runner.submit(request, profile=profile)
    except QuotaExceededError as exc:
        _fail(exc, code=5, json_output=json_output)
    except (JobError, TypeError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    finally:
        if runner is not None:
            runner.close()
    _emit(job.to_dict(), json_output)


@jobs_app.command("list")
def list_jobs(
    status: str | None = typer.Option(
        None, "--status", help="queued | running | succeeded | failed | cancelled."
    ),
    profile: str | None = typer.Option(None, "--profile", "-p"),
    limit: int | None = typer.Option(None, "--limit", "-n", min=1),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Lista snapshots duráveis, do mais recente para o mais antigo."""
    try:
        selected = JobStatus(status) if status is not None else None
        jobs = [
            job.to_dict()
            for job in _store().list(status=selected, profile=profile, limit=limit)
        ]
    except (JobError, TypeError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    _emit(jobs, json_output)


@jobs_app.command("show")
def show(
    job_id: str = typer.Argument(..., help="ID do job."),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Mostra pedido, estado, razão e relatório persistido de um job."""
    try:
        job = _store().get(job_id)
    except JobNotFoundError as exc:
        _job_not_found(job_id, exc, json_output)
    except (JobError, TypeError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    _emit(job.to_dict(), json_output)


@jobs_app.command("cancel")
def cancel(
    job_id: str = typer.Argument(..., help="ID do job."),
    reason: str = typer.Option(
        "cancelled through CLI", "--reason", help="Razão auditada."
    ),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Cancela persistentemente um job queued/running; não inventa cancelamento remoto."""
    try:
        job = _store().cancel(job_id, reason=reason)
    except JobNotFoundError as exc:
        _job_not_found(job_id, exc, json_output)
    except InvalidTransitionError as exc:
        _fail(exc, code=2, json_output=json_output)
    except (JobError, TypeError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    _emit(job.to_dict(), json_output)


@jobs_app.command("events")
def events(
    job_id: str = typer.Argument(..., help="ID do job."),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Lista os eventos auditados de um job, do mais antigo ao mais recente."""
    try:
        store = _store()
        store.get(job_id)
        result = [_event_dict(event) for event in store.audit(job_id)]
    except JobNotFoundError as exc:
        _job_not_found(job_id, exc, json_output)
    except (JobError, TypeError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    _emit(result, json_output)


@jobs_app.command("audit")
def audit(
    job_id: str | None = typer.Argument(None, help="Filtrar por ID de job."),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Verifica toda a cadeia hash e lista eventos globais ou de um job."""
    try:
        store = _store()
        if job_id is not None:
            store.get(job_id)
        if not store.verify_audit():
            raise JobAuditIntegrityError("Cadeia de auditoria de jobs adulterada")
        result = [_event_dict(event) for event in store.audit(job_id)]
    except JobNotFoundError as exc:
        _job_not_found(job_id or "", exc, json_output)
    except JobAuditIntegrityError as exc:
        _fail(exc, code=4, json_output=json_output)
    except (JobError, TypeError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    _emit(result, json_output)


@jobs_app.command("work")
def work(
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Drena a fila neste processo e termina logo que não há job reclamável."""
    runner: JobRunner | None = None
    processed: list[dict[str, Any]] = []
    try:
        runner = JobRunner(_store(), autostart=False)
        while True:
            # JobRunner ainda não expõe run-once público. Usar o mesmo claim e
            # execute evita duplicar a máquina de estados e não cria threads:
            # submit continua inerte e work termina deterministicamente em idle.
            claimed = runner._claim_next()
            if claimed is None:
                break
            job, _event = claimed
            runner._execute(job, _event)
            processed.append(runner.get(job.id).to_dict())
    except QuotaExceededError as exc:
        _fail(exc, code=5, json_output=json_output)
    except (JobError, TypeError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    finally:
        if runner is not None:
            runner.close()
    _emit({"processed": len(processed), "jobs": processed}, json_output)

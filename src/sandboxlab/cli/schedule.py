"""Comandos para tarefas RRULE persistentes e entrega explícita."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from typing import Any

import typer

from ..core.scheduler import (
    ScheduledOccurrence,
    ScheduledTask,
    ScheduleError,
    ScheduleNotFoundError,
    Scheduler,
)
from ..core.scheduler_service import (
    DeliveryRecord,
    SchedulerService,
    SubagentRegistryAdapter,
)
from ..core.subagents import SubagentError, SubagentRegistry

schedule_app = typer.Typer(
    help="Cria tarefas RRULE e entrega ocorrências só a handlers explícitos.",
    no_args_is_help=True,
    rich_markup_mode=None,
)


def _emit(value: Any, json_output: bool) -> None:
    if json_output:
        typer.echo(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False))
        return
    if isinstance(value, list):
        if not value:
            typer.echo("Sem resultados.")
        for item in value:
            if isinstance(item, dict) and "task" in item:
                task = item["task"]
                occurrence = item["occurrence"]
                typer.echo(
                    f"{task['id']}  {occurrence['scheduledAtLocal']}  {task['title']}"
                )
            elif isinstance(item, dict):
                typer.echo(
                    "  ".join(
                        f"{key}={item[key]}"
                        for key in (
                            "id",
                            "task_id",
                            "status",
                            "title",
                            "scheduledAtLocal",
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


def _data_path(name: str):
    from ..core.config import data_dir

    return data_dir() / name


def _scheduler() -> Scheduler:
    return Scheduler(_data_path("schedule.db"))


def _registry() -> SubagentRegistry:
    # O estado explícito permite que agents create e schedule run-once sejam
    # invocações independentes sem perder o destinatário registado.
    agents_dir = _data_path("agents")
    return SubagentRegistry(agents_dir, state_path=agents_dir / "registry.json")


def _service(*, scheduler: Scheduler | None = None, agent: str | None = None):
    handlers = {}
    if agent is not None:
        if not agent.strip():
            raise ValueError("--agent não pode ser vazio")
        registry = _registry()
        registry.get(agent)  # valida o destinatário antes de registar tentativas
        # Sem worker factory, o adaptador representa entrega a um agente já
        # existente na sessão atual. Não finge criar sessões new/new_once.
        handlers["this_session"] = SubagentRegistryAdapter(registry, agent=agent)
    return SchedulerService(scheduler or _scheduler(), handlers=handlers)


def _parse_now(value: str | None) -> datetime | None:
    if value is None:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError as exc:
        raise ScheduleError(f"--now tem de ser uma data ISO 8601: {value!r}") from exc


def _delivery_dict(record: DeliveryRecord) -> dict[str, Any]:
    return {
        "idempotency_key": record.idempotency_key,
        "task_id": record.task_id,
        "scheduled_at": record.scheduled_at,
        "target": record.target,
        "status": record.status.value,
        "attempts": record.attempts,
        "next_attempt_at": record.next_attempt_at,
        "last_error": record.last_error,
        "created_at": record.created_at,
        "updated_at": record.updated_at,
        "acknowledged_at": record.acknowledged_at,
    }


def _occurrence_dict(occurrence: ScheduledOccurrence) -> dict[str, Any]:
    return occurrence.to_dict()


def _task_dict(task: ScheduledTask) -> dict[str, Any]:
    return task.to_dict()


@schedule_app.command("create")
def create(
    title: str | None = typer.Argument(None, help="Título da tarefa."),
    prompt: str | None = typer.Argument(None, help="Prompt a entregar."),
    rrule: str = typer.Option(
        ..., "--rrule", "-r", help="DTSTART e RRULE separados por uma nova linha."
    ),
    target: str = typer.Option(
        "this_session", "--target", help="this_session | new_once | new."
    ),
    title_option: str | None = typer.Option(
        None, "--title", help="Título (alternativa)."
    ),
    prompt_option: str | None = typer.Option(
        None, "--prompt", "-p", help="Prompt (alternativa ao argumento)."
    ),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Persiste uma tarefa sem iniciar qualquer worker ou entrega."""
    try:
        if title_option is not None:
            if title is not None:
                raise ScheduleError(
                    "Indica o título como argumento ou --title, não ambos"
                )
            title = title_option
        if prompt_option is not None:
            if prompt is not None:
                raise ScheduleError(
                    "Indica o prompt como argumento ou --prompt, não ambos"
                )
            prompt = prompt_option
        if title is None or prompt is None:
            raise ScheduleError("Título e prompt são obrigatórios")
        task = _scheduler().create(
            title, prompt, rrule.replace(chr(92) + "n", chr(10)), target=target
        )
    except (ScheduleError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    _emit(_task_dict(task), json_output)


@schedule_app.command("list")
def list_tasks(
    active: bool = typer.Option(
        False, "--active", help="Mostrar apenas tarefas ativas."
    ),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Lista tarefas persistidas, incluindo pausadas e terminadas por omissão."""
    try:
        tasks = [_task_dict(task) for task in _scheduler().list(active_only=active)]
    except (ScheduleError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    _emit(tasks, json_output)


@schedule_app.command("pause")
def pause(
    task_id: str = typer.Argument(..., help="ID da tarefa."),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Pausa uma tarefa sem apagar a ocorrência pendente."""
    try:
        task = _scheduler().pause(task_id)
    except ScheduleNotFoundError as exc:
        _fail(
            f"Tarefa '{task_id}' não encontrada",
            code=2,
            json_output=json_output,
            error_type=type(exc).__name__,
        )
    except (ScheduleError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    _emit(_task_dict(task), json_output)


@schedule_app.command("resume")
def resume(
    task_id: str = typer.Argument(..., help="ID da tarefa."),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Retoma uma tarefa pausada; uma regra esgotada fica terminada."""
    try:
        task = _scheduler().resume(task_id)
    except ScheduleNotFoundError as exc:
        _fail(
            f"Tarefa '{task_id}' não encontrada",
            code=2,
            json_output=json_output,
            error_type=type(exc).__name__,
        )
    except (ScheduleError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    _emit(_task_dict(task), json_output)


@schedule_app.command("delete")
def delete(
    task_id: str = typer.Argument(..., help="ID da tarefa."),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Elimina uma tarefa; o histórico de entregas permanece auditável."""
    try:
        _scheduler().delete(task_id)
    except ScheduleNotFoundError as exc:
        _fail(
            f"Tarefa '{task_id}' não encontrada",
            code=2,
            json_output=json_output,
            error_type=type(exc).__name__,
        )
    except (ScheduleError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    _emit({"id": task_id, "deleted": True}, json_output)


@schedule_app.command("poll")
def poll(
    now: str | None = typer.Option(
        None, "--now", help="Instante ISO 8601 (para automação/testes)."
    ),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Mostra ocorrências devidas sem executar handlers nem fazer acknowledge."""
    try:
        occurrences = [
            _occurrence_dict(item) for item in _scheduler().poll(now=_parse_now(now))
        ]
    except (ScheduleError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    _emit(occurrences, json_output)


@schedule_app.command("run-once")
def run_once(
    agent: str | None = typer.Option(
        None,
        "--agent",
        help="Destinatário registado; sem esta opção nenhum handler executa.",
    ),
    now: str | None = typer.Option(None, "--now", help="Instante ISO 8601."),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Executa uma passagem síncrona; sem --agent não executa nem reconhece."""
    try:
        records = [
            _delivery_dict(record)
            for record in _service(agent=agent).run_once(now=_parse_now(now))
        ]
    except (ScheduleError, SubagentError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    _emit(records, json_output)

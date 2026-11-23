"""Subagent registry and explicitly configured LLM workers."""

from __future__ import annotations

import json
import time

import typer

from ..core.config import data_dir
from ..core.llm_worker import LLMError, LLMWorker
from ..core.subagents import SubagentError, SubagentNotFoundError, SubagentRegistry

agents_app = typer.Typer(
    help="Registo de subagentes e workers LLM explícitos.", rich_markup_mode=None
)


def _fail(exc: Exception) -> None:
    typer.secho(f"Erro: {exc}", fg=typer.colors.RED, err=True)
    raise typer.Exit(code=4)


def _registry() -> SubagentRegistry:
    return SubagentRegistry(
        data_dir() / "agents", state_path=data_dir() / "agents/registry.json"
    )


def _safe_result(value):
    if isinstance(value, BaseException):
        return {"error": str(value), "type": type(value).__name__}
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    try:
        json.dumps(value, allow_nan=False)
        return value
    except (TypeError, ValueError):
        return {"repr": repr(value)[:2000]}


def _row(row) -> dict:
    return {
        "name": row.name,
        "description": row.description,
        "parent": row.parent,
        "status": row.status.value,
        "created_at": row.created_at,
        "finished_at": row.finished_at,
        "cancel_requested": row.cancel_event.is_set(),
        "result": _safe_result(row.result),
    }


def _emit(value, json_output: bool) -> None:
    if json_output:
        typer.echo(json.dumps(value, ensure_ascii=False, indent=2))
    else:
        typer.echo(value)


def _raise_worker_error(row) -> None:
    if isinstance(row.result, BaseException):
        raise row.result
    if isinstance(row.result, dict) and "error" in row.result:
        error = row.result["error"]
        if isinstance(error, dict):
            raise LLMError(error.get("message", error.get("type", "worker error")))
        raise LLMError(str(error))


def _wait(registry: SubagentRegistry, name: str, timeout_s: float):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        row = registry.get(name)
        if row.status.value == "inactive":
            return row
        time.sleep(0.02)
    registry.cancel(name, recursive=True)
    raise TimeoutError(f"Subagente '{name}' excedeu o timeout")


@agents_app.command("list")
def list_agents(json_output: bool = typer.Option(False, "--json")) -> None:
    _emit([_row(row) for row in _registry().list()], json_output)


@agents_app.command("create")
def create_agent(
    name: str,
    description: str = typer.Option("Subagente local", "--description"),
    llm: bool = typer.Option(False, "--llm", help="Registar worker LLM explícito."),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    try:
        registry = _registry()
        worker = LLMWorker().as_worker() if llm else None
        row = registry.create(name, description, worker=worker)
        _emit(_row(row), json_output)
    except (SubagentError, ValueError, LLMError) as exc:
        _fail(exc)


@agents_app.command("send")
def send_message(
    name: str,
    message: str = typer.Option(..., "--message", "-m"),
    approval_id: str | None = typer.Option(None, "--approval-id"),
    timeout_s: float = typer.Option(30.0, "--timeout", min=0.1),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    try:
        registry = _registry()
        message_id = registry.send_message(name, message, approval_id=approval_id)
        row = _wait(registry, name, timeout_s)
        _raise_worker_error(row)
        _emit({"message_id": message_id, "agent": _row(row)}, json_output)
    except (SubagentError, ValueError, LLMError, TimeoutError) as exc:
        _fail(exc)


@agents_app.command("run")
def run_agent(
    name: str,
    message: str = typer.Option(..., "--message", "-m"),
    llm: bool = typer.Option(False, "--llm", help="Executar worker LLM configurado."),
    system_prompt: str | None = typer.Option(None, "--system-prompt"),
    approval_id: str | None = typer.Option(None, "--approval-id"),
    timeout_s: float = typer.Option(30.0, "--timeout", min=0.1),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    try:
        registry = _registry()
        try:
            existing = registry.get(name)
        except SubagentNotFoundError:
            existing = None
        if existing is None:
            worker = (
                LLMWorker().as_worker(
                    approval_id=approval_id, system_prompt=system_prompt
                )
                if llm
                else None
            )
            registry.create(name, "Subagente local", worker=worker)
        elif llm:
            raise ValueError(
                "O agente já existe; cria outro para registar um worker LLM"
            )
        message_id = registry.send_message(name, message, approval_id=approval_id)
        row = _wait(registry, name, timeout_s)
        _raise_worker_error(row)
        _emit({"message_id": message_id, "agent": _row(row)}, json_output)
    except (SubagentError, ValueError, LLMError, TimeoutError) as exc:
        _fail(exc)


@agents_app.command("messages")
def messages(name: str, json_output: bool = typer.Option(False, "--json")) -> None:
    try:
        _emit(
            [
                {
                    "id": item.id,
                    "sender": item.sender,
                    "recipient": item.recipient,
                    "content": item.content,
                    "created_at": item.created_at,
                    "delivered": item.delivered,
                }
                for item in _registry().messages(name)
            ],
            json_output,
        )
    except SubagentError as exc:
        _fail(exc)


@agents_app.command("cancel")
def cancel_agent(name: str, json_output: bool = typer.Option(False, "--json")) -> None:
    try:
        _emit({"cancelled": _registry().cancel(name, recursive=True)}, json_output)
    except SubagentError as exc:
        _fail(exc)

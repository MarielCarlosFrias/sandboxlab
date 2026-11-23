"""Comandos locais para políticas e aprovações one-shot persistentes."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import typer

from ..policy import (
    ApprovalDeniedError,
    ApprovalIntegrityError,
    ApprovalRequest,
    AuditEvent,
    PersistentApprovalManager,
    Policy,
    PolicyConfigError,
    PolicyError,
)

policy_app = typer.Typer(
    help="Avalia políticas e gere aprovações explícitas de utilização única.",
    no_args_is_help=True,
    rich_markup_mode=None,
)


def _emit(value: Any, json_output: bool) -> None:
    """Emit JSON puro ou uma projecção legível sem registos adicionais."""
    if json_output:
        typer.echo(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False))
        return
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                typer.echo(
                    "  ".join(f"{key}={item[key]}" for key in item if key != "details")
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
    """Apresenta um erro tipado e termina sem expor um traceback ao utilizador."""
    message = str(exc)
    if json_output:
        payload = {
            "error": {
                "type": error_type
                or (type(exc).__name__ if isinstance(exc, Exception) else "CLIError"),
                "message": message,
                "exit_code": code,
            }
        }
        typer.echo(json.dumps(payload, ensure_ascii=False), err=True)
    else:
        typer.secho(f"Erro: {message}", fg=typer.colors.RED, err=True)
    raise typer.Exit(code=code)


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise PolicyConfigError(f"Não consegui ler a política '{path}': {exc}") from exc


def _load_policy(source: str | None) -> Policy:
    """Load an explicit inline/file JSON policy; omission is default-DENY."""
    if source is None:
        return Policy()
    base_path: Path | None = None
    if source.startswith("@"):
        path = Path(source[1:]).expanduser()
        raw = _read_text(path)
        base_path = path.resolve().parent
    elif source.lstrip().startswith(("{", "[")):
        raw = source
    else:
        path = Path(source).expanduser()
        raw = _read_text(path)
        base_path = path.resolve().parent
    return Policy.from_json(raw, base_path=base_path)


def _manager(policy_source: str | None) -> PersistentApprovalManager:
    # A importação em call-time permite redireccionar data_dir nos testes e em
    # embeddings sem voltar a importar este módulo.
    from ..core.config import data_dir

    return PersistentApprovalManager(
        _load_policy(policy_source), persistence_path=data_dir() / "approvals.db"
    )


def _request_dict(request: ApprovalRequest) -> dict[str, Any]:
    return {
        "id": request.id,
        "action": request.action.value,
        "path": request.path,
        "host": request.host,
        "port": request.port,
        "created_at": request.created_at,
        "expires_at": request.expires_at,
        "status": request.status.value,
    }


def _audit_dict(event: AuditEvent) -> dict[str, Any]:
    return {
        "sequence": event.sequence,
        "timestamp": event.timestamp,
        "event": event.event,
        "request_id": event.request_id,
        "action": event.action,
        "path": event.path,
        "host": event.host,
        "port": event.port,
        "reason": event.reason,
        "previous_hash": event.previous_hash,
        "hash": event.hash,
    }


def _scope(path: str | None, host: str | None, port: int | None) -> dict[str, Any]:
    return {"path": path, "host": host, "port": port}


@policy_app.command("evaluate")
def evaluate(
    action: str = typer.Argument(..., help="Ação a avaliar, por exemplo read."),
    path: str | None = typer.Option(None, "--path", help="Caminho no scope."),
    host: str | None = typer.Option(None, "--host", help="Host no scope."),
    port: int | None = typer.Option(None, "--port", min=1, max=65535),
    policy: str | None = typer.Option(
        None,
        "--policy",
        "--policy-json",
        help="Ficheiro Policy JSON, @ficheiro ou objeto JSON; omissão = deny.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Avalia uma ação sem criar nem aprovar um pedido implicitamente."""
    try:
        decision = _load_policy(policy).evaluate(action, **_scope(path, host, port))
    except (PolicyError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    _emit({"decision": decision.value}, json_output)


@policy_app.command("request")
def request(
    action: str = typer.Argument(..., help="Ação para a qual pedir aprovação."),
    path: str | None = typer.Option(None, "--path"),
    host: str | None = typer.Option(None, "--host"),
    port: int | None = typer.Option(None, "--port", min=1, max=65535),
    ttl_s: float | None = typer.Option(
        None, "--ttl-s", "--ttl", min=0.001, max=3600, help="Validade em segundos."
    ),
    policy: str | None = typer.Option(
        None, "--policy", "--policy-json", help="Policy JSON; omissão = deny."
    ),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Cria um pedido PENDING; este comando nunca o aprova."""
    try:
        approval = _manager(policy).request(
            action, ttl_s=ttl_s, **_scope(path, host, port)
        )
    except ApprovalDeniedError as exc:
        _fail(exc, code=2, json_output=json_output)
    except (PolicyError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    _emit(_request_dict(approval), json_output)


@policy_app.command("approve")
def approve(
    request_id: str = typer.Argument(..., help="ID do pedido PENDING."),
    policy: str | None = typer.Option(
        None, "--policy", "--policy-json", help="Policy JSON; omissão = deny."
    ),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Aprova explicitamente um pedido pendente, sem o consumir."""
    try:
        manager = _manager(policy)
        approved = manager.approve(request_id)
        if not approved:
            _fail(
                "Pedido inexistente, expirado, consumido ou já aprovado.",
                code=2,
                json_output=json_output,
                error_type="ApprovalStateError",
            )
        current = manager.get(request_id)
        if current is None:  # defesa contra remoção externa entre as duas leituras
            _fail(
                f"Pedido '{request_id}' não encontrado.",
                code=4,
                json_output=json_output,
                error_type="ApprovalNotFoundError",
            )
    except ApprovalIntegrityError as exc:
        _fail(exc, code=4, json_output=json_output)
    except (PolicyError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    _emit(
        {"id": request_id, "approved": True, "status": current.status.value},
        json_output,
    )


@policy_app.command("consume")
def consume(
    request_id: str = typer.Argument(..., help="ID do pedido APPROVED."),
    action: str | None = typer.Argument(None, help="Ação esperada (opcional)."),
    path: str | None = typer.Option(None, "--path", help="Caminho exato esperado."),
    host: str | None = typer.Option(None, "--host", help="Host exato esperado."),
    port: int | None = typer.Option(None, "--port", min=1, max=65535),
    policy: str | None = typer.Option(
        None, "--policy", "--policy-json", help="Policy JSON; omissão = deny."
    ),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Consome atomicamente uma aprovação; uma segunda utilização falha."""
    try:
        consumed = _manager(policy).consume(
            request_id, action, **_scope(path, host, port)
        )
    except ApprovalIntegrityError as exc:
        _fail(exc, code=4, json_output=json_output)
    except (PolicyError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    if not consumed:
        _fail(
            "Pedido inexistente, não aprovado, expirado, consumido ou fora do scope.",
            code=2,
            json_output=json_output,
            error_type="ApprovalStateError",
        )
    _emit({"id": request_id, "consumed": True, "status": "consumed"}, json_output)


@policy_app.command("show")
def show(
    request_id: str = typer.Argument(..., help="ID do pedido de aprovação."),
    policy: str | None = typer.Option(
        None, "--policy", "--policy-json", help="Policy JSON; omissão = deny."
    ),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Mostra o estado persistente atual de um pedido."""
    try:
        approval = _manager(policy).get(request_id)
    except ApprovalIntegrityError as exc:
        _fail(exc, code=4, json_output=json_output)
    except (PolicyError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    if approval is None:
        _fail(
            f"Pedido '{request_id}' não encontrado.",
            code=2,
            json_output=json_output,
            error_type="ApprovalNotFoundError",
        )
    _emit(_request_dict(approval), json_output)


@policy_app.command("audit")
def audit(
    policy: str | None = typer.Option(
        None, "--policy", "--policy-json", help="Policy JSON; omissão = deny."
    ),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Lista a cadeia de auditoria e recusa uma cadeia adulterada."""
    try:
        manager = _manager(policy)
        if not manager.verify_audit():
            raise ApprovalIntegrityError("Auditoria de aprovações adulterada")
        events = [_audit_dict(event) for event in manager.audit_log]
    except ApprovalIntegrityError as exc:
        _fail(exc, code=4, json_output=json_output)
    except (PolicyError, ValueError) as exc:
        _fail(exc, code=2, json_output=json_output)
    except (OSError, sqlite3.Error) as exc:
        _fail(exc, code=4, json_output=json_output)
    _emit(events, json_output)

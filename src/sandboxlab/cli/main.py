"""SandboxLab CLI (spec section 12). All user-visible text in pt-PT.

With --json, stdout carries ONLY JSON; logs go to stderr.
Imports of heavy modules are lazy so `--help` starts fast (<200 ms).
"""

# ruff: noqa: B008 -- Option/Argument são metadados declarativos do Typer.
from __future__ import annotations

import json

import typer

app = typer.Typer(
    name="sandboxlab",
    help="Executa programas num sandbox isolado e descartável, com relatório.",
    no_args_is_help=True,
    rich_markup_mode=None,
)
profiles_app = typer.Typer(
    help="Gestão de perfis de isolamento.", rich_markup_mode=None
)
runs_app = typer.Typer(help="Histórico de execuções.", rich_markup_mode=None)
app.add_typer(profiles_app, name="profiles")
app.add_typer(runs_app, name="runs")
from .benchmark import benchmark as _benchmark
from .vm import vm_app as _vm_app
from .wsl import wsl_app as _wsl_app

app.command("benchmark")(_benchmark)
app.add_typer(_vm_app, name="vm")
app.add_typer(_wsl_app, name="wsl")


@app.callback(invoke_without_command=True)
def _main(
    version: bool = typer.Option(False, "--version", help="Mostrar a versão e sair."),
) -> None:
    """Opções globais da aplicação."""
    if version:
        from .. import __version__

        typer.echo(f"sandboxlab {__version__}")
        raise typer.Exit()


def _fail(exc) -> None:
    """Print an error (stderr) and exit with the SandboxLab exit code."""
    typer.secho(f"Erro: {exc.message}", fg=typer.colors.RED, err=True)
    raise typer.Exit(code=exc.exit_code)


from .agents import agents_app as _agents_app
from .analysis import analyze_file as _analyze_file
from .analysis import runs_compare as _runs_compare
from .analysis import runs_verify as _runs_verify
from .jobs import jobs_app as _jobs_app
from .onboarding import doctor as _doctor
from .onboarding import guide as _guide
from .policy import policy_app as _policy_app
from .schedule import schedule_app as _schedule_app

app.command("doctor")(_doctor)
app.command("guide")(_guide)
app.add_typer(_agents_app, name="agents")
app.add_typer(_jobs_app, name="jobs")
app.add_typer(_policy_app, name="policy")
app.add_typer(_schedule_app, name="schedule")
runs_app.command("compare")(_runs_compare)
runs_app.command("verify")(_runs_verify)
app.command("analyze")(_analyze_file)


@app.command()
def run(
    binary: str = typer.Argument(..., help="Programa a executar no sandbox."),
    args: list[str] | None = typer.Argument(
        None, help="Argumentos para o programa (após --)."
    ),
    profile: str | None = typer.Option(
        None,
        "--profile",
        "-p",
        help="Perfil de isolamento (por omissão: settings.default_profile).",
    ),
    timeout: int | None = typer.Option(
        None, "--timeout", "-t", help="Timeout em segundos."
    ),
    memory: int | None = typer.Option(
        None, "--memory", "-m", help="Limite de memória em MB."
    ),
    cpu: int | None = typer.Option(
        None, "--cpu", help="Percentagem de CPU (1–100). Por omissão, adaptativa."
    ),
    max_processes: int | None = typer.Option(
        None,
        "--max-processes",
        help="Número máximo de processos. Por omissão, o valor do perfil.",
    ),
    network: str | None = typer.Option(
        None,
        "--network",
        "-n",
        help="Modo de rede: none | loopback | proxy-log | allow.",
    ),
    keep: bool = typer.Option(False, "--keep", help="Manter pasta temporária no fim."),
    detail: str = typer.Option("normal", "--detail", help="brief | normal | full."),
    fields: list[str] | None = typer.Option(
        None, "--field", help="Devolver apenas estes campos do relatório."
    ),
    allow_weak_isolation: bool = typer.Option(
        False,
        "--allow-weak-isolation",
        help="Permitir isolamento fraco (nível 4). Perigoso.",
    ),
    interpreter: str | None = typer.Option(
        None,
        "--interpreter",
        help="Forçar interpretador (ex.: python3, sh, /usr/bin/perl).",
    ),
    light: bool = typer.Option(
        False, "--light", help="Modo leve: sem monitores pesados."
    ),
    writable: list[str] | None = typer.Option(
        None, "--writable", help="Diretório do host gravável (repetível)."
    ),
    inputs: list[str] | None = typer.Option(
        None, "--input", help="Ficheiro de entrada para o programa (repetível)."
    ),
    entrypoint: str = typer.Option(
        "", "--entrypoint", help="Ficheiro a executar dentro de uma pasta (bundle)."
    ),
    monitor: bool = typer.Option(
        False,
        "--monitor",
        help="Observar syscalls e os ficheiros que o programa usa (strace).",
    ),
    share_display: bool = typer.Option(
        False,
        "--share-display",
        help="Partilhar a sessão gráfica (ENFRAQUECE O ISOLAMENTO).",
    ),
    share_audio: bool = typer.Option(
        False,
        "--share-audio",
        help="Partilhar o dispositivo de som (ENFRAQUECE O ISOLAMENTO).",
    ),
    set_values: list[str] | None = typer.Option(
        None,
        "--set",
        metavar="CHAVE=VALOR",
        help="Apertar um teto só nesta execução (ex.: --set "
        "max_timeout_s=120). Nunca aumenta o valor persistido. Repetível.",
    ),
    warm_pool: bool = typer.Option(
        False,
        "--warm-pool",
        help="Reutilizar microVMs quentes apenas no processo atual (boot inicial continua necessário).",
    ),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Executa um programa dentro do sandbox."""
    from pathlib import Path

    from ..core.engine import run as core_run
    from ..core.errors import InvalidRequestError, SandboxLabError
    from ..core.models import NetworkMode, RunRequest

    try:
        net = NetworkMode(network) if network else None
    except ValueError:
        _fail(
            InvalidRequestError(
                "Modo de rede inválido. Use: none, loopback, proxy-log ou allow."
            )
        )
    if detail not in ("brief", "normal", "full"):
        _fail(InvalidRequestError("detail tem de ser brief, normal ou full."))
    if cpu is not None and not 1 <= cpu <= 100:
        _fail(InvalidRequestError("CPU tem de estar entre 1 e 100 (%)."))
    if max_processes is not None and max_processes < 1:
        _fail(InvalidRequestError("Máx. processos tem de ser >= 1."))

    req_kwargs = {
        "binary": binary,
        "args": args or [],
        "profile": profile,
        "memory_mb": memory,
        "cpu_percent": cpu,
        "max_processes": max_processes,
        "network": net,
        "keep": keep,
        "detail": detail,
        "fields": fields or None,
        "allow_weak_isolation": allow_weak_isolation,
        "interpreter": interpreter,
        "light": light,
        "fs_writable_paths": [Path(p) for p in (writable or [])],
        "input_files": [Path(p) for p in (inputs or [])],
        "monitor_syscalls": monitor,
        "share_display": share_display,
        "share_audio": share_audio,
        "warm_pool": warm_pool,
    }
    if entrypoint:
        req_kwargs["entrypoint"] = entrypoint
    if timeout is not None:
        req_kwargs["timeout_s"] = timeout
    try:
        from ..core.settings import SettingsError, parse_overrides

        overrides = parse_overrides(list(set_values or []))
    except SettingsError as exc:
        _fail(InvalidRequestError(str(exc)))
        return
    # Ctrl-C asks the run to stop (the report is still written).
    import signal
    import threading

    cancel_event = threading.Event()
    previous = signal.getsignal(signal.SIGINT)

    def _on_sigint(signum, frame):
        cancel_event.set()

    try:
        signal.signal(signal.SIGINT, _on_sigint)
    except ValueError:
        previous = None  # not in the main thread
    req_kwargs["cancel_event"] = cancel_event
    try:
        req = RunRequest(**req_kwargs)
        report = core_run(req, settings_overrides=overrides)
    except SandboxLabError as exc:
        _fail(exc)
        return
    except ValueError as exc:
        _fail(InvalidRequestError(str(exc).splitlines()[-1]))
        return
    except KeyboardInterrupt:
        typer.secho("Execução cancelada.", fg=typer.colors.YELLOW, err=True)
        raise typer.Exit(code=5)
    finally:
        if previous is not None:
            try:
                signal.signal(signal.SIGINT, previous)
            except ValueError:
                pass

    if json_output:
        data = report.model_dump(mode="json")
        if fields:
            data = {k: data[k] for k in fields if k in data}
        typer.echo(json.dumps(data, ensure_ascii=False))
    else:
        _print_human(report)
    raise typer.Exit(code=report.sandboxlab_exit_code)


def _print_human(report) -> None:
    from ..report.format import format_human

    typer.echo(format_human(report))


@app.command()
def settings(
    set_values: list[str] | None = typer.Option(
        None,
        "--set",
        metavar="CHAVE=VALOR",
        help="Alterar e gravar uma definição (repetível).",
    ),
    reset: bool = typer.Option(False, "--reset", help="Repor as predefinições."),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Mostra (ou altera) as definições do SandboxLab.

    As definições vivem em <config_dir>/settings.json — o utilizador
    edita o ficheiro, um agente de IA usa este comando ou a ferramenta
    MCP.
    """
    from ..core.settings import (
        Settings,
        SettingsError,
        parse_overrides,
        settings_help,
    )

    path = Settings.path()
    try:
        current = Settings.load()
        if reset:
            current = Settings.defaults()
        if set_values:
            changes = parse_overrides(list(set_values))
            current = current.with_changes(changes)
        if reset or set_values:
            current.save()
    except SettingsError as exc:
        typer.secho(f"Definição inválida: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    if json_output:
        typer.echo(json.dumps(current.as_dict(), ensure_ascii=False, indent=2))
        return
    typer.echo(f"Definições em {path}")
    typer.echo("")
    for key, description, default in settings_help():
        value = getattr(current, key, default)
        typer.echo(f"  {key} = {value}")
        typer.echo(f"      {description}")
    typer.echo("")
    typer.echo("Altera com:  sandboxlab settings --set chave=valor")


@app.command()
def probe(
    refresh: bool = typer.Option(
        False, "--refresh", help="Ignorar a cache e re-testar."
    ),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Mostra as capacidades de isolamento desta máquina."""
    from ..probe import get_capabilities

    caps = get_capabilities(refresh=refresh)
    if json_output:
        data = caps.model_dump(mode="json")
        data["isolation_level"] = caps.isolation_level()
        typer.echo(json.dumps(data, ensure_ascii=False))
        return
    level = caps.isolation_level()
    typer.echo("Capacidades desta máquina:")
    for key, value in caps.model_dump().items():
        mark = "sim" if value is True else ("não" if value is False else value)
        typer.echo(f"  {key}: {mark}")
    typer.echo(
        f"\nMelhor nível de isolamento disponível: "
        f"{level if level is not None else 'nenhum'}"
    )


@profiles_app.command("list")
def profiles_list(
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Lista os perfis de isolamento disponíveis."""
    from ..core.errors import SandboxLabError
    from ..profiles.loader import load_profiles

    try:
        profiles = load_profiles()
    except SandboxLabError as exc:
        _fail(exc)
        return
    if json_output:
        typer.echo(
            json.dumps(
                {n: p.model_dump(mode="json") for n, p in profiles.items()},
                ensure_ascii=False,
                indent=2,
            )
        )
        return
    for name, p in sorted(profiles.items()):
        origem = "builtin" if p.builtin else "personalizado"
        typer.echo(
            f"{name:14s} nível>={p.min_isolation_level}  "
            f"rede={p.network.value:9s} timeout={p.timeout_s:4d}s  "
            f"({origem}) {p.description}"
        )


@runs_app.command("list")
def runs_list(
    limit: int = typer.Option(20, "--limit", "-n"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Lista execuções anteriores."""
    from ..core.errors import SandboxLabError
    from ..report.store import list_runs

    try:
        runs = list_runs(limit)
    except SandboxLabError as exc:
        _fail(exc)
        return
    if json_output:
        typer.echo(json.dumps(runs, ensure_ascii=False))
        return
    if not runs:
        typer.echo("Ainda não há execuções registadas.")
        return
    for r in runs:
        risk = r.get("risk", "?")
        typer.echo(
            f"{r['run_id']}  {r['started_at'][:19]}  "
            f"{r['binary']:30s} perfil={r['profile']:10s} "
            f"exit={r['exit_code']} risco={risk}"
        )


@runs_app.command("show")
def runs_show(
    run_id: str = typer.Argument(...),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Mostra o relatório completo de uma execução."""
    from ..core.errors import SandboxLabError
    from ..report.store import load_report

    try:
        report = load_report(run_id)
    except SandboxLabError as exc:
        _fail(exc)
        return
    if json_output:
        typer.echo(report.model_dump_json())
    else:
        _print_human(report)


@app.command("mcp")
def mcp() -> None:
    """Arranca o servidor MCP (stdio) para agentes de IA."""
    from ..mcp_server.server import main as server_main

    server_main()


@app.command()
def api(
    port: int = typer.Option(8765, "--port", help="Porto local (127.0.0.1)."),
) -> None:
    """Arranca a API REST local (127.0.0.1, com token)."""
    try:
        import uvicorn
    except ImportError:
        raise SystemExit(
            "Falta o FastAPI/uvicorn. Instala com: pip install 'sandboxlab[api]'"
        )
    from ..api.app import create_app
    from ..core.config import data_dir

    typer.secho(
        f"A escutar em http://127.0.0.1:{port} — token guardado em "
        f"{data_dir() / 'api_token'}",
        fg=typer.colors.CYAN,
    )
    uvicorn.run(create_app(), host="127.0.0.1", port=port, log_level="warning")


@app.command()
def gui() -> None:
    """Abre a interface gráfica (PySide6)."""
    from ..gui import launch

    raise typer.Exit(code=launch())


if __name__ == "__main__":
    app()

"""Post-execution comparison and quality gates for CI and agents."""

from __future__ import annotations

import json

import typer


def _abort(exc) -> None:
    typer.secho(f"Erro: {exc.message}", fg=typer.colors.RED, err=True)
    raise typer.Exit(code=exc.exit_code)


def _json(data: dict) -> None:
    typer.echo(json.dumps(data, ensure_ascii=False, indent=2))


def runs_compare(
    left: str = typer.Argument(..., help="run_id ou caminho para o relatório base."),
    right: str = typer.Argument(..., help="run_id ou caminho para o relatório novo."),
    require_identical: bool = typer.Option(
        False,
        "--require-identical",
        help="Sair com código 1 se a análise não for identical.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Compara comportamento observado sem declarar reprodutibilidade."""
    from ..core.analysis import compare_reports, load_report_reference
    from ..core.errors import SandboxLabError

    try:
        result = compare_reports(
            load_report_reference(left), load_report_reference(right)
        )
    except SandboxLabError as exc:
        _abort(exc)
    if json_output:
        _json(result)
    else:
        typer.echo(
            f"{left} ↔ {right}: {result['classification']} "
            f"(complete={result['complete']})"
        )
        for warning in result["warnings"]:
            typer.echo(f"  ⚠ {warning}")
    if require_identical and not result["identical"]:
        raise typer.Exit(code=1)


def runs_verify(
    report: str = typer.Argument(..., help="run_id ou caminho para report.json."),
    require_exit: int | None = typer.Option(
        None, "--require-exit", help="Exit code exigido, por exemplo 0."
    ),
    max_risk: str | None = typer.Option(
        None, "--max-risk", help="Risco máximo: low | medium | high."
    ),
    forbid_network: bool = typer.Option(
        False,
        "--forbid-network",
        help="Falhar se houver tentativas de rede observadas.",
    ),
    forbid_file_changes: bool = typer.Option(
        False,
        "--forbid-file-changes",
        help="Falhar se houver alterações de ficheiros observadas no relatório.",
    ),
    forbid_blocked_syscalls: bool = typer.Option(
        False,
        "--forbid-blocked-syscalls",
        help="Falhar se houver syscalls bloqueadas observadas.",
    ),
    max_duration_ms: int | None = typer.Option(
        None, "--max-duration-ms", min=0, help="Duração máxima em ms."
    ),
    max_memory_mb: float | None = typer.Option(
        None, "--max-memory-mb", min=0.0, help="Pico de memória máximo em MB."
    ),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Verifica regras pós-execução; não altera nem reprime o programa."""
    from ..core.analysis import load_report_reference, verify_report
    from ..core.errors import SandboxLabError

    try:
        result = verify_report(
            load_report_reference(report),
            require_exit=require_exit,
            max_risk=max_risk,
            forbid_network=forbid_network,
            forbid_file_changes=forbid_file_changes,
            forbid_blocked_syscalls=forbid_blocked_syscalls,
            max_duration_ms=max_duration_ms,
            max_memory_mb=max_memory_mb,
        )
    except SandboxLabError as exc:
        _abort(exc)
    if json_output:
        _json(result)
    else:
        typer.echo(
            f"Verificação de {result['run_id']}: {'OK' if result['ok'] else 'FALHOU'}"
        )
        for check in result["checks"]:
            typer.echo(f"  {'OK' if check['ok'] else 'FALHOU'}  {check['message']}")
        for warning in result["warnings"]:
            typer.echo(f"  ⚠ {warning}")
    if not result["ok"]:
        raise typer.Exit(code=1)


def analyze_file(
    path: str = typer.Argument(..., help="Ficheiro a analisar sem executar."),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Análise estática de um ficheiro (PE, scripts, ELF) — nunca executa."""
    from ..core.static_analysis import analyze_file as static_analyze

    try:
        result = static_analyze(path)
    except OSError as exc:
        typer.secho(
            f"Erro: não consegui ler '{path}': {exc}", fg=typer.colors.RED, err=True
        )
        raise typer.Exit(code=2) from exc
    if json_output:
        _json(result)
        return
    typer.echo(f"Ficheiro: {path}")
    typer.echo(f"Tipo: {result['kind']} — {result['size_bytes']} bytes")
    typer.echo(f"SHA-256: {result['sha256']}")
    if result.get("suspicious_imports"):
        typer.echo(f"Imports sensíveis: {len(result['suspicious_imports'])}")
        for entry in result["suspicious_imports"][:10]:
            typer.echo(
                f"  • {entry['function']} ({entry['dll']}) [{entry['category']}]"
            )
    if result["indicators"]:
        typer.echo("Indicadores:")
        for indicator in result["indicators"][:20]:
            where = f"linha {indicator['line']}" if indicator.get("line") else "—"
            typer.echo(f"  • [{indicator['category']}] {indicator['label']} ({where})")
    else:
        typer.echo(
            "Sem indicadores estáticos óbvios (isto não é um veredicto de segurança)."
        )
    if result["urls"]:
        typer.echo("URLs embutidas: " + ", ".join(result["urls"][:5]))
    typer.echo("Nota: o ficheiro NÃO foi executado.")

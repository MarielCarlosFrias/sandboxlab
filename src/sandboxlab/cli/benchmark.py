"""Comando ``sandboxlab benchmark`` (imports pesados são preguiçosos)."""

from __future__ import annotations

import typer


def benchmark(
    samples: int = typer.Option(5, "--samples", min=1, help="Amostras medidas."),
    warmup: int = typer.Option(
        1, "--warmup", min=0, help="Execuções de aquecimento por benchmark."
    ),
    include_vm: bool = typer.Option(
        False,
        "--include-vm",
        help="Incluir o arranque real da microVM opcional (pode ser lento).",
    ),
    include_warm_pool: bool = typer.Option(
        False,
        "--include-warm-pool",
        help="Medir aquisição de microVM pré-aquecida (inicia um pool real).",
    ),
    json_output: bool = typer.Option(False, "--json", help="Saída apenas em JSON."),
) -> None:
    """Mede o desempenho sem alterar definições ou relatórios do utilizador."""
    from ..core.benchmark import report_json, run_benchmarks

    kwargs = {"samples": samples, "warmup": warmup, "include_vm": include_vm}
    if include_warm_pool:
        kwargs["include_warm_pool"] = True
    report = run_benchmarks(**kwargs)
    if json_output:
        typer.echo(report_json(report))
    else:
        typer.echo("Desempenho do SandboxLab (p95; aquecimento excluído):")
        for name, result in report["benchmarks"].items():
            status = result["status"]
            if status == "ok":
                verdict = "PASSA" if result["pass"] else "FALHA"
                typer.echo(
                    f"  {name}: p95={result['p95']:.3f} {result['unit']} "
                    f"(meta < {result['target']:g}) — {verdict}"
                )
            else:
                label = {
                    "unavailable": "INDISPONÍVEL",
                    "skipped": "IGNORADO",
                }.get(status, "ERRO")
                detail = result["error"] or result.get("skip_reason", "sem detalhe")
                typer.echo(f"  {name}: {label} — {detail}")
        verdict = report["pass"]
        typer.echo(
            "Resultado global: "
            + ("PASSA" if verdict else "FALHA" if verdict is False else "SEM DADOS")
        )

    # Falhas de medição e metas não cumpridas são dados no relatório, mas o
    # código de saída continua útil para automação. Um backend indisponível
    # nunca é apresentado como sucesso de medição.
    if report["error_count"] or report["pass"] is False:
        raise typer.Exit(code=1)

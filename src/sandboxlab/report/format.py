"""Human-readable (pt-PT) formatting of a report for the CLI."""

from __future__ import annotations

from ..core.models import Report, RiskLevel

_RISK_PT = {
    RiskLevel.LOW: "baixo",
    RiskLevel.MEDIUM: "médio",
    RiskLevel.HIGH: "alto",
}


def format_human(report: Report) -> str:
    r = report
    lines: list[str] = []
    lines.append(f"Execução {r.run_id}  ({r.duration_ms} ms)")
    lines.append(
        f"  Programa:  {r.request.binary} {' '.join(r.request.args)}".rstrip()
    )
    lines.append(
        f"  Isolamento: nível {r.isolation.level} ({r.isolation.backend})"
    )
    res = r.result
    if res.timed_out:
        lines.append("  Resultado: terminou por TIMEOUT")
    elif res.killed_by_limit:
        lines.append(f"  Resultado: morto por limite ({res.killed_by_limit})")
    elif res.signal:
        lines.append(f"  Resultado: morto pelo sinal {res.signal}")
    else:
        lines.append(f"  Resultado: exit code {res.exit_code}")

    f = r.files
    lines.append(
        f"  Ficheiros: {len(f.created)} criados, "
        f"{len(f.modified)} modificados, {len(f.deleted)} apagados"
        + (" (lista truncada)" if f.truncated else "")
    )
    net = r.network
    if net.unavailable_reason:
        lines.append(f"  Rede: monitorização indisponível ({net.unavailable_reason})")
    else:
        lines.append(
            f"  Rede: modo={net.mode.value}, "
            f"{len(net.attempts)} destinos tentados"
        )
    lines.append(
        f"  Recursos: pico {r.resources.peak_memory_mb:.0f} MB, "
        f"CPU {r.resources.cpu_time_ms} ms, "
        f"{r.resources.processes} processos"
    )
    if r.monitors_unavailable:
        lines.append(
            "  Monitores indisponíveis: " + ", ".join(r.monitors_unavailable)
        )
    risk = _RISK_PT.get(r.risk.level, r.risk.level.value)
    lines.append(f"  Risco heurístico: {risk}")
    for reason in r.risk.reasons:
        lines.append(f"    - {reason}")
    for warning in r.warnings:
        lines.append(f"  Aviso: {warning}")
    if r.output.stdout or r.output.stderr:
        lines.append("  Saída (não confiável, truncada se grande):")
        if r.output.stdout:
            lines.append("    [stdout] " + r.output.stdout[:500])
        if r.output.stderr:
            lines.append("    [stderr] " + r.output.stderr[:500])
    lines.append("  Nota: o relatório nunca declara um programa 'seguro'.")
    return "\n".join(lines)

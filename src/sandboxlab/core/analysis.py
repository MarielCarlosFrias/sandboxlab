"""Post-execution report loading, comparison, and quality gates.

This module only reads existing evidence. It never executes the program that
produced a report, and its comparisons do not make claims beyond the captured
(and possibly truncated) monitor data.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import stat
from pathlib import Path

from pydantic import ValidationError

from ..report import store
from .errors import InvalidRequestError
from .models import Report

MAX_REPORT_BYTES = 32 * 1024 * 1024
_RISK_ORDER = {"low": 0, "medium": 1, "high": 2}


def _invalid_file(path: Path, reason: str) -> InvalidRequestError:
    return InvalidRequestError(f"Relatório '{path}': {reason}")


def _load_report_file(path: Path) -> Report:
    """Load a bounded, regular JSON file without following a symlink."""
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise _invalid_file(path, f"não foi possível aceder: {exc}") from exc

    if stat.S_ISLNK(metadata.st_mode):
        raise _invalid_file(path, "symlinks não são aceites")
    if not stat.S_ISREG(metadata.st_mode):
        raise _invalid_file(path, "a referência não é um ficheiro regular")
    if metadata.st_size > MAX_REPORT_BYTES:
        raise _invalid_file(
            path,
            f"excede o limite de {MAX_REPORT_BYTES} bytes (32 MiB)",
        )

    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_REPORT_BYTES + 1)
    except OSError as exc:
        raise _invalid_file(path, f"não foi possível ler: {exc}") from exc
    # The size can change between lstat and read. Keep the bound effective even
    # in that case, rather than trusting only the earlier metadata.
    if len(raw) > MAX_REPORT_BYTES:
        raise _invalid_file(
            path,
            f"excede o limite de {MAX_REPORT_BYTES} bytes (32 MiB)",
        )

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _invalid_file(path, f"JSON não está em UTF-8: {exc}") from exc
    try:
        payload = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise _invalid_file(path, f"JSON inválido: {exc}") from exc
    try:
        return Report.model_validate(payload)
    except ValidationError as exc:
        raise _invalid_file(path, f"schema de relatório inválido: {exc}") from exc


def load_report_reference(reference: str | Path) -> Report:
    """Resolve an alphanumeric run id or load a JSON report file.

    Alphanumeric strings are run ids and use the normal report store. A Path
    always denotes a file, which makes an alphanumeric filename unambiguous.
    """
    if isinstance(reference, str) and re.fullmatch(r"[A-Za-z0-9]+", reference):
        return store.load_report(reference)
    return _load_report_file(Path(reference))


def _json_model(model) -> dict:
    return model.model_dump(mode="json")


def _ordered(values: list) -> list:
    """Canonicalize monitor groups whose capture order is not behavioral."""
    return sorted(
        values,
        key=lambda value: json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ),
    )


def _output_stream(text: str) -> dict:
    encoded = text.encode("utf-8")
    return {
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "size_bytes": len(encoded),
    }


def _compare_output(left: Report, right: Report) -> dict:
    left_stdout = _output_stream(left.output.stdout)
    right_stdout = _output_stream(right.output.stdout)
    left_stderr = _output_stream(left.output.stderr)
    right_stderr = _output_stream(right.output.stderr)
    stdout_equal = left_stdout["sha256"] == right_stdout["sha256"]
    stderr_equal = left_stderr["sha256"] == right_stderr["sha256"]
    return {
        "equal": stdout_equal and stderr_equal,
        "stdout": {
            "equal": stdout_equal,
            "left": left_stdout,
            "right": right_stdout,
        },
        "stderr": {
            "equal": stderr_equal,
            "left": left_stderr,
            "right": right_stderr,
        },
    }


def _filesystem_evidence(report: Report) -> dict:
    files = report.files
    return {
        "created": _ordered([_json_model(entry) for entry in files.created]),
        "modified": _ordered([_json_model(entry) for entry in files.modified]),
        "deleted": sorted(files.deleted),
        "accessed": sorted(report.files_accessed),
    }


def _network_evidence(report: Report) -> dict:
    attempts = _ordered([_json_model(attempt) for attempt in report.network.attempts])
    return {
        "mode": report.network.mode.value,
        "attempts": attempts,
        "observed_attempt_count": sum(
            attempt.count for attempt in report.network.attempts
        ),
        "attempt_group_count": len(attempts),
        "unique_destination_count": len(
            {
                (attempt.destination, attempt.port, attempt.protocol)
                for attempt in report.network.attempts
            }
        ),
        "bytes_sent": sum(attempt.bytes_sent for attempt in report.network.attempts),
        "bytes_received": sum(
            attempt.bytes_received for attempt in report.network.attempts
        ),
        "unavailable_reason": report.network.unavailable_reason,
    }


def _compare_network(left: Report, right: Report) -> dict:
    left_data = _network_evidence(left)
    right_data = _network_evidence(right)
    # An unavailable reason describes capture coverage, not a network attempt.
    # It is retained in the section and surfaced in the top-level warnings.
    equal = (
        left_data["mode"] == right_data["mode"]
        and left_data["attempts"] == right_data["attempts"]
    )
    return {
        "equal": equal,
        "left": left_data,
        "right": right_data,
        "count_delta": {
            key: right_data[key] - left_data[key]
            for key in (
                "observed_attempt_count",
                "attempt_group_count",
                "unique_destination_count",
                "bytes_sent",
                "bytes_received",
            )
        },
    }


def _syscall_evidence(report: Report) -> dict:
    # PIDs identify a particular process, rather than a behavioral difference.
    trace = []
    for record in report.syscalls_trace:
        item = _json_model(record)
        item.pop("pid", None)
        trace.append(item)
    return {
        "blocked": sorted(report.syscalls_blocked),
        "executed": sorted(report.syscalls_executed),
        "trace": _ordered(trace),
    }


def _resource_evidence(report: Report) -> dict:
    data = _json_model(report.resources)
    data["duration_ms"] = report.duration_ms
    return data


def _compare_resources(left: Report, right: Report) -> dict:
    left_data = _resource_evidence(left)
    right_data = _resource_evidence(right)
    behavior_keys = ("peak_memory_mb", "processes")
    return {
        "equal": all(left_data[key] == right_data[key] for key in behavior_keys),
        "left": left_data,
        "right": right_data,
        "delta": {
            key: right_data[key] - left_data[key]
            for key in (
                "duration_ms",
                "cpu_time_ms",
                "wall_time_ms",
                "peak_memory_mb",
                "processes",
            )
        },
        "excluded_from_behavior": [
            "duration_ms",
            "cpu_time_ms",
            "wall_time_ms",
        ],
    }


def _truncated_fields(report: Report, side: str) -> list[str]:
    fields = []
    if report.output.truncated:
        fields.append(f"{side}.output")
    if report.files.truncated:
        fields.append(f"{side}.files")
    if report.files_accessed_truncated:
        fields.append(f"{side}.files_accessed")
    if report.syscalls_trace_truncated:
        fields.append(f"{side}.syscalls_trace")
    return fields


def compare_reports(left: Report, right: Report) -> dict:
    """Compare two reports without mutating them or ignoring missing evidence."""
    same_request = left.request == right.request

    request = {
        "equal": same_request,
        "left": _json_model(left.request),
        "right": _json_model(right.request),
    }
    result_left = _json_model(left.result)
    result_right = _json_model(right.result)
    result = {
        "equal": result_left == result_right,
        "left": result_left,
        "right": result_right,
    }
    output = _compare_output(left, right)
    filesystem_left = _filesystem_evidence(left)
    filesystem_right = _filesystem_evidence(right)
    filesystem = {
        "equal": filesystem_left == filesystem_right,
        "left": filesystem_left,
        "right": filesystem_right,
    }
    network = _compare_network(left, right)
    syscalls_left = _syscall_evidence(left)
    syscalls_right = _syscall_evidence(right)
    syscalls = {
        "equal": syscalls_left == syscalls_right,
        "left": syscalls_left,
        "right": syscalls_right,
    }
    resources = _compare_resources(left, right)
    isolation_left = _json_model(left.isolation)
    isolation_right = _json_model(right.isolation)
    isolation = {
        "equal": isolation_left == isolation_right,
        "left": isolation_left,
        "right": isolation_right,
    }
    risk_left = _json_model(left.risk)
    risk_right = _json_model(right.risk)
    risk = {
        "equal": risk_left == risk_right,
        "left": risk_left,
        "right": risk_right,
    }

    behavior_sections = (
        result,
        output,
        filesystem,
        network,
        syscalls,
        resources,
        isolation,
        risk,
    )
    captured_behavior_equal = all(section["equal"] for section in behavior_sections)

    incomplete_fields = _truncated_fields(left, "left") + _truncated_fields(
        right, "right"
    )
    schemas_differ = left.schema_version != right.schema_version
    complete = not incomplete_fields and not schemas_differ
    identical = complete and same_request and captured_behavior_equal
    if not complete:
        classification = "incomplete"
    elif identical:
        classification = "identical"
    elif captured_behavior_equal:
        classification = "same_behavior"
    else:
        classification = "changed"

    warnings = []
    if incomplete_fields:
        warnings.append(
            "Comparação incompleta: dados truncados em "
            + ", ".join(incomplete_fields)
            + "."
        )
    if schemas_differ:
        warnings.append(
            "Comparação incompleta: schema_version divergente "
            f"('{left.schema_version}' vs '{right.schema_version}')."
        )
    for side, report in (("left", left), ("right", right)):
        for monitor in report.monitors_unavailable:
            warnings.append(f"{side}: monitorização indisponível: {monitor}")
        for warning in report.warnings:
            warnings.append(f"{side}: {warning}")

    return {
        "schema": "sandboxlab.comparison/v1",
        "left_run_id": left.run_id,
        "right_run_id": right.run_id,
        "complete": complete,
        "identical": identical,
        "classification": classification,
        "same_request": same_request,
        "captured_behavior_equal": captured_behavior_equal,
        "request": request,
        "result": result,
        "output": output,
        "filesystem": filesystem,
        "network": network,
        "syscalls": syscalls,
        "resources": resources,
        "isolation": isolation,
        "risk": risk,
        "warnings": warnings,
    }


def _validate_limits(
    max_risk: str | None,
    max_duration_ms: int | None,
    max_memory_mb: float | None,
) -> float | None:
    if max_risk is not None and (
        not isinstance(max_risk, str) or max_risk not in _RISK_ORDER
    ):
        raise InvalidRequestError(
            "max_risk inválido: escolha 'low', 'medium' ou 'high'."
        )
    if max_duration_ms is not None and (
        isinstance(max_duration_ms, bool)
        or not isinstance(max_duration_ms, int)
        or max_duration_ms < 0
    ):
        raise InvalidRequestError(
            "max_duration_ms inválido: tem de ser um inteiro maior ou igual a 0."
        )
    if max_memory_mb is None:
        return None
    if isinstance(max_memory_mb, bool) or not isinstance(max_memory_mb, (int, float)):
        raise InvalidRequestError(
            "max_memory_mb inválido: tem de ser um número finito maior ou igual a 0."
        )
    try:
        memory_limit = float(max_memory_mb)
    except OverflowError as exc:
        raise InvalidRequestError(
            "max_memory_mb inválido: tem de ser um número finito maior ou igual a 0."
        ) from exc
    if not math.isfinite(memory_limit) or memory_limit < 0:
        raise InvalidRequestError(
            "max_memory_mb inválido: tem de ser um número finito maior ou igual a 0."
        )
    return memory_limit


def verify_report(
    report: Report,
    *,
    require_exit: int | None = None,
    max_risk: str | None = None,
    forbid_network: bool = False,
    forbid_file_changes: bool = False,
    forbid_blocked_syscalls: bool = False,
    max_duration_ms: int | None = None,
    max_memory_mb: float | None = None,
) -> dict:
    """Evaluate post-hoc rules against evidence already present in a report."""
    memory_limit = _validate_limits(max_risk, max_duration_ms, max_memory_mb)
    checks = []

    def add_check(
        check_id: str,
        ok: bool,
        expected,
        actual,
        message: str,
    ) -> None:
        checks.append(
            {
                "id": check_id,
                "ok": ok,
                "expected": expected,
                "actual": actual,
                "message": message,
            }
        )

    if require_exit is not None:
        actual = report.result.exit_code
        add_check(
            "exit_code",
            actual == require_exit,
            require_exit,
            actual,
            f"Exit code observado: {actual}; exigido: {require_exit}.",
        )

    if max_risk is not None:
        actual = report.risk.level.value
        add_check(
            "max_risk",
            _RISK_ORDER[actual] <= _RISK_ORDER[max_risk],
            max_risk,
            actual,
            f"Risco observado: '{actual}'; máximo permitido: '{max_risk}'.",
        )

    if forbid_network:
        attempt_count = sum(attempt.count for attempt in report.network.attempts)
        add_check(
            "network_forbidden",
            not report.network.attempts and attempt_count == 0,
            0,
            attempt_count,
            f"Tentativas de rede observadas: {attempt_count}; exigido: 0.",
        )

    if forbid_file_changes:
        counts = {
            "created": len(report.files.created),
            "modified": len(report.files.modified),
            "deleted": len(report.files.deleted),
        }
        change_count = sum(counts.values())
        add_check(
            "file_changes_forbidden",
            change_count == 0,
            0,
            change_count,
            "Alterações de ficheiros observadas no diff: "
            f"{change_count} ({counts['created']} criados, "
            f"{counts['modified']} modificados, {counts['deleted']} apagados); "
            "exigido: 0.",
        )

    if forbid_blocked_syscalls:
        blocked_count = len(report.syscalls_blocked)
        add_check(
            "blocked_syscalls_forbidden",
            blocked_count == 0,
            0,
            blocked_count,
            f"Entradas de syscalls bloqueadas observadas: {blocked_count}; exigido: 0.",
        )

    if max_duration_ms is not None:
        actual = report.duration_ms
        add_check(
            "max_duration_ms",
            actual <= max_duration_ms,
            max_duration_ms,
            actual,
            f"Duração observada: {actual} ms; máximo: {max_duration_ms} ms.",
        )

    if memory_limit is not None:
        actual = report.resources.peak_memory_mb
        add_check(
            "max_memory_mb",
            actual <= memory_limit,
            memory_limit,
            actual,
            f"Pico de memória observado: {actual} MB; máximo: {memory_limit} MB.",
        )

    if not checks:
        add_check(
            "rules_present",
            False,
            True,
            False,
            "Nenhuma regra foi selecionada; indique pelo menos uma verificação.",
        )

    warnings = [f"Relatório: {warning}" for warning in report.warnings]
    warnings.extend(
        f"Monitorização indisponível: {monitor}"
        for monitor in report.monitors_unavailable
    )
    truncated = _truncated_fields(report, "report")
    if truncated:
        warnings.append(
            "A verificação usa evidência truncada em "
            + ", ".join(truncated)
            + "; dados omitidos não podem ser avaliados."
        )
    if forbid_network:
        warnings.append(
            "A regra de rede cobre apenas tentativas observadas no relatório, "
            "não toda a atividade possível."
        )
    if forbid_file_changes:
        warnings.append(
            "A regra de ficheiros cobre apenas o diff observado no relatório; "
            "não é uma verificação global do sistema de ficheiros."
        )
    if forbid_blocked_syscalls:
        warnings.append(
            "A regra de syscalls cobre apenas as entradas observadas e agregadas "
            "no relatório."
        )

    return {
        "schema": "sandboxlab.verification/v1",
        "run_id": report.run_id,
        "ok": all(check["ok"] for check in checks),
        "checks": checks,
        "warnings": warnings,
    }

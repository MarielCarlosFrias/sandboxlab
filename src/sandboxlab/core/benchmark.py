"""Isolated, non-invasive performance benchmarks for SandboxLab.

Benchmark failures are data, not process failures: an unavailable backend or a
failed sample is represented in the structured report and the remaining
benchmarks still run. All timings use time.perf_counter; warm-up calls are
deliberately excluded from the samples and their statistics.
"""

from __future__ import annotations

import json
import math
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

HELP_TARGET_MS = 200.0
PROBE_CACHE_TARGET_MS = 20.0
CLI_MEMORY_TARGET_MB = 60.0
BWRAP_OVERHEAD_TARGET_MS = 300.0
VM_BOOT_TARGET_MS = 1500.0
DEFAULT_SAMPLES = 5
DEFAULT_WARMUP = 1


class BenchmarkUnavailable(RuntimeError):
    """A benchmark cannot run because its optional backend is unavailable."""


class BenchmarkExecutionError(RuntimeError):
    """A benchmark command did not complete successfully."""


def _validate_counts(samples: int, warmup: int) -> None:
    if isinstance(samples, bool) or not isinstance(samples, int) or samples < 1:
        raise ValueError("samples tem de ser um inteiro positivo")
    if isinstance(warmup, bool) or not isinstance(warmup, int) or warmup < 0:
        raise ValueError("warmup tem de ser um inteiro não negativo")


def _finite_samples(
    values: list[float], *, allow_negative: bool = False
) -> list[float]:
    clean = [float(value) for value in values]
    if not clean:
        raise ValueError("Não há amostras para resumir.")
    if any(
        not math.isfinite(value) or (value < 0 and not allow_negative)
        for value in clean
    ):
        qualifier = "" if allow_negative else " não negativos"
        raise ValueError(f"As amostras têm de ser números finitos{qualifier}.")
    return clean


def percentile(
    values: list[float], fraction: float, *, allow_negative: bool = False
) -> float:
    """Return a linearly interpolated percentile (0.95 means p95)."""
    clean = _finite_samples(values, allow_negative=allow_negative)
    if not 0.0 <= fraction <= 1.0:
        raise ValueError("O percentil tem de estar entre 0 e 1.")
    ordered = sorted(clean)
    position = (len(ordered) - 1) * fraction
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    weight = position - lower
    return ordered[lower] * (1.0 - weight) + ordered[upper] * weight


def summarize(
    values: list[float], target: float, *, allow_negative: bool = False
) -> dict[str, Any]:
    """Summarize values and compare p95 strictly with the target.

    The performance goals in the specification use less-than, not at-most.
    Returning target_stat makes the pass criterion explicit to machines.
    Signed values are allowed only for differences against a host baseline.
    """
    clean = _finite_samples(values, allow_negative=allow_negative)
    target = float(target)
    if not math.isfinite(target) or target <= 0:
        raise ValueError("target tem de ser um número finito positivo")
    p95 = percentile(clean, 0.95, allow_negative=allow_negative)
    return {
        "samples": clean,
        "min": min(clean),
        "median": statistics.median(clean),
        "p95": p95,
        "mean": statistics.fmean(clean),
        "max": max(clean),
        "target": target,
        "target_stat": "p95",
        "pass": p95 < target,
    }


def measure_samples(
    operation: Callable[[], Any],
    *,
    samples: int = DEFAULT_SAMPLES,
    warmup: int = DEFAULT_WARMUP,
    clock: Callable[[], float] | None = None,
) -> list[float]:
    """Run warm-ups, then return operation latencies in milliseconds."""
    _validate_counts(samples, warmup)
    clock = clock or time.perf_counter
    for _ in range(warmup):
        operation()
    values: list[float] = []
    for _ in range(samples):
        started = clock()
        operation()
        elapsed_ms = (clock() - started) * 1000.0
        if not math.isfinite(elapsed_ms) or elapsed_ms < 0:
            raise BenchmarkExecutionError("O relógio produziu uma duração inválida.")
        values.append(elapsed_ms)
    return values


def environment_info() -> dict[str, Any]:
    """Return small, JSON-safe host metadata without reading user settings."""
    return {
        "system": platform.system(),
        "platform": sys.platform,
        "release": platform.release(),
        "machine": platform.machine(),
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "cpu_count": os.cpu_count(),
    }


def _result(
    name: str,
    unit: str,
    values: list[float],
    target: float,
    *,
    allow_negative: bool = False,
) -> dict[str, Any]:
    return {
        "name": name,
        "unit": unit,
        **summarize(values, target, allow_negative=allow_negative),
        "status": "ok",
        "error": None,
    }


def _error_result(
    name: str,
    unit: str,
    target: float,
    exc: Exception,
    *,
    unavailable: bool = False,
) -> dict[str, Any]:
    return {
        "name": name,
        "unit": unit,
        "samples": [],
        "min": None,
        "median": None,
        "p95": None,
        "mean": None,
        "max": None,
        "target": target,
        "target_stat": "p95",
        "pass": None,
        "status": "unavailable" if unavailable else "error",
        "error": f"{type(exc).__name__}: {exc}",
    }


def _skipped_result(name: str, unit: str, target: float, reason: str) -> dict[str, Any]:
    result = _error_result(name, unit, target, BenchmarkUnavailable(reason))
    result["status"] = "skipped"
    result["error"] = None
    result["skip_reason"] = reason
    return result


def _capture(
    name: str,
    unit: str,
    target: float,
    operation: Callable[[], dict[str, Any]],
) -> dict[str, Any]:
    try:
        return operation()
    except BenchmarkUnavailable as exc:
        return _error_result(name, unit, target, exc, unavailable=True)
    except Exception as exc:  # noqa: BLE001 -- cada benchmark falha isoladamente
        return _error_result(name, unit, target, exc)


def _cli_help_operation(
    runner: Callable[..., Any] | None = None,
    env: Mapping[str, str] | None = None,
) -> None:
    run = runner or subprocess.run
    completed = run(
        [sys.executable, "-m", "sandboxlab", "--help"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=dict(env) if env is not None else os.environ.copy(),
        timeout=10,
        check=False,
    )
    if completed.returncode != 0:
        stderr = completed.stderr or b""
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        detail = str(stderr).strip()[-500:]
        raise BenchmarkExecutionError(
            f"sandboxlab --help terminou com exit {completed.returncode}: {detail}"
        )


def benchmark_cli_help(
    *,
    samples: int = DEFAULT_SAMPLES,
    warmup: int = DEFAULT_WARMUP,
    runner: Callable[..., Any] | None = None,
    clock: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """Measure a fresh Python process running sandboxlab --help."""
    values = measure_samples(
        lambda: _cli_help_operation(runner), samples=samples, warmup=warmup, clock=clock
    )
    return _result("cli_help", "ms", values, HELP_TARGET_MS)


def benchmark_probe_cache(
    *,
    samples: int = DEFAULT_SAMPLES,
    warmup: int = DEFAULT_WARMUP,
    loader: Callable[..., Any] | None = None,
    clock: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """Populate the isolated probe cache, then measure cache hits only."""
    if loader is None:
        from ..probe import get_capabilities

        loader = get_capabilities
    loader(refresh=True)
    values = measure_samples(
        lambda: loader(refresh=False),
        samples=samples,
        warmup=warmup,
        clock=clock,
    )
    return _result("probe_cache", "ms", values, PROBE_CACHE_TARGET_MS)


# Each helper is a fresh parent with exactly one CLI child. On POSIX this
# avoids RUSAGE_CHILDREN leaking a high-water mark from earlier CLI samples.
_POSIX_MEMORY_HELPER = r"""
import json
import resource
import subprocess
import sys

completed = subprocess.run(
    [sys.argv[1], "-m", "sandboxlab", "--help"],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    check=False,
)
usage = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
peak_bytes = int(usage if sys.platform == "darwin" else usage * 1024)
print(json.dumps({"returncode": completed.returncode, "peak_rss_bytes": peak_bytes}))
"""

_WINDOWS_MEMORY_HELPER = r"""
import ctypes
from ctypes import wintypes
import json
import subprocess
import sys

class ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]

process = subprocess.Popen(
    [sys.argv[1], "-m", "sandboxlab", "--help"],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
returncode = process.wait(timeout=10)
counters = ProcessMemoryCounters()
counters.cb = ctypes.sizeof(counters)
get_info = ctypes.windll.psapi.GetProcessMemoryInfo
get_info.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(ProcessMemoryCounters),
    wintypes.DWORD,
]
get_info.restype = wintypes.BOOL
if not get_info(
    wintypes.HANDLE(process._handle), ctypes.byref(counters), counters.cb
):
    raise ctypes.WinError()
print(json.dumps({"returncode": returncode, "peak_rss_bytes": counters.PeakWorkingSetSize}))
"""


def _stderr_detail(completed: Any) -> str:
    stderr = getattr(completed, "stderr", None) or b""
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", errors="replace")
    return str(stderr).strip()[-500:]


def _cli_memory_operation(
    runner: Callable[..., Any] | None = None,
    env: Mapping[str, str] | None = None,
) -> float:
    """Return peak RSS of one fresh CLI process in MiB."""
    if os.name == "posix":
        helper = _POSIX_MEMORY_HELPER
    elif os.name == "nt":  # pragma: no cover - exercised on Windows
        helper = _WINDOWS_MEMORY_HELPER
    else:
        raise BenchmarkUnavailable(
            f"Medição de RSS não suportada nesta plataforma: {os.name}."
        )
    run = runner or subprocess.run
    completed = run(
        [sys.executable, "-c", helper, sys.executable],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=dict(env) if env is not None else os.environ.copy(),
        timeout=20,
        check=False,
    )
    if completed.returncode != 0:
        raise BenchmarkExecutionError(
            "O auxiliar de memória falhou com exit "
            f"{completed.returncode}: {_stderr_detail(completed)}"
        )
    try:
        payload = json.loads(completed.stdout)
        peak_bytes = float(payload["peak_rss_bytes"])
        returncode = int(payload["returncode"])
    except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
        raise BenchmarkExecutionError(
            "O auxiliar de memória devolveu uma resposta inválida."
        ) from exc
    if returncode != 0:
        raise BenchmarkExecutionError(
            f"sandboxlab --help terminou com exit {returncode} na medição de memória."
        )
    if not math.isfinite(peak_bytes) or peak_bytes <= 0:
        raise BenchmarkExecutionError("O auxiliar devolveu um RSS máximo inválido.")
    return peak_bytes / (1024 * 1024)


def benchmark_cli_memory(
    *,
    samples: int = DEFAULT_SAMPLES,
    warmup: int = DEFAULT_WARMUP,
    runner: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Measure peak resident memory of separate sandboxlab --help processes."""
    _validate_counts(samples, warmup)
    for _ in range(warmup):
        _cli_memory_operation(runner)
    values = [_cli_memory_operation(runner) for _ in range(samples)]
    result = _result("cli_memory", "MiB", values, CLI_MEMORY_TARGET_MB)
    result["measurement"] = "peak_rss"
    return result


def _benchmark_program() -> Path:
    executable = shutil.which("true") if sys.platform.startswith("linux") else None
    if executable is None:
        raise BenchmarkUnavailable("Falta o programa 'true' para a baseline comum.")
    try:
        return Path(executable).resolve(strict=True)
    except OSError as exc:
        raise BenchmarkUnavailable(
            f"O programa de benchmark não é legível: {exc}"
        ) from exc


def _run_host_program(binary: Path) -> None:
    completed = subprocess.run(
        [str(binary)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        env=os.environ.copy(),
        timeout=10,
        check=False,
    )
    if completed.returncode != 0:
        raise BenchmarkExecutionError(
            f"A baseline no host terminou com exit {completed.returncode}: "
            f"{_stderr_detail(completed)}"
        )


def _run_bwrap_program(binary: Path, capabilities: Any) -> None:
    from .engine import run
    from .models import RunRequest

    report = run(
        RunRequest(
            binary=binary,
            args=[],
            profile="strict",
            timeout_s=30,
            memory_mb=128,
            detail="brief",
        )
    )
    if report.isolation.backend != "bwrap":
        raise BenchmarkExecutionError(
            f"O backend selecionado foi {report.isolation.backend!r}, não 'bwrap'."
        )
    if report.result.exit_code != 0:
        raise BenchmarkExecutionError(
            f"O programa no bwrap terminou com exit {report.result.exit_code}."
        )


def benchmark_bwrap_overhead(
    *,
    samples: int = DEFAULT_SAMPLES,
    warmup: int = DEFAULT_WARMUP,
    capabilities: Any | None = None,
    host_runner: Callable[[Path], Any] | None = None,
    sandbox_runner: Callable[[Path, Any], Any] | None = None,
    clock: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """Measure paired sandbox wall time minus same program on host samples."""
    _validate_counts(samples, warmup)
    if not sys.platform.startswith("linux"):
        raise BenchmarkUnavailable("O benchmark bwrap requer Linux.")
    if capabilities is None:
        from ..probe import get_capabilities

        capabilities = get_capabilities(refresh=True)
    if not getattr(capabilities, "bwrap_works", False):
        raise BenchmarkUnavailable(
            "O bwrap não está funcional; overhead não medido (sem fallback)."
        )
    binary = _benchmark_program()
    host = host_runner or _run_host_program
    sandbox = sandbox_runner or _run_bwrap_program
    clock = clock or time.perf_counter

    for _ in range(warmup):
        host(binary)
        sandbox(binary, capabilities)

    values: list[float] = []
    host_values: list[float] = []
    sandbox_values: list[float] = []
    for _ in range(samples):
        started = clock()
        host(binary)
        host_ms = (clock() - started) * 1000.0
        started = clock()
        sandbox(binary, capabilities)
        sandbox_ms = (clock() - started) * 1000.0
        if any(
            not math.isfinite(value) or value < 0 for value in (host_ms, sandbox_ms)
        ):
            raise BenchmarkExecutionError("O relógio produziu uma duração inválida.")
        host_values.append(host_ms)
        sandbox_values.append(sandbox_ms)
        # Keep a negative difference: clamping it to zero would hide noisy or
        # suspicious measurements. The paired raw values make it auditable.
        values.append(sandbox_ms - host_ms)
    result = _result(
        "bwrap_overhead",
        "ms",
        values,
        BWRAP_OVERHEAD_TARGET_MS,
        allow_negative=True,
    )
    result["baseline_subtracted"] = True
    result["host_baseline_samples"] = host_values
    result["sandbox_samples"] = sandbox_values
    result["program"] = str(binary)
    return result


def benchmark_vm_warm_acquire(
    *,
    samples: int = DEFAULT_SAMPLES,
    warmup: int = DEFAULT_WARMUP,
    capabilities: Any | None = None,
    pool_factory: Callable[..., Any] | None = None,
    image: Path | None = None,
) -> dict[str, Any]:
    """Measure warm acquire/release; cold pool boot is reported separately."""
    _validate_counts(samples, warmup)
    from ..backends.qemu_vm import image_dir
    from ..core.models import NetworkMode, Profile
    from ..probe import get_capabilities
    from ..vm.warm_pool import QemuWarmPool, WarmPoolConfig

    capabilities = capabilities or get_capabilities(refresh=True)
    image = image or image_dir(capabilities)
    if image is None:
        raise BenchmarkUnavailable("Nenhuma imagem da microVM está instalada.")
    profile = Profile(
        name="vm-paranoico",
        min_isolation_level=0,
        network=NetworkMode.NONE,
        timeout_s=60,
        memory_mb=256,
    )
    factory = pool_factory or QemuWarmPool
    pool = factory(
        image,
        capabilities,
        profile,
        config=WarmPoolConfig(
            size=1,
            max_uses=samples + warmup + 1,
            acquire_timeout_s=30.0,
        ),
    )
    pool.start()
    try:

        def measure() -> float:
            started = time.perf_counter()
            lease = pool.acquire()
            try:
                return (time.perf_counter() - started) * 1000
            finally:
                pool.release(lease)

        for _ in range(warmup):
            measure()
        values = [measure() for _ in range(samples)]
        result = _result("vm_warm_acquire", "ms", values, VM_BOOT_TARGET_MS)
        result["measurement"] = "warm_pool_acquire_release_without_payload"
        result["pool_boot_ms"] = pool.stats()["boot_ms"]
        result["pool_size"] = pool.stats()["size"]
        return result
    finally:
        pool.close()


def _run_vm_selftest(capabilities: Any) -> Any:
    from ..backends.qemu_vm import QemuVmBackend
    from ..core.errors import IsolationUnavailableError
    from ..vm.selftest import run_selftest

    if not QemuVmBackend().is_available(capabilities):
        raise BenchmarkUnavailable(
            "A microVM requer QEMU, aceleração KVM/WHPX e uma imagem instalada."
        )
    try:
        return run_selftest(capabilities)
    except IsolationUnavailableError as exc:
        raise BenchmarkUnavailable(str(exc)) from exc


def _vm_boot_ms(result: Any) -> float:
    if not getattr(result, "ok", False):
        lines = getattr(result, "lines", list)()
        detail = "; ".join(lines)[-500:]
        raise BenchmarkExecutionError(f"O auto-teste da microVM falhou: {detail}")
    try:
        boot_ms = float(result.boot_ms)
    except (AttributeError, TypeError, ValueError) as exc:
        raise BenchmarkExecutionError("A microVM não devolveu boot_ms válido.") from exc
    if not math.isfinite(boot_ms) or boot_ms < 0:
        raise BenchmarkExecutionError("A microVM devolveu boot_ms inválido.")
    return boot_ms


def benchmark_vm_boot(
    *,
    samples: int = DEFAULT_SAMPLES,
    warmup: int = DEFAULT_WARMUP,
    capabilities: Any | None = None,
    runner: Callable[[Any], Any] | None = None,
) -> dict[str, Any]:
    """Measure real QEMU boot until the guest agent accepts a connection."""
    _validate_counts(samples, warmup)
    if capabilities is None:
        from ..probe import get_capabilities

        capabilities = get_capabilities(refresh=True)
    if not getattr(capabilities, "vm_installed", False):
        raise BenchmarkUnavailable("Nenhuma imagem da microVM está instalada.")
    if getattr(capabilities, "vm_accel", "none") not in ("kvm", "whpx"):
        raise BenchmarkUnavailable("Não há aceleração KVM/WHPX para a microVM.")
    boot = runner or _run_vm_selftest
    for _ in range(warmup):
        _vm_boot_ms(boot(capabilities))
    values = [_vm_boot_ms(boot(capabilities)) for _ in range(samples)]
    result = _result("vm_boot", "ms", values, VM_BOOT_TARGET_MS)
    result["measurement"] = "qemu_boot_until_vsock_agent"
    return result


@contextmanager
def isolated_xdg_environment(root: Path) -> Iterator[None]:
    """Temporarily redirect XDG/platform temp paths and restore every variable.

    This keeps probe caches, settings and reports under the benchmark's own
    temporary directory. No persisted user setting is read or modified.
    """
    paths = {
        "XDG_CONFIG_HOME": root / "config",
        "XDG_DATA_HOME": root / "data",
        "XDG_CACHE_HOME": root / "cache",
        "XDG_STATE_HOME": root / "state",
        "XDG_RUNTIME_DIR": root / "runtime",
        "APPDATA": root / "appdata",
        "LOCALAPPDATA": root / "local-appdata",
        "TMPDIR": root / "tmp",
        "TEMP": root / "tmp",
        "TMP": root / "tmp",
    }
    for path in set(paths.values()):
        path.mkdir(parents=True, exist_ok=True)
    paths["XDG_RUNTIME_DIR"].chmod(0o700)
    previous = {key: os.environ.get(key) for key in paths}
    previous_tempdir = tempfile.tempdir
    os.environ.update({key: str(value) for key, value in paths.items()})
    # tempfile caches its global directory; reset it too so backend workdirs
    # cannot escape the isolated TMPDIR, and restore the process state after.
    tempfile.tempdir = str(paths["TMPDIR"])
    try:
        yield
    finally:
        tempfile.tempdir = previous_tempdir
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _link_installed_vm(source: Path) -> None:
    """Expose installed images read-only without exposing the real VM state dir."""
    from .config import vm_dir

    images = [
        child
        for child in source.iterdir()
        if child.is_dir() and (child / "image.json").is_file()
    ]
    if not images:
        return
    destination = vm_dir()
    destination.mkdir(parents=True, exist_ok=True)
    for image in images:
        (destination / image.name).symlink_to(image.resolve(), target_is_directory=True)


def run_benchmarks(
    *,
    samples: int = DEFAULT_SAMPLES,
    warmup: int = DEFAULT_WARMUP,
    include_vm: bool = False,
    include_warm_pool: bool = False,
) -> dict[str, Any]:
    """Run benchmarks and return one JSON-serializable report."""
    _validate_counts(samples, warmup)
    benchmarks: dict[str, dict[str, Any]] = {}
    real_vm_dir: Path | None = None
    if include_vm or include_warm_pool:
        from .config import vm_dir

        candidate = vm_dir()
        real_vm_dir = candidate if candidate.is_dir() else None
    with (
        tempfile.TemporaryDirectory(prefix="sandboxlab-benchmark-") as temporary,
        isolated_xdg_environment(Path(temporary)),
    ):
        benchmarks["cli_help"] = _capture(
            "cli_help",
            "ms",
            HELP_TARGET_MS,
            lambda: benchmark_cli_help(samples=samples, warmup=warmup),
        )
        benchmarks["cli_memory"] = _capture(
            "cli_memory",
            "MiB",
            CLI_MEMORY_TARGET_MB,
            lambda: benchmark_cli_memory(samples=samples, warmup=warmup),
        )
        benchmarks["probe_cache"] = _capture(
            "probe_cache",
            "ms",
            PROBE_CACHE_TARGET_MS,
            lambda: benchmark_probe_cache(samples=samples, warmup=warmup),
        )
        benchmarks["bwrap_overhead"] = _capture(
            "bwrap_overhead",
            "ms",
            BWRAP_OVERHEAD_TARGET_MS,
            lambda: benchmark_bwrap_overhead(samples=samples, warmup=warmup),
        )
        vm_preparation_error: Exception | None = None
        if include_vm or include_warm_pool:
            try:
                if real_vm_dir is not None:
                    _link_installed_vm(real_vm_dir)
            except OSError as exc:
                vm_preparation_error = exc
        if not include_vm:
            benchmarks["vm_boot"] = _skipped_result(
                "vm_boot",
                "ms",
                VM_BOOT_TARGET_MS,
                "Benchmark opcional desativado; use --include-vm para o medir.",
            )
        else:
            if vm_preparation_error is not None:
                benchmarks["vm_boot"] = _error_result(
                    "vm_boot",
                    "ms",
                    VM_BOOT_TARGET_MS,
                    vm_preparation_error,
                    unavailable=True,
                )
            else:
                benchmarks["vm_boot"] = _capture(
                    "vm_boot",
                    "ms",
                    VM_BOOT_TARGET_MS,
                    lambda: benchmark_vm_boot(samples=samples, warmup=warmup),
                )
        if include_warm_pool:
            if vm_preparation_error is not None:
                benchmarks["vm_warm_acquire"] = _error_result(
                    "vm_warm_acquire",
                    "ms",
                    VM_BOOT_TARGET_MS,
                    vm_preparation_error,
                    unavailable=True,
                )
            else:
                benchmarks["vm_warm_acquire"] = _capture(
                    "vm_warm_acquire",
                    "ms",
                    VM_BOOT_TARGET_MS,
                    lambda: benchmark_vm_warm_acquire(samples=samples, warmup=warmup),
                )
    verdicts = [
        item["pass"] for item in benchmarks.values() if item["pass"] is not None
    ]
    incomplete = any(
        item["status"] in ("error", "unavailable") for item in benchmarks.values()
    )
    overall_pass = False if incomplete else all(verdicts) if verdicts else None
    return {
        "schema_version": "1.0",
        "configuration": {
            "samples": samples,
            "warmup": warmup,
            "include_vm": include_vm,
            "include_warm_pool": include_warm_pool,
        },
        "environment": environment_info(),
        "benchmarks": benchmarks,
        "error_count": sum(item["status"] == "error" for item in benchmarks.values()),
        "unavailable_count": sum(
            item["status"] == "unavailable" for item in benchmarks.values()
        ),
        "skipped_count": sum(
            item["status"] == "skipped" for item in benchmarks.values()
        ),
        "pass": overall_pass,
    }


def report_json(report: Mapping[str, Any]) -> str:
    """Serialize a report strictly (NaN/Infinity are never valid output)."""
    return json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False)

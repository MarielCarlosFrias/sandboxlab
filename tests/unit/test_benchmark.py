"""Testes determinísticos dos benchmarks; backends reais são opt-in."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from sandboxlab.cli.main import app
from sandboxlab.core import benchmark


def test_summarize_uses_p95_and_strict_target() -> None:
    result = benchmark.summarize([10.0, 20.0, 30.0], 20.0)
    assert result["p95"] == 29.0
    assert result["pass"] is False
    assert benchmark.summarize([20.0], 20.0)["pass"] is False
    assert benchmark.summarize([19.9], 20.0)["pass"] is True


def test_measure_samples_excludes_warmup() -> None:
    calls = 0
    ticks = iter([10.0, 10.1, 20.0, 20.25])

    def operation() -> None:
        nonlocal calls
        calls += 1

    values = benchmark.measure_samples(
        operation, samples=2, warmup=1, clock=lambda: next(ticks)
    )
    assert calls == 3
    assert values == pytest.approx([100.0, 250.0])


def test_cli_help_uses_fresh_process_and_fake_runner() -> None:
    calls = []

    def runner(argv, **kwargs):
        calls.append((argv, kwargs))
        return SimpleNamespace(returncode=0, stderr=b"")

    result = benchmark.benchmark_cli_help(samples=2, warmup=1, runner=runner)
    assert result["status"] == "ok"
    assert len(calls) == 3
    assert all(argv[1:] == ["-m", "sandboxlab", "--help"] for argv, _ in calls)
    assert all(kwargs["stdin"] == benchmark.subprocess.DEVNULL for _, kwargs in calls)


def test_probe_cache_primes_once_then_only_measures_hits() -> None:
    calls = []

    def loader(*, refresh=False):
        calls.append(refresh)
        return SimpleNamespace()

    result = benchmark.benchmark_probe_cache(samples=2, warmup=1, loader=loader)
    assert result["status"] == "ok"
    assert calls == [True, False, False, False]


def test_isolated_xdg_environment_restores_all_variables(tmp_path: Path) -> None:
    names = (
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
        "APPDATA",
        "LOCALAPPDATA",
        "TMPDIR",
        "TEMP",
        "TMP",
    )
    before = {name: os.environ.get(name) for name in names}
    previous_tempdir = tempfile.tempdir
    with benchmark.isolated_xdg_environment(tmp_path):
        assert all(os.environ[name].startswith(str(tmp_path)) for name in names)
        assert Path(os.environ["TMPDIR"]).is_dir()
        assert tempfile.tempdir == str(tmp_path / "tmp")
    assert {name: os.environ.get(name) for name in names} == before
    assert tempfile.tempdir == previous_tempdir


def test_benchmark_command_json_and_registration(monkeypatch) -> None:
    seen = {}

    def fake_run_benchmarks(*, samples, warmup, include_vm):
        seen.update(samples=samples, warmup=warmup, include_vm=include_vm)
        return {
            "schema_version": "1.0",
            "configuration": {
                "samples": samples,
                "warmup": warmup,
                "include_vm": include_vm,
            },
            "environment": {},
            "benchmarks": {},
            "error_count": 0,
            "pass": None,
        }

    monkeypatch.setattr(benchmark, "run_benchmarks", fake_run_benchmarks)
    result = CliRunner().invoke(
        app, ["benchmark", "--samples", "2", "--warmup", "0", "--json"]
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["configuration"]["samples"] == 2
    assert seen == {"samples": 2, "warmup": 0, "include_vm": False}


def test_benchmark_command_reports_failure_without_traceback(monkeypatch) -> None:
    monkeypatch.setattr(
        benchmark,
        "run_benchmarks",
        lambda **kwargs: {
            "benchmarks": {
                "cli_help": {
                    "name": "cli_help",
                    "status": "error",
                    "error": "RuntimeError: falha simulada",
                    "unit": "ms",
                    "p95": None,
                    "target": 200.0,
                    "pass": None,
                }
            },
            "error_count": 1,
            "pass": None,
        },
    )
    result = CliRunner().invoke(app, ["benchmark", "--json"])
    assert result.exit_code == 1
    assert json.loads(result.output)["benchmarks"]["cli_help"]["status"] == "error"
    assert "Traceback" not in result.output


def test_cli_memory_returns_rss_not_helper_latency() -> None:
    calls = []

    def runner(argv, **kwargs):
        calls.append((argv, kwargs))
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"returncode": 0, "peak_rss_bytes": 32 * 1024 * 1024}),
            stderr=b"",
        )

    result = benchmark.benchmark_cli_memory(samples=2, warmup=1, runner=runner)
    assert result["samples"] == [32.0, 32.0]
    assert result["unit"] == "MiB"
    assert result["measurement"] == "peak_rss"
    assert result["pass"] is True
    assert len(calls) == 3
    assert all(argv[1] == "-c" for argv, _ in calls)


def test_cli_memory_rejects_invalid_helper_payload() -> None:
    runner = lambda *args, **kwargs: SimpleNamespace(
        returncode=0, stdout="not-json", stderr=b""
    )
    with pytest.raises(benchmark.BenchmarkExecutionError, match="resposta inválida"):
        benchmark.benchmark_cli_memory(samples=1, warmup=0, runner=runner)


def test_bwrap_overhead_subtracts_paired_host_baseline() -> None:
    ticks = iter([0.0, 0.1, 1.0, 1.35, 2.0, 2.12, 3.0, 3.32])
    calls = []
    capabilities = SimpleNamespace(bwrap_works=True)

    def host(binary):
        calls.append(("host", binary))

    def sandbox(binary, caps):
        calls.append(("sandbox", binary, caps))

    result = benchmark.benchmark_bwrap_overhead(
        samples=2,
        warmup=1,
        capabilities=capabilities,
        host_runner=host,
        sandbox_runner=sandbox,
        clock=lambda: next(ticks),
    )
    assert result["samples"] == pytest.approx([250.0, 200.0])
    assert result["host_baseline_samples"] == pytest.approx([100.0, 120.0])
    assert result["sandbox_samples"] == pytest.approx([350.0, 320.0])
    assert result["baseline_subtracted"] is True
    assert result["pass"] is True
    assert len(calls) == 6
    assert calls[0][0] == "host" and calls[1][0] == "sandbox"


def test_bwrap_overhead_preserves_negative_noise() -> None:
    result = benchmark.benchmark_bwrap_overhead(
        samples=1,
        warmup=0,
        capabilities=SimpleNamespace(bwrap_works=True),
        host_runner=lambda binary: None,
        sandbox_runner=lambda binary, caps: None,
        clock=iter([0.0, 0.2, 1.0, 1.1]).__next__,
    )
    assert result["samples"] == pytest.approx([-100.0])
    assert result["pass"] is True


def test_bwrap_unavailable_never_runs_fallback() -> None:
    called = False

    def sandbox(binary, caps):
        nonlocal called
        called = True

    with pytest.raises(benchmark.BenchmarkUnavailable, match="sem fallback"):
        benchmark.benchmark_bwrap_overhead(
            samples=1,
            warmup=0,
            capabilities=SimpleNamespace(bwrap_works=False),
            sandbox_runner=sandbox,
        )
    assert called is False


def test_vm_boot_is_explicit_and_uses_internal_boot_measurement() -> None:
    boots = iter([1400, 1200, 1300])
    capabilities = SimpleNamespace(vm_installed=True, vm_accel="kvm")
    seen = []

    def runner(caps):
        seen.append(caps)
        return SimpleNamespace(ok=True, boot_ms=next(boots))

    result = benchmark.benchmark_vm_boot(
        samples=2, warmup=1, capabilities=capabilities, runner=runner
    )
    assert result["samples"] == [1200.0, 1300.0]
    assert result["target"] == 1500.0
    assert result["pass"] is True
    assert seen == [capabilities] * 3


def test_vm_boot_unavailable_without_image_or_acceleration() -> None:
    for capabilities in (
        SimpleNamespace(vm_installed=False, vm_accel="kvm"),
        SimpleNamespace(vm_installed=True, vm_accel="none"),
    ):
        with pytest.raises(benchmark.BenchmarkUnavailable):
            benchmark.benchmark_vm_boot(
                samples=1,
                warmup=0,
                capabilities=capabilities,
                runner=lambda caps: pytest.fail("não devia arrancar a VM"),
            )


def test_run_benchmarks_isolates_errors_and_honest_states(monkeypatch) -> None:
    calls = []

    def ok(name, unit="ms", target=200.0):
        def operation(**kwargs):
            calls.append(name)
            return benchmark._result(name, unit, [1.0], target)

        return operation

    monkeypatch.setattr(benchmark, "benchmark_cli_help", ok("cli_help"))
    monkeypatch.setattr(
        benchmark,
        "benchmark_cli_memory",
        lambda **kwargs: (_ for _ in ()).throw(RuntimeError("falha simulada")),
    )
    monkeypatch.setattr(
        benchmark, "benchmark_probe_cache", ok("probe_cache", target=20.0)
    )
    monkeypatch.setattr(
        benchmark,
        "benchmark_bwrap_overhead",
        lambda **kwargs: (_ for _ in ()).throw(
            benchmark.BenchmarkUnavailable("bwrap simulado indisponível")
        ),
    )
    monkeypatch.setattr(
        benchmark,
        "benchmark_vm_boot",
        lambda **kwargs: pytest.fail("VM não pode arrancar sem include_vm"),
    )
    report = benchmark.run_benchmarks(samples=1, warmup=0)
    assert calls == ["cli_help", "probe_cache"]
    assert report["benchmarks"]["cli_memory"]["status"] == "error"
    assert report["benchmarks"]["bwrap_overhead"]["status"] == "unavailable"
    assert report["benchmarks"]["vm_boot"]["status"] == "skipped"
    assert report["benchmarks"]["vm_boot"]["pass"] is None
    assert report["error_count"] == 1
    assert report["unavailable_count"] == 1
    assert report["skipped_count"] == 1
    assert report["pass"] is False
    benchmark.report_json(report)


def test_run_benchmarks_include_vm_invokes_only_when_requested(monkeypatch) -> None:
    for name in (
        "benchmark_cli_help",
        "benchmark_cli_memory",
        "benchmark_probe_cache",
        "benchmark_bwrap_overhead",
    ):
        monkeypatch.setattr(
            benchmark,
            name,
            lambda **kwargs: {
                "name": "fake",
                "unit": "ms",
                "samples": [1.0],
                "min": 1.0,
                "median": 1.0,
                "p95": 1.0,
                "mean": 1.0,
                "max": 1.0,
                "target": 200.0,
                "target_stat": "p95",
                "pass": True,
                "status": "ok",
                "error": None,
            },
        )
    vm_calls = []
    monkeypatch.setattr(
        benchmark,
        "benchmark_vm_boot",
        lambda **kwargs: (
            vm_calls.append(kwargs)
            or benchmark._result("vm_boot", "ms", [1000.0], 1500.0)
        ),
    )
    report = benchmark.run_benchmarks(samples=1, warmup=0, include_vm=True)
    assert report["configuration"]["include_vm"] is True
    assert report["benchmarks"]["vm_boot"]["status"] == "ok"
    assert vm_calls == [{"samples": 1, "warmup": 0}]


def test_cli_include_vm_is_forwarded(monkeypatch) -> None:
    seen = []

    def fake_run_benchmarks(**kwargs):
        seen.append(kwargs)
        return {"benchmarks": {}, "error_count": 0, "pass": None}

    monkeypatch.setattr(benchmark, "run_benchmarks", fake_run_benchmarks)
    result = CliRunner().invoke(app, ["benchmark", "--include-vm", "--json"])
    assert result.exit_code == 0
    assert seen[0]["include_vm"] is True


def test_warm_acquire_uses_pool_and_reports_cold_boot_separately() -> None:
    from sandboxlab.core.models import Capabilities

    class FakePool:
        def __init__(self):
            self.acquired = 0
            self.released = 0
            self.closed = False

        def start(self):
            return None

        def acquire(self):
            self.acquired += 1
            return object()

        def release(self, lease):
            self.released += 1

        def stats(self):
            return {"boot_ms": [1234], "size": 1}

        def close(self):
            self.closed = True

    pool = FakePool()
    result = benchmark.benchmark_vm_warm_acquire(
        samples=2,
        warmup=1,
        capabilities=Capabilities(vm_installed=True, vm_accel="kvm"),
        pool_factory=lambda *args, **kwargs: pool,
        image=Path("/fake/image"),
    )
    assert result["name"] == "vm_warm_acquire"
    assert result["measurement"] == "warm_pool_acquire_release_without_payload"
    assert result["pool_boot_ms"] == [1234]
    assert pool.acquired == pool.released == 3
    assert pool.closed
    assert len(result["samples"]) == 2


def test_warm_pool_is_only_run_when_requested(monkeypatch) -> None:
    seen = []
    monkeypatch.setattr(
        benchmark,
        "benchmark_vm_warm_acquire",
        lambda **kwargs: (
            seen.append(kwargs)
            or benchmark._result("vm_warm_acquire", "ms", [0.1], 1500.0)
        ),
    )
    report = benchmark.run_benchmarks(samples=1, warmup=0, include_warm_pool=True)
    assert report["configuration"]["include_warm_pool"] is True
    assert report["benchmarks"]["vm_warm_acquire"]["status"] == "ok"
    assert seen == [{"samples": 1, "warmup": 0}]


def test_cli_include_warm_pool_is_forwarded(monkeypatch) -> None:
    seen = []

    def fake_run_benchmarks(**kwargs):
        seen.append(kwargs)
        return {"benchmarks": {}, "error_count": 0, "pass": None}

    monkeypatch.setattr(benchmark, "run_benchmarks", fake_run_benchmarks)
    result = CliRunner().invoke(app, ["benchmark", "--include-warm-pool", "--json"])
    assert result.exit_code == 0
    assert seen[0]["include_warm_pool"] is True


@pytest.mark.needs_bwrap
def test_real_bwrap_overhead(tmp_path: Path) -> None:
    with benchmark.isolated_xdg_environment(tmp_path):
        result = benchmark.benchmark_bwrap_overhead(samples=1, warmup=1)
    assert result["baseline_subtracted"] is True
    assert result["host_baseline_samples"][0] >= 0
    assert result["pass"] == (result["p95"] < benchmark.BWRAP_OVERHEAD_TARGET_MS)


@pytest.mark.needs_vm
def test_real_vm_boot() -> None:
    report = benchmark.run_benchmarks(samples=1, warmup=0, include_vm=True)
    result = report["benchmarks"]["vm_boot"]
    assert result["status"] == "ok", result["error"]
    assert result["pass"] == (result["p95"] < benchmark.VM_BOOT_TARGET_MS)

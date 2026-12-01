"""CLI contract regressions for profile omission and run overrides."""

from datetime import UTC, datetime

from typer.testing import CliRunner

from sandboxlab.cli.main import app
from sandboxlab.core.models import Report, ReportIsolation, ReportRequest


def test_cli_preserves_profile_omission_and_explicit_strict(monkeypatch):
    from sandboxlab.core import engine

    seen = []

    def fake_run(request, settings_overrides=None):
        seen.append(request.profile)
        return Report(
            run_id="cli123",
            started_at=datetime.now(UTC).isoformat(),
            request=ReportRequest(
                binary=str(request.binary),
                args=request.args,
                profile=request.profile or "configured-default",
            ),
            isolation=ReportIsolation(level=1, backend="fake"),
        )

    monkeypatch.setattr(engine, "run", fake_run)
    runner = CliRunner()
    omitted = runner.invoke(app, ["run", "/bin/true", "--json"])
    explicit = runner.invoke(app, ["run", "/bin/true", "--profile", "strict", "--json"])
    assert omitted.exit_code == 0, omitted.output
    assert explicit.exit_code == 0, explicit.output
    assert seen == [None, "strict"]


def test_cli_version_flag():
    from sandboxlab import __version__

    runner = CliRunner()
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0, result.output
    assert result.output.strip() == f"sandboxlab {__version__}"

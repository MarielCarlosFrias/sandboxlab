"""Static contract tests for the advanced visual console."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HTML = (ROOT / "src/sandboxlab/web/static/index.html").read_text(encoding="utf-8")
JS = (ROOT / "src/sandboxlab/web/static/app.js").read_text(encoding="utf-8")
CSS = (ROOT / "src/sandboxlab/web/static/app.css").read_text(encoding="utf-8")


def test_visual_tabs_and_forms_cover_all_capabilities():
    for tab in ("run", "jobs", "policies", "schedule", "agents", "system"):
        assert f'data-tab="{tab}"' in HTML
        assert f'id="tab-{tab}"' in HTML
    for element in (
        "run-form",
        "policy-form",
        "policy-audit-button",
        "schedule-form",
        "schedule-run-once",
        "agent-form",
        "agent-llm",
        "system-selftest",
        "system-benchmark",
    ):
        assert f'id="{element}"' in HTML
    assert 'id="run-warm-pool"' in HTML
    assert 'id="schedule-agent"' in HTML


def test_javascript_uses_real_advanced_endpoints_and_safe_rendering():
    for endpoint in (
        "/jobs",
        "/policy/evaluate",
        "/policy/approvals",
        "/policy/audit",
        "/schedule/service/run-once",
        "/agents",
        "/system/doctor",
        "/system/selftest",
        "/system/benchmark",
    ):
        assert endpoint in JS
    for forbidden in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "localStorage",
        "?token=",
    ):
        assert forbidden not in JS
    assert ".textContent" in JS
    assert "sessionStorage" in JS
    assert "createObjectURL" in JS


def test_visual_console_has_no_inline_handlers_or_external_assets():
    assert "http://" not in HTML and "https://" not in HTML
    assert 'style="' not in HTML
    assert " on" not in HTML
    assert "SANDBOXLAB_LLM_API_KEY" not in HTML
    assert ":focus-visible" in CSS
    assert "[hidden]" in CSS
    assert "@media (max-width:" in CSS

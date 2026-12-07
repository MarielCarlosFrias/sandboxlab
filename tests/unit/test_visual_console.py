"""Static contract tests for the advanced visual console."""

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HTML = (ROOT / "src/sandboxlab/web/static/index.html").read_text(encoding="utf-8")
JS = (ROOT / "src/sandboxlab/web/static/app.js").read_text(encoding="utf-8")
CSS = (ROOT / "src/sandboxlab/web/static/app.css").read_text(encoding="utf-8")


def test_visual_tabs_and_forms_cover_all_capabilities():
    for tab in ("run", "jobs", "policies", "schedule", "agents", "system", "analysis"):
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
        "/profiles",
        "/runs/compare",
        "/verify",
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


def test_accessible_tabs_busy_controls_and_scheduler_llm_options():
    for control in (
        "schedule-llm",
        "schedule-system-prompt",
        "schedule-approval-id",
        "system-summary",
    ):
        assert f'id="{control}"' in HTML
    for feature in (
        "ArrowRight",
        "ArrowLeft",
        "Home",
        "End",
        "tabIndex",
        "aria-selected",
        "options.lock",
        "finally",
        "generation",
        "inFlight",
    ):
        assert feature in JS
    assert "json: {\n        agent:" in JS
    assert 'llm: $("schedule-llm").checked' in JS
    assert 'system_prompt: $("schedule-system-prompt").value' in JS


def test_jobs_use_sanitized_projection_and_incremental_logs():
    assert 'api("/web/jobs")' in JS
    assert "job.profile" in JS
    assert "job.report_id" in JS
    assert "/logs?offset=" in JS
    assert "data.offsets.stdout" in JS
    assert "job.request.binary" not in JS
    assert "job.report.output" not in JS
    assert 'id="artifact-file"' in HTML
    assert "file.arrayBuffer()" in JS


def test_log_polling_deduplicates_and_discards_stale_responses():
    script = r"""
const fs = require("fs");
const vm = require("vm");
const source = fs.readFileSync(process.argv[1], "utf8");
const elements = new Map();
function element(id) {
  if (!elements.has(id)) elements.set(id, {
    id, value: "", checked: false, hidden: false, disabled: false,
    textContent: "", tagName: "DIV", files: [], dataset: {},
    addEventListener() {}, setAttribute() {}, focus() {}, append() {},
    appendChild() {}, replaceChildren() {}, querySelector() { return element("submit"); },
    classList: { add() {}, remove() {}, toggle() {} },
  });
  return elements.get(id);
}
const document = {
  getElementById: element,
  querySelectorAll() { return []; },
  createElement() { return element("created-" + elements.size); },
};
const pending = [];
const context = {
  console, Headers,
  document, window: { addEventListener() {} },
  sessionStorage: { getItem() { return ""; }, setItem() {}, removeItem() {} },
  setInterval() { return 1; }, clearInterval() {}, setTimeout() {},
  fetch() { return new Promise((resolve) => pending.push(resolve)); },
  URL: { createObjectURL() {}, revokeObjectURL() {} },
};
process.stdin.resume();
vm.runInNewContext(source + "\nglobalThis.__test = { state, pollLogs, stopLogPolling };", context);
const { state, pollLogs, stopLogPolling } = context.__test;
state.token = "token";
state.logs.jobId = "job1";
const first = pollLogs();
const second = pollLogs();
if (pending.length !== 1) throw new Error("duplicate in-flight request");
pending[0]({ status: 200, ok: true, headers: { get() { return "application/json"; } },
  json: async () => ({ stdout: "hello", stderr: "", offsets: { stdout: 5, stderr: 0 }, done: false, truncated: false }) });
Promise.all([first, second]).then(async () => {
  if (state.logs.offsets.stdout !== 5) throw new Error("offset not advanced");
  if (element("stdout").textContent !== "hello") throw new Error("stdout missing");
  const stale = pollLogs();
  stopLogPolling();
  state.logs.jobId = "job2";
  pending[1]({ status: 200, ok: true, headers: { get() { return "application/json"; } },
    json: async () => ({ stdout: "stale", stderr: "", offsets: { stdout: 9, stderr: 0 }, done: false, truncated: false }) });
  await stale;
  if (element("stdout").textContent !== "hello") throw new Error("stale response appended");
  console.log("log polling concurrency checks passed");
  process.stdin.pause();
}).catch((error) => { console.error(error); process.exitCode = 1; process.stdin.pause(); });
"""
    completed = subprocess.run(
        ["node", "-e", script, str(ROOT / "src/sandboxlab/web/static/app.js")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert "log polling concurrency checks passed" in completed.stdout


def test_split_args_preserves_quotes_and_empty_arguments():
    script = r"""
const fs = require("fs");
const vm = require("vm");
const source = fs.readFileSync(process.argv[1], "utf8");
const start = source.indexOf("function splitArgs");
const end = source.indexOf("function button", start);
const split = vm.runInNewContext(source.slice(start, end) + ";splitArgs");
const q = String.fromCharCode(34);
const result = [
  split("--name " + q + "John Doe" + q),
  split(q + q),
  split("--flag " + q + "a b" + q),
];
console.log(JSON.stringify(result));
"""
    completed = subprocess.run(
        ["node", "-e", script, str(ROOT / "src/sandboxlab/web/static/app.js")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == '[["--name","John Doe"],[""],["--flag","a b"]]'

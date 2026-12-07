"use strict";
const state = {
  token: sessionStorage.getItem("sandboxlab_token") || "",
  currentTab: "run",
  currentJob: null,
  logs: { timer: null, jobId: null, generation: 0, inFlight: false, offsets: { stdout: 0, stderr: 0 } },
};
const $ = (id) => document.getElementById(id);
const text = (id, value) => { $(id).textContent = value == null ? "" : String(value); };
const pretty = (value) => JSON.stringify(value, null, 2);
const show = (id, value) => text(id, typeof value === "string" ? value : pretty(value));

function reportError(error) {
  const element = $("global-error");
  element.textContent = error && error.message ? error.message : String(error);
  element.hidden = false;
}
function clearError() {
  const element = $("global-error");
  element.textContent = "";
  element.hidden = true;
}
window.addEventListener("unhandledrejection", (event) => reportError(event.reason));

function splitArgs(value) {
  const args = [];
  let current = "";
  let quote = null;
  let escaped = false;
  let started = false;
  for (const char of value) {
    if (escaped) {
      current += char;
      started = true;
      escaped = false;
    } else if (char === "\\") {
      escaped = true;
      started = true;
    } else if (quote) {
      if (char === quote) {
        quote = null;
        started = true;
      } else {
        current += char;
        started = true;
      }
    } else if (char === "\"" || char === "'") {
      quote = char;
      started = true;
    } else if (/\s/.test(char)) {
      if (started) {
        args.push(current);
        current = "";
        started = false;
      }
    } else {
      current += char;
      started = true;
    }
  }
  if (escaped || quote) throw new Error("Argumentos com aspa ou escape não terminado");
  if (current || started) args.push(current);
  return args;
}

function button(label, onClick, className = "") {
  const element = document.createElement("button");
  element.type = "button";
  element.className = className;
  element.textContent = label;
  element.addEventListener("click", onClick);
  return element;
}

function listItem(title, detail) {
  const item = document.createElement("li");
  const strong = document.createElement("strong");
  strong.textContent = title;
  item.appendChild(strong);
  if (detail) {
    const small = document.createElement("small");
    small.textContent = detail;
    item.appendChild(small);
  }
  return item;
}

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (state.token) headers.set("X-API-Token", state.token);
  if (options.json !== undefined) {
    headers.set("Content-Type", "application/json");
    options.body = JSON.stringify(options.json);
  }
  const response = await fetch(path, { ...options, headers });
  if (response.status === 401) {
    disconnect();
    throw new Error("Autenticação necessária");
  }
  const contentType = response.headers.get("content-type") || "";
  const data = contentType.includes("json") ? await response.json() : await response.text();
  if (!response.ok) {
    const detail = data && data.detail ? data.detail : data;
    throw new Error(typeof detail === "string" ? detail : pretty(detail));
  }
  return data;
}

function disconnect() {
  stopLogPolling();
  state.token = "";
  sessionStorage.removeItem("sandboxlab_token");
  $("token").value = "";
  $("console").hidden = true;
  $("auth-panel").hidden = false;
  $("logout").hidden = true;
  text("connection-state", "Autenticação necessária");
  $("connection-state").classList.remove("online");
  clearError();
}

function connect() {
  $("console").hidden = false;
  $("auth-panel").hidden = true;
  $("logout").hidden = false;
  text("connection-state", "Ligado à API local");
  $("connection-state").classList.add("online");
  clearError();
  refreshProfiles().catch(reportError);
  selectTab(state.currentTab);
}

async function refreshProfiles() {
  const profiles = await api("/profiles");
  const select = $("run-profile");
  const current = select.value;
  select.replaceChildren();
  for (const profile of profiles) {
    const option = document.createElement("option");
    option.value = profile.name;
    option.textContent = profile.description
      ? profile.name + " — " + profile.description
      : profile.name;
    select.appendChild(option);
  }
  if (profiles.some((profile) => profile.name === current)) {
    select.value = current;
  }
}

function selectTab(name, focus = false) {
  if (!$("tab-" + name)) name = "run";
  state.currentTab = name;
  if (name !== "jobs") stopLogPolling();
  for (const panel of document.querySelectorAll(".tab-panel")) {
    panel.hidden = panel.id !== "tab-" + name;
  }
  for (const tab of document.querySelectorAll(".tab")) {
    const active = tab.dataset.tab === name;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
    if (active && focus) tab.focus();
  }
  refreshTab(name).catch(reportError);
}

async function refreshTab(name) {
  if (!state.token) return;
  if (name === "jobs") return refreshJobs();
  if (name === "policies") return refreshAudit();
  if (name === "schedule") return refreshSchedule();
  if (name === "agents") return refreshAgents();
  if (name === "system") return refreshDoctor();
}

function policyScope() {
  const portText = $("policy-port").value.trim();
  return {
    action: $("policy-action").value,
    path: $("policy-path").value.trim() || null,
    host: $("policy-host").value.trim() || null,
    port: portText ? Number(portText) : null,
  };
}

function policyBody() {
  const source = $("policy-source").value.trim();
  return { ...policyScope(), policy: source ? JSON.parse(source) : null };
}

async function refreshAudit() {
  const events = await api("/policy/audit");
  const list = $("policy-audit-list");
  list.replaceChildren();
  for (const event of events) {
    list.appendChild(listItem(
      event.sequence + ": " + event.event,
      (event.action || "") + " " + (event.path || event.host || "") + " " + (event.reason || ""),
    ));
  }
}

function statusBadge(status) {
  const badge = document.createElement("span");
  badge.className = "status status-" + String(status).replace(/[^a-z-]/g, "");
  badge.textContent = status;
  return badge;
}

async function refreshJobs() {
  // Usar a projeção sanitizada da app /web: nunca expõe caminhos do host.
  const jobs = await api("/web/jobs");
  const selected = $("status-filter").value;
  const list = $("job-list");
  list.replaceChildren();
  const visible = jobs.filter((job) => !selected || job.status === selected);
  $("empty-jobs").hidden = visible.length > 0;
  for (const job of visible) {
    const row = document.createElement("li");
    const select = button("", () => selectJob(job.id), "job-button");
    const title = document.createElement("span");
    title.className = "job-title";
    title.textContent = job.profile + " — " + (job.report_id || job.id.slice(0, 12));
    const id = document.createElement("span");
    id.className = "job-id";
    id.textContent = job.id.slice(0, 12);
    const left = document.createElement("span");
    left.append(title, id);
    select.append(left, statusBadge(job.status));
    row.appendChild(select);
    list.appendChild(row);
  }
}

function stopLogPolling() {
  const logs = state.logs;
  logs.generation += 1;
  logs.inFlight = false;
  if (logs.timer !== null) {
    clearInterval(logs.timer);
    logs.timer = null;
  }
  logs.jobId = null;
}

async function pollLogs() {
  const logs = state.logs;
  if (!logs.jobId || !state.token || logs.inFlight) return;
  const jobId = logs.jobId;
  const generation = logs.generation;
  logs.inFlight = true;
  try {
    const data = await api(
      "/web/jobs/" + encodeURIComponent(jobId) +
      "/logs?offset=" + logs.offsets.stdout,
    );
    if (generation !== logs.generation || jobId !== logs.jobId) return;
    if (data.stdout) $("stdout").textContent += data.stdout;
    if (data.stderr) $("stderr").textContent += data.stderr;
    logs.offsets.stdout = data.offsets.stdout;
    logs.offsets.stderr = data.offsets.stderr;
    if (data.done || data.truncated) stopLogPolling();
  } catch (error) {
    if (generation === logs.generation) {
      stopLogPolling();
      reportError(error);
    }
  } finally {
    if (generation === logs.generation) logs.inFlight = false;
  }
}

function startLogPolling(jobId) {
  stopLogPolling();
  const logs = state.logs;
  logs.jobId = jobId;
  logs.offsets = { stdout: 0, stderr: 0 };
  text("stdout", "");
  text("stderr", "");
  pollLogs();
  logs.timer = setInterval(pollLogs, 700);
}

async function selectJob(jobId) {
  const job = await api("/web/jobs/" + encodeURIComponent(jobId));
  state.currentJob = job;
  $("detail-panel").hidden = false;
  text(
    "job-title",
    (job.report_id || job.id) + " — " + job.profile + " — " + job.status,
  );
  $("cancel-job").disabled = !["queued", "running"].includes(job.status);
  startLogPolling(jobId);
  await refreshArtifacts();
}

async function refreshArtifacts() {
  if (!state.currentJob) return;
  const artifacts = await api("/web/jobs/" + encodeURIComponent(state.currentJob.id) + "/artifacts");
  const list = $("artifact-list");
  list.replaceChildren();
  for (const artifact of artifacts) {
    const row = listItem(artifact.name + " (" + artifact.size + " bytes)", artifact.sha256);
    row.appendChild(button("Download", () => downloadArtifact(artifact)));
    list.appendChild(row);
  }
}

async function downloadArtifact(artifact) {
  const response = await fetch("/web/artifacts/" + encodeURIComponent(artifact.id) + "/download", {
    headers: { "X-API-Token": state.token },
  });
  if (!response.ok) throw new Error("Falha no download do artefacto");
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = artifact.name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function refreshSchedule() {
  const [tasks, deliveries] = await Promise.all([
    api("/schedule"),
    api("/schedule/deliveries"),
  ]);
  const list = $("schedule-list");
  list.replaceChildren();
  for (const task of tasks) {
    const row = listItem(task.title, task.rrule + " — " + task.status);
    const actions = document.createElement("div");
    actions.className = "task-actions";
    if (task.status === "active") {
      actions.appendChild(button("Pausar", async () => {
        await api("/schedule/" + encodeURIComponent(task.id) + "/pause", { method: "POST" });
        await refreshSchedule();
      }));
    } else if (task.status === "paused") {
      actions.appendChild(button("Retomar", async () => {
        await api("/schedule/" + encodeURIComponent(task.id) + "/resume", { method: "POST" });
        await refreshSchedule();
      }));
    }
    actions.appendChild(button("Eliminar", async () => {
      await api("/schedule/" + encodeURIComponent(task.id), { method: "DELETE" });
      await refreshSchedule();
    }, "danger"));
    row.appendChild(actions);
    list.appendChild(row);
  }
  const deliveryList = $("delivery-list");
  deliveryList.replaceChildren();
  for (const delivery of deliveries) {
    deliveryList.appendChild(listItem(
      delivery.status + " — " + delivery.target,
      delivery.task_id + " " + delivery.scheduled_at + " tentativas=" + delivery.attempts,
    ));
  }
}

async function refreshAgents() {
  const agents = await api("/agents");
  const list = $("agent-list");
  list.replaceChildren();
  for (const agent of agents) {
    const result = agent.result === null ? "" : " resultado=" + pretty(agent.result);
    const row = listItem(agent.name + " — " + agent.status, agent.description + result);
    row.appendChild(button("Cancelar", async () => {
      await api("/agents/" + encodeURIComponent(agent.name) + "/cancel", { method: "POST" });
      await refreshAgents();
    }, "danger"));
    list.appendChild(row);
  }
}

async function refreshDoctor() {
  const data = await api("/system/doctor");
  const summary = $("system-summary");
  summary.replaceChildren();
  for (const [label, value] of [
    ["Isolamento", data.isolation_level],
    ["Aceleração VM", data.vm_accel],
    ["VM pronta", data.vm_ready ? "sim" : "não"],
    ["Imagem", data.vm_image || "indisponível"],
    ["Podman", data.podman || "indisponível"],
    ["minisign", data.minisign || "indisponível"],
  ]) {
    const wrapper = document.createElement("div");
    const term = document.createElement("dt");
    term.textContent = label;
    const description = document.createElement("dd");
    description.textContent = value == null ? "indisponível" : String(value);
    wrapper.append(term, description);
    summary.appendChild(wrapper);
  }
  show("system-doctor-output", data);
}

function bind(id, event, handler, options = {}) {
  $(id).addEventListener(event, async (eventObject) => {
    eventObject.preventDefault();
    const element = eventObject.currentTarget;
    const control = element.tagName === "FORM"
      ? element.querySelector("button[type='submit']")
      : element;
    const wasDisabled = control ? control.disabled : false;
    if (options.lock !== false && control) control.disabled = true;
    clearError();
    try {
      await handler(eventObject);
    } catch (error) {
      const output = {
        "run-form": "run-output",
        "policy-form": "policy-output",
        "schedule-form": "schedule-output",
        "agent-form": "agent-output",
        "compare-run": "compare-output",
        "verify-run": "verify-output",
        "analyze-static": "static-output",
      }[id] || "run-output";
      show(output, { error: error.message });
      reportError(error);
    } finally {
      if (options.lock !== false && control) control.disabled = wasDisabled;
    }
  });
}

function init() {
  $("auth-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    state.token = $("token").value.trim();
    sessionStorage.setItem("sandboxlab_token", state.token);
    try {
      await api("/system/doctor");
      connect();
    } catch (error) {
      disconnect();
      reportError(error);
    }
  });
  $("logout").addEventListener("click", () => {
    disconnect();
    state.currentJob = null;
  });
  const tabs = Array.from(document.querySelectorAll(".tab"));
  for (const tab of tabs) {
    tab.addEventListener("click", () => selectTab(tab.dataset.tab));
    tab.addEventListener("keydown", (event) => {
      const current = tabs.indexOf(tab);
      let next = null;
      if (event.key === "ArrowRight") next = (current + 1) % tabs.length;
      if (event.key === "ArrowLeft") next = (current - 1 + tabs.length) % tabs.length;
      if (event.key === "Home") next = 0;
      if (event.key === "End") next = tabs.length - 1;
      if (next !== null) {
        event.preventDefault();
        selectTab(tabs[next].dataset.tab, true);
      }
    });
  }

  bind("run-form", "submit", async () => {
    const optionalNumber = (id) => {
      const value = $(id).value.trim();
      return value === "" ? null : Number(value);
    };
    const body = {
      binary: $("run-binary").value.trim(),
      profile: $("run-profile").value,
      args: splitArgs($("run-args").value),
      warm_pool: $("run-warm-pool").checked,
      monitor_syscalls: $("run-monitor").checked,
      keep: $("run-keep").checked,
      share_display: $("run-display").checked,
      share_audio: $("run-audio").checked,
      allow_weak_isolation: $("run-weak").checked,
      detail: $("run-detail").value,
      light: $("run-light").checked,
    };
    const entrypoint = $("run-entrypoint").value.trim();
    if (entrypoint) body.entrypoint = entrypoint;
    const interpreter = $("run-interpreter").value.trim();
    if (interpreter) body.interpreter = interpreter;
    const inputs = $("run-inputs").value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    if (inputs.length) body.input_files = inputs;
    const writable = $("run-writable").value.split(";").map((part) => part.trim()).filter(Boolean);
    if (writable.length) body.fs_writable_paths = writable;
    const fields = $("run-fields").value.split(",").map((part) => part.trim()).filter(Boolean);
    if (fields.length) body.fields = fields;
    for (const [id, key] of [
      ["run-timeout", "timeout_s"],
      ["run-memory", "memory_mb"],
      ["run-cpu", "cpu_percent"],
      ["run-max-processes", "max_processes"],
    ]) {
      const value = optionalNumber(id);
      if (value !== null) body[key] = value;
    }
    const network = $("run-network").value;
    if (network) body.network = network;
    const job = await api("/jobs", { method: "POST", json: body });
    show("run-output", job);
    await refreshJobs();
    await selectJob(job.id);
    selectTab("jobs");
  });
  bind("refresh", "click", refreshJobs);
  bind("status-filter", "change", refreshJobs);
  bind("cancel-job", "click", async () => {
    if (!state.currentJob) return;
    await api("/web/jobs/" + encodeURIComponent(state.currentJob.id) + "/cancel", { method: "POST" });
    await selectJob(state.currentJob.id);
    await refreshJobs();
  }, { lock: false });
  bind("artifact-form", "submit", async () => {
    if (!state.currentJob) return;
    const input = $("artifact-file");
    const file = input.files && input.files[0];
    if (!file) return;
    await api(
      "/web/jobs/" + encodeURIComponent(state.currentJob.id) +
      "/artifacts?name=" + encodeURIComponent(file.name),
      {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream" },
        body: await file.arrayBuffer(),
      },
    );
    input.value = "";
    await refreshArtifacts();
  });

  bind("policy-form", "submit", async () => {
    const result = await api("/policy/evaluate", { method: "POST", json: policyBody() });
    show("policy-output", result);
  });
  bind("policy-request", "click", async () => {
    if ($("policy-source").value.trim()) {
      throw new Error("Os pedidos usam a política do servidor; deixe o JSON vazio");
    }
    const result = await api("/policy/approvals", { method: "POST", json: policyBody() });
    $("policy-id").value = result.id;
    show("policy-output", result);
    await refreshAudit();
  });
  bind("policy-approve", "click", async () => {
    const id = $("policy-id").value.trim();
    const result = await api("/policy/approvals/" + encodeURIComponent(id) + "/approve", { method: "POST" });
    show("policy-output", result);
    await refreshAudit();
  });
  bind("policy-consume", "click", async () => {
    const id = $("policy-id").value.trim();
    const result = await api("/policy/approvals/" + encodeURIComponent(id) + "/consume", {
      method: "POST",
      json: policyScope(),
    });
    show("policy-output", result);
    await refreshAudit();
  });
  bind("policy-show", "click", async () => {
    const id = $("policy-id").value.trim();
    show("policy-output", await api("/policy/approvals/" + encodeURIComponent(id)));
  });
  bind("policy-audit-button", "click", refreshAudit);

  bind("schedule-form", "submit", async () => {
    const task = await api("/schedule", {
      method: "POST",
      json: {
        title: $("schedule-title").value.trim(),
        prompt: $("schedule-prompt").value,
        rrule: $("schedule-rrule").value,
        target: $("schedule-target").value,
      },
    });
    show("schedule-output", task);
    await refreshSchedule();
  });
  bind("schedule-run-once", "click", async () => {
    const result = await api("/schedule/service/run-once", {
      method: "POST",
      json: {
        agent: $("schedule-agent").value.trim() || null,
        llm: $("schedule-llm").checked,
        system_prompt: $("schedule-system-prompt").value || null,
        approval_id: $("schedule-approval-id").value.trim() || null,
      },
    });
    show("schedule-output", result);
    await refreshSchedule();
  });
  bind("schedule-refresh", "click", refreshSchedule);

  bind("agent-form", "submit", async () => {
    const result = await api("/agents", {
      method: "POST",
      json: {
        name: $("agent-name").value.trim(),
        description: $("agent-description").value,
        llm: $("agent-llm").checked,
        system_prompt: $("agent-system-prompt").value || null,
        approval_id: $("agent-approval-id").value.trim() || null,
      },
    });
    show("agent-output", result);
    await refreshAgents();
  });
  bind("agent-send", "click", async () => {
    const name = $("agent-message-name").value.trim();
    const result = await api("/agents/" + encodeURIComponent(name) + "/messages", {
      method: "POST",
      json: {
        content: $("agent-message").value,
        approval_id: $("agent-approval-id").value.trim() || null,
      },
    });
    show("agent-output", result);
    await refreshAgents();
  });
  bind("agent-refresh", "click", refreshAgents);

  bind("compare-run", "click", async () => {
    const left = $("compare-left").value.trim();
    const right = $("compare-right").value.trim();
    const result = await api(
      "/runs/compare?left=" + encodeURIComponent(left) +
      "&right=" + encodeURIComponent(right),
    );
    show("compare-output", result);
  });
  bind("verify-run", "click", async () => {
    const runId = $("verify-run-id").value.trim();
    const numberOrNull = (id) => {
      const value = $(id).value.trim();
      return value === "" ? null : Number(value);
    };
    const body = {
      require_exit: numberOrNull("verify-exit"),
      max_risk: $("verify-risk").value || null,
      forbid_network: $("verify-forbid-network").checked,
      forbid_file_changes: $("verify-forbid-files").checked,
      forbid_blocked_syscalls: $("verify-forbid-syscalls").checked,
      max_duration_ms: numberOrNull("verify-duration"),
      max_memory_mb: numberOrNull("verify-memory"),
    };
    const result = await api(
      "/runs/" + encodeURIComponent(runId) + "/verify",
      { method: "POST", json: body },
    );
    show("verify-output", result);
  });

  bind("analyze-static", "click", async () => {
    const path = $("static-path").value.trim();
    const result = await api("/system/analyze", { method: "POST", json: { path } });
    show("static-output", result);
  });

  bind("system-doctor-button", "click", refreshDoctor);
  bind("system-selftest", "click", async () => {
    show("system-selftest-output", "A executar selftest real...");
    show("system-selftest-output", await api("/system/selftest", { method: "POST" }));
  });
  bind("system-benchmark", "click", async () => {
    show("system-benchmark-output", "A medir boot frio e aquisição quente...");
    show("system-benchmark-output", await api("/system/benchmark", {
      method: "POST",
      json: { include_vm: true, include_warm_pool: true },
    }));
  });

  setInterval(() => {
    if (!state.token) return;
    if (state.currentTab === "jobs") refreshJobs().catch(() => {});
    if (state.currentTab === "schedule") refreshSchedule().catch(() => {});
    if (state.currentTab === "agents") refreshAgents().catch(() => {});
  }, 2000);

  if (state.token) connect();
}

init();

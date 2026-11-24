"use strict";
const state = { token: sessionStorage.getItem("sandboxlab_token") || "", currentTab: "run", currentJob: null };
const $ = (id) => document.getElementById(id);
const text = (id, value) => { $(id).textContent = value == null ? "" : String(value); };
const pretty = (value) => JSON.stringify(value, null, 2);
const show = (id, value) => text(id, typeof value === "string" ? value : pretty(value));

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
  state.token = "";
  sessionStorage.removeItem("sandboxlab_token");
  $("console").hidden = true;
  $("auth-panel").hidden = false;
  text("connection-state", "Autenticação necessária");
}

function connect() {
  $("console").hidden = false;
  $("auth-panel").hidden = true;
  text("connection-state", "Ligado à API local");
  $("connection-state").classList.add("online");
  selectTab(state.currentTab);
}

function selectTab(name) {
  state.currentTab = name;
  for (const panel of document.querySelectorAll(".tab-panel")) {
    panel.hidden = panel.id !== "tab-" + name;
  }
  for (const tab of document.querySelectorAll(".tab")) {
    const active = tab.dataset.tab === name;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-selected", String(active));
  }
  refreshTab(name).catch((error) => show("run-output", error.message));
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
  const jobs = await api("/jobs");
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
    title.textContent = job.request.binary;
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

async function selectJob(jobId) {
  const job = await api("/jobs/" + encodeURIComponent(jobId));
  state.currentJob = job;
  $("detail-panel").hidden = false;
  text("job-title", job.request.binary + " — " + job.status);
  $("cancel-job").disabled = !["queued", "running"].includes(job.status);
  const logs = await api("/web/jobs/" + encodeURIComponent(jobId) + "/logs");
  text("stdout", logs.stdout || "");
  text("stderr", logs.stderr || "");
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
  show("system-doctor-output", data);
}

function bind(id, event, handler) {
  $(id).addEventListener(event, async (eventObject) => {
    eventObject.preventDefault();
    try {
      await handler(eventObject);
    } catch (error) {
      const output = {
        "run-form": "run-output",
        "policy-form": "policy-output",
        "schedule-form": "schedule-output",
        "agent-form": "agent-output",
      }[id] || "run-output";
      show(output, { error: error.message });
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
      text("connection-state", error.message);
    }
  });
  for (const tab of document.querySelectorAll(".tab")) {
    tab.addEventListener("click", () => selectTab(tab.dataset.tab));
  }

  bind("run-form", "submit", async () => {
    const job = await api("/jobs", {
      method: "POST",
      json: {
        binary: $("run-binary").value.trim(),
        profile: $("run-profile").value,
        warm_pool: $("run-warm-pool").checked,
      },
    });
    show("run-output", job);
    await refreshJobs();
  });
  bind("refresh", "click", refreshJobs);
  bind("status-filter", "change", refreshJobs);
  bind("cancel-job", "click", async () => {
    if (!state.currentJob) return;
    await api("/jobs/" + encodeURIComponent(state.currentJob.id) + "/cancel", { method: "POST" });
    await selectJob(state.currentJob.id);
    await refreshJobs();
  });
  bind("artifact-form", "submit", async () => {
    if (!state.currentJob) return;
    const name = $("artifact-name").value.trim();
    await api("/web/jobs/" + encodeURIComponent(state.currentJob.id) + "/artifacts?name=" + encodeURIComponent(name), {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "X-Artifact-Name": name },
      body: name,
    });
    $("artifact-name").value = "";
    await refreshArtifacts();
  });

  bind("policy-form", "submit", async () => {
    const result = await api("/policy/evaluate", { method: "POST", json: policyBody() });
    show("policy-output", result);
  });
  bind("policy-request", "click", async () => {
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
      json: { agent: $("schedule-agent").value.trim() || null },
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

"use strict";

const ROOT = new URL("./", window.location.href);
const STORAGE_KEY = "sandboxlab.api.token";
const ACTIVE_STATES = new Set(["queued", "running"]);
const KNOWN_STATES = new Set(["queued", "running", "succeeded", "failed", "cancelled"]);
const state = {
  token: "",
  selected: null,
  refreshing: false,
  artifacts: new Map(),
};

function byId(id) {
  return document.getElementById(id);
}

function endpoint(path) {
  return new URL(path, ROOT);
}

function setMessage(value) {
  byId("message").textContent = value || "";
}

function setConnection(value) {
  byId("connection-state").textContent = value;
}

function saveToken(value) {
  try {
    if (value) {
      window.sessionStorage.setItem(STORAGE_KEY, value);
    } else {
      window.sessionStorage.removeItem(STORAGE_KEY);
    }
  } catch (_error) {
    // The console also works when browser storage is disabled.
  }
}

function loadToken() {
  try {
    return window.sessionStorage.getItem(STORAGE_KEY) || "";
  } catch (_error) {
    return "";
  }
}

async function responseError(response) {
  let message = "Pedido falhou (" + String(response.status) + ").";
  try {
    const data = await response.json();
    if (typeof data.detail === "string") {
      message = data.detail;
    }
  } catch (_error) {
    // Keep the generic status message for non-JSON failures.
  }
  const error = new Error(message);
  error.status = response.status;
  return error;
}

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  headers.set("X-API-Token", state.token);
  headers.set("Accept", "application/json");
  const response = await fetch(endpoint(path), {...options, headers});
  if (!response.ok) {
    throw await responseError(response);
  }
  if (response.status === 204) {
    return null;
  }
  return response.json();
}

function statusElement(status) {
  const badge = document.createElement("span");
  const safeStatus = KNOWN_STATES.has(status) ? status : "queued";
  badge.className = "status status-" + safeStatus;
  badge.textContent = KNOWN_STATES.has(status) ? status : "unknown";
  return badge;
}

function jobButton(job) {
  const item = document.createElement("li");
  const button = document.createElement("button");
  button.type = "button";
  button.className = "job-button" + (job.id === state.selected ? " selected" : "");
  button.setAttribute("aria-label", "Abrir job " + job.id);
  const text = document.createElement("span");
  const identifier = document.createElement("span");
  identifier.className = "job-id";
  identifier.textContent = job.id;
  const date = document.createElement("span");
  date.className = "job-date";
  date.textContent = job.created_at || "—";
  text.append(identifier, date);
  button.append(text, statusElement(job.status));
  button.addEventListener("click", () => {
    void selectJob(job.id).catch(showError);
  });
  item.append(button);
  return item;
}

function renderJobs(jobs) {
  const list = byId("job-list");
  list.replaceChildren(...jobs.map(jobButton));
  byId("job-count").textContent = String(jobs.length);
  byId("jobs-empty").hidden = jobs.length !== 0;
}

function renderDetail(job) {
  byId("no-selection").hidden = true;
  byId("detail-panel").hidden = false;
  byId("detail-title").textContent = job.id;
  byId("detail-status").replaceChildren(statusElement(job.status));
  byId("detail-profile").textContent = job.profile || "—";
  byId("detail-created").textContent = job.created_at || "—";
  byId("detail-started").textContent = job.started_at || "—";
  byId("detail-finished").textContent = job.finished_at || "—";
  byId("cancel-job").disabled = !ACTIVE_STATES.has(job.status);
  const report = job.report || {"relatório": "Ainda não disponível"};
  byId("report-summary").textContent = JSON.stringify(report, null, 2);
}

function renderLogs(logs) {
  byId("stdout").textContent = logs.stdout || "";
  byId("stderr").textContent = logs.stderr || "";
}

function renderEvents(events) {
  const items = events.map((event) => {
    const item = document.createElement("li");
    const action = document.createElement("span");
    action.className = "event-action";
    action.textContent = event.action || "event";
    const time = document.createElement("span");
    time.className = "event-time";
    time.textContent = event.created_at || "";
    const details = document.createElement("span");
    details.className = "event-details";
    details.textContent = JSON.stringify(event.details || {});
    item.append(action, time, details);
    return item;
  });
  byId("event-list").replaceChildren(...items);
}

function renderArtifacts(artifacts) {
  state.artifacts = new Map(artifacts.map((artifact) => [artifact.id, artifact]));
  const items = artifacts.map((artifact) => {
    const item = document.createElement("li");
    const metadata = document.createElement("div");
    const name = document.createElement("span");
    name.className = "artifact-name";
    name.textContent = artifact.name;
    const digest = document.createElement("span");
    digest.className = "artifact-meta";
    digest.textContent = String(artifact.size) + " bytes · " + artifact.mime + " · SHA256 " + artifact.sha256;
    const report = document.createElement("span");
    report.className = "artifact-report";
    report.textContent = "job " + artifact.job_id + " · relatório " + (artifact.report_id || "pendente");
    metadata.append(name, digest, report);
    const download = document.createElement("button");
    download.type = "button";
    download.className = "secondary";
    download.textContent = "Download";
    download.addEventListener("click", () => {
      void downloadArtifact(artifact.id).catch(showError);
    });
    item.append(metadata, download);
    return item;
  });
  byId("artifact-list").replaceChildren(...items);
  byId("artifact-count").textContent = String(artifacts.length);
  byId("artifacts-empty").hidden = artifacts.length !== 0;
}

async function selectJob(jobId) {
  state.selected = jobId;
  const encoded = encodeURIComponent(jobId);
  const base = "jobs/" + encoded;
  const [job, logs, events, artifacts] = await Promise.all([
    api(base),
    api(base + "/logs"),
    api(base + "/events"),
    api(base + "/artifacts"),
  ]);
  if (state.selected !== jobId) {
    return;
  }
  renderDetail(job);
  renderLogs(logs);
  renderEvents(events);
  renderArtifacts(artifacts);
}

async function refresh() {
  if (!state.token || state.refreshing) {
    return;
  }
  state.refreshing = true;
  try {
    const filter = byId("status-filter").value;
    const suffix = filter ? "?status=" + encodeURIComponent(filter) : "";
    const jobs = await api("jobs" + suffix);
    renderJobs(jobs);
    setConnection("Ligado · atualização automática");
    if (state.selected && jobs.some((job) => job.id === state.selected)) {
      await selectJob(state.selected);
    }
    setMessage("");
  } catch (error) {
    showError(error);
  } finally {
    state.refreshing = false;
  }
}

function showError(error) {
  if (error && error.status === 401) {
    logout("Sessão terminada: token inválido.");
    return;
  }
  setMessage(error instanceof Error ? error.message : "Falha inesperada.");
  setConnection("Erro de ligação");
}

function logout(message = "") {
  state.token = "";
  state.selected = null;
  state.artifacts.clear();
  saveToken("");
  byId("token").value = "";
  byId("console").hidden = true;
  byId("detail-panel").hidden = true;
  byId("no-selection").hidden = false;
  byId("auth-panel").hidden = false;
  setConnection("Autenticação necessária");
  setMessage(message);
}

async function downloadArtifact(artifactId) {
  const artifact = state.artifacts.get(artifactId);
  const response = await fetch(endpoint("artifacts/" + encodeURIComponent(artifactId) + "/download"), {
    headers: {"X-API-Token": state.token, "Accept": "application/octet-stream"},
  });
  if (!response.ok) {
    throw await responseError(response);
  }
  const blob = await response.blob();
  const href = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = href;
  anchor.download = artifact ? artifact.name : "artifact.bin";
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(href), 1000);
}

byId("auth-form").addEventListener("submit", (event) => {
  event.preventDefault();
  state.token = byId("token").value;
  if (!state.token) {
    return;
  }
  saveToken(state.token);
  byId("auth-panel").hidden = true;
  byId("console").hidden = false;
  setConnection("A ligar…");
  void refresh();
});

byId("refresh").addEventListener("click", () => void refresh());
byId("status-filter").addEventListener("change", () => void refresh());
byId("logout").addEventListener("click", () => logout());
byId("cancel-job").addEventListener("click", () => {
  if (!state.selected) {
    return;
  }
  void api("jobs/" + encodeURIComponent(state.selected) + "/cancel", {method: "POST"})
    .then(refresh)
    .catch(showError);
});
byId("upload-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const input = byId("artifact-file");
  const file = input.files && input.files[0];
  if (!file || !state.selected) {
    return;
  }
  const path = "jobs/" + encodeURIComponent(state.selected) + "/artifacts?name=" + encodeURIComponent(file.name);
  void api(path, {
    method: "POST",
    headers: {"Content-Type": file.type || "application/octet-stream"},
    body: file,
  }).then(() => {
    input.value = "";
    return refresh();
  }).catch(showError);
});

state.token = loadToken();
if (state.token) {
  byId("token").value = state.token;
  byId("auth-panel").hidden = true;
  byId("console").hidden = false;
  void refresh();
}
window.setInterval(() => void refresh(), 2000);

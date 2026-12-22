"use strict";

const byId = id => document.getElementById(id);
// Light or dark theme: the operator's choice, else the system preference.
const themeKey = "auditor.theme";
const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");
let chosenTheme = null;
try { chosenTheme = localStorage.getItem(themeKey); } catch {}
function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  const button = byId("theme-toggle");
  button.setAttribute("aria-pressed", String(theme === "dark"));
  button.title = theme === "dark" ? "Switch to light mode" : "Switch to dark mode";
}
applyTheme(chosenTheme === "dark" || chosenTheme === "light" ? chosenTheme : darkQuery.matches ? "dark" : "light");
darkQuery.addEventListener("change", event => { if (!chosenTheme) applyTheme(event.matches ? "dark" : "light"); });
byId("theme-toggle").addEventListener("click", () => {
  chosenTheme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  try { localStorage.setItem(themeKey, chosenTheme); } catch {}
  applyTheme(chosenTheme);
});
const assign = (id, text) => { byId(id).textContent = text; };
const filters = ["severity", "confidence", "source", "verdict", "sort"];
const pageSize = 40;
const historyURL = "/api/audits";
let csrf = "", selected = "", category = "", findingOffset = 0, coverageOffset = 0;
let currentStamp = "", authGeneration = 0, historyStamp = "";
let pendingRefresh = false, findingRequest = 0, coverageRequest = 0;
let auditInput = "Target";

function node(tag, text, className) {
  const element = document.createElement(tag);
  element.textContent = text;
  if (className) element.className = className;
  return element;
}
function bytes(amount) {
  const unit = ["B", "KiB", "MiB", "GiB", "TiB"];
  let index = 0;
  while (amount >= 1024 && index < unit.length - 1) { amount /= 1024; index++; }
  return new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(amount) + " " + unit[index];
}
function scopeTotals(files, folders) {
  return [`${files.toLocaleString()} ${files === 1 ? "file" : "files"}`,
    `${folders.toLocaleString()} ${folders === 1 ? "folder" : "folders"}`].join(" · ");
}
async function api(path, method = "GET", body, headers = {}) {
  if (method !== "GET" && csrf) headers["X-Auditor-CSRF"] = csrf;
  if (body) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {method, headers, body: body ? JSON.stringify(body) : undefined});
  if (response.status === 401 && path !== "/api/login") showLogin();
  if (!response.ok) {
    const error = await response.json().catch(() => ({}));
    throw new Error(error.message || "The request could not be completed.");
  }
  return response.json();
}
function showLogin() {
  csrf = ""; selected = ""; category = ""; currentStamp = ""; historyStamp = ""; authGeneration++;
  loadedSection = "";
  byId("app").hidden = true;
  byId("signin").hidden = false;
  byId("transport").hidden = location.protocol === "https:";
  byId("login-form").hidden = location.protocol !== "https:";
  byId("unlock-password").value = "";
  byId("password-form").reset();
  if (byId("confirm").open) byId("confirm").close();
  closeInfo();
  for (const id of ["reset-dialog", "rule-help-dialog", "pattern-help-dialog"]) {
    if (byId(id).open) byId(id).close();
  }
  byId("findings").replaceChildren();
  byId("coverage").replaceChildren();
  byId("history").replaceChildren();
  byId("configured-helpers").replaceChildren();
  byId("custom-body").replaceChildren();
  byId("custom-form").reset();
  clearPatternTest();
  clearRuleTest();
  if (location.protocol === "https:") (passwordRequired ? byId("unlock-password") : byId("unlock")).focus();
}
async function showWorkspace(token) {
  csrf = token;
  byId("signin").hidden = true;
  byId("app").hidden = false;
  await Promise.all([refresh(true), loadConfiguredHelpers(), route(true)]);
}
function settingsNotice(error) {
  const target = csrf ? "error" : "login-error";
  assign(target, error.message);
}
function action(id, handler) {
  byId(id).addEventListener("click", async () => {
    const target = byId(id);
    target.disabled = true;
    assign("error", "");
    try { await handler(); } catch (error) { settingsNotice(error); }
    finally { target.disabled = false; }
  });
}
byId("login-form").addEventListener("submit", async event => {
  event.preventDefault();
  assign("login-error", "");
  const button = byId("unlock");
  button.disabled = true;
  try {
    const session = await api("/api/login", "POST", passwordRequired ? {password: byId("unlock-password").value} : undefined);
    byId("unlock-password").value = "";
    lastActivity = Date.now();
    await showWorkspace(session.csrf);
  } catch (error) { settingsNotice(error); }
  finally { button.disabled = false; }
});
// Screen lock: after the configured idle time the dashboard revokes its session and hides everything.
let idleMinutes = 10, lastActivity = Date.now(), passwordRequired = false;
function showLockSettings(values) {
  idleMinutes = values.idle_minutes;
  passwordRequired = values.password_required;
  byId("password-row").hidden = !passwordRequired;
  byId("unlock-password").required = passwordRequired;
  const link = byId("https-link");
  link.hidden = !values.https_url;
  if (values.https_url) link.href = values.https_url;
  byId("current-password-row").hidden = !passwordRequired;
  byId("password-remove").hidden = !passwordRequired;
  byId("password-save").textContent = passwordRequired ? "Change password" : "Set password";
  assign("password-state", passwordRequired ? "An unlock password is set. Unlock asks for it." : "Unlock needs no password.");
}
async function loadLockSetting() {
  try { showLockSettings(await api("/api/settings/lock")); } catch {}
}
async function lockScreen() {
  if (!csrf) return;
  const token = csrf;
  showLogin();
  try {
    await fetch("/api/logout", {method: "POST", headers: {"X-Auditor-CSRF": token}});
  } catch {}
}
for (const name of ["pointerdown", "keydown", "wheel", "touchstart", "mousemove", "scroll"]) {
  window.addEventListener(name, () => { lastActivity = Date.now(); }, {passive: true, capture: true});
}
setInterval(() => {
  if (csrf && Date.now() - lastActivity > idleMinutes * 60_000) lockScreen();
}, 5000);
action("logout", lockScreen);
async function openLockSettings() {
  await loadLockSetting();
  byId("password-form").reset();
  assign("password-error", "");
  byId("lock-form").elements.namedItem("idle_minutes").value = idleMinutes;
  assign("lock-error", "");
}
let performanceValues = null;
const plural = (count, word) => `${count.toLocaleString()} ${word}${count === 1 ? "" : "s"}`;
const gibibytes = mib => (mib / 1024).toLocaleString(undefined, {maximumFractionDigits: 1});
function performanceMode() {
  const fixed = byId("scan-mode").value === "fixed";
  const count = byId("scan-count");
  byId("scan-count-row").hidden = !fixed;
  // A hidden field must not block saving Auto.
  count.disabled = !fixed;
  if (fixed && !count.value) count.value = String(performanceValues?.auto_workers || 1);
  performanceWarning();
}
function performanceWarning() {
  const values = performanceValues;
  if (!values) return;
  const fixed = byId("scan-mode").value === "fixed";
  const workers = fixed ? byId("scan-count").valueAsNumber : values.auto_workers;
  const notes = [];
  if (Number.isFinite(workers) && workers > values.cpus)
    notes.push(`${plural(workers, "worker")} is more than the ${plural(values.cpus, "CPU")} Auditor may use here, so the extra workers wait for a CPU.`);
  const limit = Number.isFinite(workers) ? 1024 + workers * values.worker_memory_mib : 0;
  if (values.memory_mib && limit > values.memory_mib)
    notes.push(`The scan may then use up to ${gibibytes(limit)} GiB of memory, more than the ${gibibytes(values.memory_mib)} GiB this computer has.`);
  assign("performance-warning", notes.join(" "));
}
function showPerformance(values) {
  performanceValues = values;
  byId("scan-mode").options[0].textContent = `Auto (${plural(values.auto_workers, "worker")})`;
  byId("scan-mode").value = values.scan_workers ? "fixed" : "auto";
  const count = byId("scan-count");
  count.max = String(values.max_workers);
  count.value = values.scan_workers ? String(values.scan_workers) : "";
  assign("performance-help", `Auditor may use ${plural(values.cpus, "CPU")} on this computer. ` +
    `Auto uses one fewer, up to ${values.auto_cap}; a fixed number can be 1 to ${values.max_workers}. ` +
    `The next audit starts ${plural(values.effective_workers, "worker")}, each with up to ${gibibytes(values.worker_memory_mib)} GiB of memory.`);
  performanceMode();
}
byId("scan-mode").addEventListener("change", performanceMode);
byId("scan-count").addEventListener("input", performanceWarning);
async function openPerformance() {
  assign("performance-error", "");
  try {
    const values = await api("/api/settings/performance");
    if (currentSection !== "performance") return;
    showPerformance(values);
  } catch (error) { assign("performance-error", error.message); }
}
action("performance-cancel", () => openPerformance().then(() => toast("Changes discarded.")));
byId("performance-form").addEventListener("submit", async event => {
  event.preventDefault();
  const fixed = byId("scan-mode").value === "fixed";
  const button = byId("save-performance");
  button.disabled = true;
  assign("performance-error", "");
  try {
    showPerformance(await api("/api/settings/performance", "PUT", {scan_workers: fixed ? byId("scan-count").valueAsNumber : 0}));
    toast("Scan workers saved for the next audit.");
  } catch (error) { assign("performance-error", error.message); }
  finally { button.disabled = false; }
});
action("lock-cancel", () => { byId("lock-form").elements.namedItem("idle_minutes").value = idleMinutes; assign("lock-error", ""); });
byId("lock-form").addEventListener("submit", async event => {
  event.preventDefault();
  try {
    const saved = await api("/api/settings/lock", "PUT", {idle_minutes: event.currentTarget.elements.namedItem("idle_minutes").valueAsNumber});
    showLockSettings(saved);
    toast(`Saved. The screen now locks after ${idleMinutes} idle ${idleMinutes === 1 ? "minute" : "minutes"}.`);
  } catch (error) { assign("lock-error", error.message); }
});
async function changePassword(newPassword) {
  const form = byId("password-form");
  const current = form.elements.namedItem("current_password").value;
  const result = await api("/api/settings/lock/password", "PUT", {current_password: current || null, new_password: newPassword});
  form.reset();
  await loadLockSetting();
  assign("password-state", result.message);
}
byId("password-form").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const next = form.elements.namedItem("new_password").value;
  assign("password-error", "");
  if (next.length < 8) return assign("password-error", "Enter a new password of at least 8 characters.");
  if (next !== form.elements.namedItem("repeat_password").value) return assign("password-error", "The two new passwords do not match.");
  try { await changePassword(next); } catch (error) { assign("password-error", error.message); }
});
action("password-remove", async () => {
  assign("password-error", "");
  if (!confirm("Remove the unlock password? Anyone who can reach Auditor's address will be able to unlock it.")) return;
  try { await changePassword(null); } catch (error) { assign("password-error", error.message); }
});
action("reset-audits", () => {
  byId("reset-form").reset();
  assign("reset-error", "");
  byId("reset-dialog").showModal();
});
action("dismiss-reset", () => byId("reset-dialog").close());
byId("reset-form").addEventListener("submit", async event => {
  event.preventDefault();
  const submit = event.currentTarget.querySelector("[type=submit]");
  submit.disabled = true;
  assign("reset-error", "");
  try {
    const result = await api(historyURL, "DELETE", undefined, {
      "X-Auditor-Confirm": byId("reset-confirmation").value,
    });
    byId("reset-dialog").close();
    selectAudit("");
    byId("history").replaceChildren();
    byId("coverage").replaceChildren();
    assign("model-success", result.status);
    await refresh(true);
  } catch (error) { assign("reset-error", error.message); }
  finally { submit.disabled = false; }
});
const addressFields = [
  ["host", "Local IPv4 address (empty = not used)", "optional-text"], ["port", "Port", "number"],
  ["model", "Model ID", "optional-text"], ["protocol", "Server type", "protocol"],
  ["capacity", "Server capacity (optional)", "optional-number"],
  ["key_file", "Key file in ~/.config/auditor/keys (optional)", "optional-text"],
];
const helperFields = [["lanes", "Requested lanes", "number"], ["enabled", "Enable helper", "checkbox"]];
// Every slot, the primary included, can have quiet hours; they render as one row (From … To …).
const quietFields = [["quiet_start", "From", "optional-time"], ["quiet_end", "To", "optional-time"]];
const modelGroups = [
  ["primary", "Primary model", [...addressFields, ...quietFields]],
  ["helper1", "Helper 1", [...addressFields, ...helperFields, ...quietFields]],
  ["helper2", "Helper 2", [...addressFields, ...helperFields, ...quietFields]],
];
function quietRow(key, values) {
  const row = node("div", "", "quiet-row");
  const title = node("span", "Quiet hours (optional)", "label-text quiet-title");
  title.append(" ", infoButton("quiet-hours"));
  const pair = node("div", "", "quiet-pair");
  for (const [name, caption] of quietFields) {
    const label = node("label", "", "quiet-time");
    label.append(node("span", caption, "quiet-caption"));
    const input = node("input", "");
    input.type = "time";
    input.name = `${key}.${name}`;
    input.value = values[name] || "";
    input.setAttribute("aria-label", `Quiet hours ${caption.toLowerCase()}`);
    label.append(input);
    pair.append(label);
  }
  const clear = node("button", "Clear", "quiet quiet-clear");
  clear.type = "button";
  clear.addEventListener("click", () => { for (const input of pair.querySelectorAll("input")) input.value = ""; });
  pair.append(clear);
  row.append(title, pair);
  return row;
}
const fieldExamples = {host: "e.g. 127.0.0.1 or a private IPv4 address", model: "e.g. the model ID your server lists", key_file: "e.g. primary.key"};
const protocols = [["openai", "OpenAI-compatible"], ["ollama", "Ollama"]];
let discoveredModels = [];
let discoveryRequest = 0;
function renderConfiguredHelpers(values) {
  const rows = modelGroups.filter(([key]) => key !== "primary").map(([key, label]) => {
    const {model, enabled} = values[key];
    const row = node("li", "");
    const on = Boolean(enabled && model);
    row.append(node("strong", label), node("span", model || "Not configured"),
      node("span", on ? "Enabled" : "Disabled", on ? "helper-enabled" : "helper-disabled"));
    return row;
  });
  byId("configured-helpers").replaceChildren(...rows);
}
async function loadConfiguredHelpers() {
  const generation = authGeneration;
  try {
    const values = await api("/api/settings/models");
    if (generation === authGeneration) renderConfiguredHelpers(values);
  } catch {
    if (generation === authGeneration) {
      byId("configured-helpers").replaceChildren(node("li", "Helper settings unavailable."));
    }
  }
}
const fieldInfo = {protocol: "server-type", capacity: "capacity", key_file: "key-file", lanes: "lanes",
  primary_concurrency: "lanes", quiet_start: "quiet-hours"};
function field(name, caption, type, value) {
  const key = fieldInfo[name.split(".").pop()];
  const label = node("label", type === "checkbox" ? caption : "");
  if (type !== "checkbox") {
    const text = node("span", caption, "label-text");
    if (key) text.append(" ", infoButton(key));
    label.append(text);
  }
  const input = node(type === "protocol" ? "select" : "input", "");
  input.name = name;
  if (type === "protocol") {
    for (const [value, text] of protocols) input.add(new Option(text, value));
    input.value = value;
    label.append(input);
    return label;
  }
  input.type = type === "optional-number" ? "number" : type === "optional-text" ? "text" : type === "optional-time" ? "time" : type;
  const field_name = name.split(".").pop();
  if (fieldExamples[field_name]) input.placeholder = fieldExamples[field_name];
  if (type === "checkbox") {
    input.checked = value;
    label.className = "switch-label";
    label.prepend(input);
  } else {
    input.required = !type.startsWith("optional-");
    input.value = value ?? "";
    if (input.type === "number") input.min = 1;
    if (name.endsWith(".port")) input.max = 65535;
    if (name === "primary_concurrency" || name.endsWith(".lanes") || type === "optional-number") {
      input.max = 64;
      input.setAttribute("aria-describedby", "lane-help");
    }
    label.append(input);
  }
  return label;
}
// The lanes each slot will get, from the form as it is (same rule as audits; the server's advertised limit, if
// lower, applies when an audit or qualification starts).
function showLanePlans() {
  const form = byId("model-form").elements;
  for (const group of byId("model-fields").querySelectorAll("fieldset[data-slot]")) {
    const key = group.dataset.slot;
    const value = name => form.namedItem(`${key}.${name}`);
    const requestedInput = key === "primary" ? form.namedItem("primary_concurrency") : value("lanes");
    const requested = Math.max(1, requestedInput?.valueAsNumber || 1);
    const capacity = value("capacity").value ? value("capacity").valueAsNumber : null;
    const ollama = value("protocol").value === "ollama";
    let lanes, why;
    if (!value("host").value || !value("model").value) { lanes = 0; }
    else if (ollama && capacity === null) { lanes = 1; why = "an Ollama server gets one lane unless Server capacity says more"; }
    else {
      const limits = [[requested, "your requested lanes"], [8, "Auditor's limit of 8"]];
      if (capacity !== null) limits.push([capacity, "Server capacity"]);
      [lanes, why] = limits.reduce((low, item) => item[0] < low[0] ? item : low);
    }
    group.querySelector(".lane-plan").textContent = lanes
      ? `Will use up to ${lanes} lane${lanes === 1 ? "" : "s"} (set by ${why}). A lower limit the server advertises applies when an audit or qualification starts.`
      : "Not configured: enter an address and a model ID to use this slot.";
  }
}
byId("model-form").addEventListener("input", () => { if (byId("model-fields").children.length) showLanePlans(); });
byId("model-form").addEventListener("change", () => { if (byId("model-fields").children.length) showLanePlans(); });
let savedBatchSize = 8;
async function openModelSettings() {
  const values = await api("/api/settings/models");
  savedBatchSize = values.batch_size;
  renderConfiguredHelpers(values);
  const groups = modelGroups.map(([key, heading, fields]) => {
    const group = node("fieldset", "");
    group.append(node("legend", heading));
    for (const [name, caption, type] of fields) {
      if (!name.startsWith("quiet_")) group.append(field(key + "." + name, caption, type, values[key][name]));
    }
    if (key === "primary") {
      group.append(field("primary_concurrency", "Requested lanes", "number", values.primary_concurrency));
    }
    group.append(node("p", "", "lane-plan"), quietRow(key, values[key]));
    group.dataset.slot = key;
    return group;
  });
  byId("model-fields").replaceChildren(...groups);
  showLanePlans();
  byId("discovery-picker").hidden = true;
  assign("discovery-status", "");
  assign("model-error", "");
}
action("close-settings", () => openModelSettings().then(() => toast("Changes discarded.")).catch(error => assign("model-error", error.message)));
async function openToolSettings() {
  assign("tool-error", "");
  try {
    const values = await api("/api/settings/tools");
    if (currentSection !== "detection") return;
    toolValues = values;
    for (const input of byId("tool-form").elements) {
      if (!input.name) continue;
      if (input.type === "checkbox") input.checked = values[input.name];
      else if (input.dataset.list) input.value = (values[input.name] || []).join(", ");
      else input.value = values[input.name];
    }
    assign("tool-error", "");
  } catch (error) { assign("tool-error", error.message); }
}
let toolValues = {};
action("close-tool-settings", () => openToolSettings().then(() => toast("Changes discarded.")));
byId("tool-form").addEventListener("submit", async event => {
  event.preventDefault();
  // Start from the saved values so settings edited elsewhere (built-in check switches) are kept.
  const body = {...toolValues};
  for (const input of event.currentTarget.elements) {
    if (!input.name) continue;
    if (input.type === "checkbox") body[input.name] = input.checked;
    else if (input.dataset.list) body[input.name] = input.value.split(",").map(item => item.trim()).filter(Boolean);
    else if (input.type === "number") body[input.name] = input.valueAsNumber;
    else body[input.name] = input.value;
  }
  const button = byId("save-tool-settings");
  button.disabled = true;
  assign("tool-error", "");
  try {
    toolValues = await api("/api/settings/tools", "PUT", body);
    toast("Detection sensitivity saved for the next audit.");
  } catch (error) { assign("tool-error", error.message); }
  finally { button.disabled = false; }
});
action("discover-models", async () => {
  const request = ++discoveryRequest;
  byId("discovery-picker").hidden = true;
  assign("discovery-status", "Checking local model servers…");
  try {
    const result = await api("/api/settings/models/discover", "POST");
    if (request !== discoveryRequest || currentSection !== "models") return;
    discoveredModels = result.items;
    byId("discovered-model").replaceChildren(...discoveredModels.map((item, index) => {
      const limit = item.capacity ? `${item.capacity} advertised lanes` : "capacity unavailable";
      return new Option(`${item.model} · ${item.host}:${item.port} · ${limit}`, index);
    }));
    byId("discovery-picker").hidden = !discoveredModels.length;
    assign("discovery-status", discoveredModels.length ? "Choose a model and a slot, then save your settings."
      : "No models found on the checked local ports. You can enter an endpoint manually.");
  } catch (error) {
    if (request === discoveryRequest) assign("discovery-status", error.message);
  }
});
action("assign-model", () => {
  const choice = discoveredModels[Number(byId("discovered-model").value)];
  if (!choice) return;
  const slot = byId("discovered-slot").value;
  const inputs = byId("model-form").elements;
  for (const name of ["host", "port", "model", "protocol"]) {
    inputs.namedItem(slot + "." + name).value = choice[name];
  }
  inputs.namedItem(slot + ".capacity").value = "";
  const lanes = inputs.namedItem(slot === "primary" ? "primary_concurrency" : slot + ".lanes");
  if (choice.capacity && lanes.valueAsNumber > choice.capacity) lanes.value = choice.capacity;
  if (slot !== "primary") inputs.namedItem(slot + ".enabled").checked = true;
  assign("discovery-status", `Filled ${byId("discovered-slot").selectedOptions[0].textContent}. Save settings to apply.`);
});
byId("model-form").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = byId("save-settings");
  const values = {};
  for (const [key, , fields] of modelGroups) {
    values[key] = {};
    for (const [name, , type] of fields) {
      const input = form.elements.namedItem(key + "." + name);
      if (type === "checkbox") values[key][name] = input.checked;
      else if (input.type === "number") values[key][name] = input.value ? input.valueAsNumber : null;
      else values[key][name] = name === "key_file" ? (input.value.trim() || null) : input.value.trim();
    }
  }
  values.primary_concurrency = form.elements.namedItem("primary_concurrency").valueAsNumber;
  values.batch_size = savedBatchSize;  // deprecated and ignored; kept as saved
  button.disabled = true;
  try {
    renderConfiguredHelpers(await api("/api/settings/models", "PUT", values));
    assign("model-error", "");
    toast("Model settings saved. They apply to the next audit or review resume.");
  } catch (error) { assign("model-error", error.message); }
  finally { button.disabled = false; }
});
const modelReview = byId("model-review");
const modelReviewPreference = "auditor.useLocalModels";
try { modelReview.checked = localStorage.getItem(modelReviewPreference) !== "false"; } catch {}
modelReview.addEventListener("change", () => {
  try { localStorage.setItem(modelReviewPreference, String(modelReview.checked)); } catch {}
});
action("preview", async () => {
  const preview = await api(historyURL + "/preview", "POST");
  const scope = preview.folders == null ? `${preview.count.toLocaleString()} files` : scopeTotals(preview.count, preview.folders);
  assign("preview-count", `${scope} · ${bytes(preview.bytes)}`);
  const warnings = [];
  if (preview.count === 0) warnings.push("The input folder is empty.");
  if (preview.changing) warnings.push("Input metadata is changing. A copy may still be in progress.");
  if (preview.partial) warnings.push("The preview could only inventory part of the input folder.");
  assign("preview-warning", warnings.join(" "));
  assign("preview-model", modelReview.checked ? "Local model review is enabled." : "Run the file scan with local model review turned off.");
  byId("confirm").showModal();
});
action("dismiss", () => byId("confirm").close());
action("start", async () => {
  const result = await api(historyURL, "POST", {model_review: modelReview.checked});
  byId("confirm").close();
  selectAudit(result.id);
  await refresh(true);
});
for (const command of ["cancel", "resume", "finalize"]) {
  action(command, async () => {
    if (command === "finalize" && !window.confirm("Publish a report without completing model review?")) return;
    if (command === "cancel" && !window.confirm("Cancel the current audit?")) return;
    const result = await api(`${historyURL}/${selected}/${command}`, "POST");
    assign("error", result.status);
    await refresh(true);
  });
}
function selectAudit(id) {
  selected = id;
  currentStamp = "";
  category = "";
  findingOffset = 0;
  coverageOffset = 0;
  byId("audit-model-history").open = false;
  byId("findings").replaceChildren();
  byId("finding-panel").hidden = false;
}
function historyPanel(items) {
  const stamp = JSON.stringify([selected, items]);
  if (stamp === historyStamp) return;
  historyStamp = stamp;
  const panel = byId("history");
  panel.replaceChildren();
  for (const item of items) {
    const entry = node("div", "", "audit-history-entry");
    const button = node("button", new Date(item.started).toLocaleString(), "audit-link");
    button.append(node("span", `${item.status} · ${item.scope}`));
    entry.append(button);
    if (item.id === selected) {
      const detail = node("span", "", "audit-link-detail");
      detail.hidden = true;
      button.append(detail);
      const completed = node("ul", "", "audit-history-completed");
      completed.setAttribute("aria-label", "Completed rules-based steps");
      completed.hidden = true;
      entry.append(completed);
    }
    button.setAttribute("aria-current", item.id === selected ? "true" : "false");
    button.addEventListener("click", () => {
      selectAudit(item.id);
      refresh(true).catch(settingsNotice);
    });
    panel.append(entry);
  }
}
function historyDuration(seconds) {
  if (seconds === null || seconds === undefined) return "Unavailable";
  if (seconds < 0.001) return "<1 ms";
  if (seconds < 1) return `${Math.round(seconds * 1000)} ms`;
  if (seconds < 60) return `${seconds.toLocaleString(undefined, { maximumFractionDigits: 1 })} s`;
  const wholeSeconds = Math.round(seconds);
  const hours = Math.floor(wholeSeconds / 3600);
  const minutes = Math.floor((wholeSeconds % 3600) / 60);
  return [hours ? `${hours}h` : "", `${minutes}m`, `${wholeSeconds % 60}s`].filter(Boolean).join(" ");
}
function historyTiming(task) {
  const fields = node("dl", "", "history-task-timing");
  const approximate = task.timing_basis === "inventory" || task.timing_basis === "combined";
  const started = node("dd", task.started ? "" : "Unavailable");
  if (task.started) {
    const date = new Date(task.started);
    const label = node("time", date.toLocaleTimeString());
    label.dateTime = task.started;
    label.title = date.toLocaleString();
    started.append(label);
  }
  fields.append(node("dt", approximate && task.started ? "Approx. start" : "Start time"), started,
    node("dt", task.timing_basis === "combined" ? "Shared scan duration" : "Duration"),
    node("dd", historyDuration(task.duration_seconds)));
  if (task.timing_basis === "measured") fields.title = "Elapsed from the first recorded operation to the last. Tasks can overlap.";
  return fields;
}
function completedHistoryCard(task) {
  const card = node("li", "", "history-task-card");
  card.append(node("strong", `${task.name} complete`), historyTiming(task));
  if (task.tools?.length) {
    const tools = node("ul", "", "history-rule-tools");
    tools.setAttribute("aria-label", "Rule systems");
    for (const tool of task.tools) {
      const box = node("li", "", "history-rule-tool");
      box.append(node("strong", tool.name), node("p", tool.description));
      if (tool.timing_basis === "measured") box.append(historyTiming(tool));
      tools.append(box);
    }
    card.append(tools);
    if (task.tools.every(tool => tool.timing_basis === "unrecorded")) {
      card.append(node("p", "Tool timings unavailable for this audit.", "history-timing-note"));
    }
  }
  return card;
}
function updateHistoryDetail(job) {
  const detail = byId("history").querySelector(".audit-link-detail");
  if (!detail) return;
  const stages = job.stage_progress || [];
  const stage = stages.find(item => item.status === "running") || stages[0];
  const scan = job.total_items ? `${job.processed_items.toLocaleString()} / ${job.total_items.toLocaleString()} inputs scanned` : "";
  const activity = stage
    ? [stage.name, stage.total && stage.unit !== "inputs"
      ? `${stage.completed.toLocaleString()} / ${stage.total.toLocaleString()} ${stage.unit}` : ""].filter(Boolean).join(" · ")
    : job.report ? "Word report ready" : "";
  const text = [activity, scan].filter(Boolean).join(" · ");
  if (detail.textContent !== text) detail.textContent = text;
  detail.hidden = !text;

  const completed = byId("history").querySelector(".audit-history-completed");
  const tasks = job.rule_step_details?.length ? job.rule_step_details : (job.completed_rule_steps || []).map(name => ({name}));
  const version = JSON.stringify(tasks);
  if (completed.dataset.version !== version) {
    completed.dataset.version = version;
    completed.replaceChildren(...tasks.map(completedHistoryCard));
  }
  completed.hidden = !tasks.length;
}
function statusPanel(job) {
  const focusedCategory = document.activeElement?.dataset.category;
  auditInput = job.scope === "Auditor/Target" ? "Target" : "Fixture input";
  assign("audit-date", job.scope + " · " + new Date(job.started).toLocaleString());
  assign("audit-status", job.status);
  const scope = byId("scope-totals");
  scope.hidden = job.total_files == null || job.total_folders == null;
  if (!scope.hidden) scope.textContent = `Audit scope · ${scopeTotals(job.total_files, job.total_folders)}`;
  const modelPending = job.pending_model_evidence ? `${job.pending_model_evidence.toLocaleString()} finding groups await model review.` : "";
  assign("review-summary", job.review_summary || "");
  const comparison = job.comparison;
  assign("comparison", comparison ? `Compared with the previous audit: ${comparison.new.toLocaleString()} new, ${comparison.fixed.toLocaleString()} fixed, ${comparison.unchanged.toLocaleString()} unchanged.` : "");
  byId("hidden-toggle").textContent = `Hidden as placeholder (${(job.hidden_count || 0).toLocaleString()})`;
  const note = job.phases.includes("model review") && job.review_note.includes("canceled")
    ? "Reviewing saved findings." : job.review_note;
  assign("review-note", [note, modelPending, ...job.errors].filter(Boolean).join(" "));
  const activity = (job.model_activity || []).map(item => {
    const row = node("div", "", "model-activity-row");
    const details = node("div", "");
    details.append(node("strong", item.model), node("p", item.task));
    const seconds = value => value.toLocaleString(undefined, {maximumFractionDigits: 3});
    let average = "No measured observations";
    if (item.effective_seconds_per_observation !== null && item.effective_seconds_per_observation !== undefined) {
      average = `${seconds(item.effective_seconds_per_observation)} s / observation`;
      if (item.lanes > 1 && item.average_seconds_per_observation !== null)
        average += ` (${item.lanes} lanes, ${seconds(item.average_seconds_per_observation)} s per request)`;
    } else if (item.average_seconds_per_observation !== null) {
      average = `${seconds(item.average_seconds_per_observation)} s per request`;
    }
    row.append(details, node("span", average, "model-timing"));
    return row;
  });
  byId("model-activity").replaceChildren(...activity);
  const stages = (job.stage_progress || []).map(stage => {
    const row = node("div", "", `stage stage-${stage.status}`);
    const line = node("div", "", "stage-heading");
    let timing = "Estimating time";
    if (stage.status === "done") timing = "Done";
    else if (stage.status === "waiting") timing = stage.note || "Waiting";
    else if (stage.status === "unavailable" || stage.status === "incomplete") timing = stage.note || "Did not finish";
    else if (stage.note) timing = stage.note;
    else if (stage.eta_seconds !== null) {
      const minutes = Math.floor(stage.eta_seconds / 60);
      const seconds = stage.eta_seconds % 60;
      timing = `~${minutes ? minutes + "m " : ""}${seconds}s remaining`;
    } else if (stage.total && stage.completed >= stage.total) {
      timing = "Wrapping up";
    } else if (!stage.total) {
      timing = "In progress";
    }
    line.append(node("strong", stage.name), node("span", timing));
    const track = node("progress", "");
    track.setAttribute("aria-label", stage.name);
    if (stage.status === "done") { track.max = 1; track.value = 1; }
    else if (stage.status !== "running") { track.max = 1; track.value = 0; }
    else if (stage.total) { track.max = stage.total; track.value = Math.min(stage.completed, stage.total); }
    row.append(line, track);
    if (stage.total && stage.status !== "waiting") {
      const count = stage.unit === "bytes" ? `${bytes(stage.completed)} / ${bytes(stage.total)} read`
        : `${stage.completed.toLocaleString()} / ${stage.total.toLocaleString()} ${stage.unit}`;
      row.append(node("small", [count, stage.secondary].filter(Boolean).join(" · ")));
    }
    if (stage.active?.length) {
      const reading = stage.active.map(item => `${item.path}${item.files > 1 ? ` and ${item.files - 1} more` : ""} (${bytes(item.bytes)}, ${item.seconds} s)`);
      row.append(node("p", `Still reading: ${reading.join("; ")}`, "filter-help still-reading"));
    }
    const used = (stage.components || []).filter(part => part.share > 0);
    if (used.length) {
      const breakdown = node("div", "", "stage-components");
      breakdown.append(node("p", "Working time by step (every file goes through these steps in the same pass; this shows where the time went, not progress):", "filter-help"));
      const strip = node("div", "", "time-strip");
      const legend = node("div", "", "time-legend");
      used.forEach((part, index) => {
        const percent = part.share * 100;
        const shown = percent < 1 ? "<1%" : `${Math.round(percent)}%`;
        const segment = node("span", "", `time-${index % 6}`);
        segment.style.width = `${percent}%`;
        segment.title = `${part.name}: ${shown}`;
        strip.append(segment);
        const entry = node("span", "", "time-entry");
        entry.title = part.description;
        entry.append(node("i", "", `time-${index % 6}`), document.createTextNode(
          `${part.name} ${shown} · ${part.checked.toLocaleString()} ${part.checked === 1 ? "part" : "parts"}`));
        legend.append(entry);
      });
      breakdown.append(strip, legend);
      row.append(breakdown);
    }
    return row;
  });
  byId("stage-progress").replaceChildren(...stages);
  // While stages are shown, the file scan stage carries these counts.
  assign("progress-text", stages.length ? "" : `${job.processed_items} / ${job.total_items} inputs · ${bytes(job.processed_bytes)} / ${bytes(job.total_bytes)} scanned`);
  const models = Object.entries(job.models);
  byId("audit-model-history").hidden = !models.length;
  byId("models").replaceChildren(...models.map(([name, value]) => node("li", `${name} · ${value}`)));
  const download = byId("download");
  download.hidden = !job.report;
  download.textContent = job.phases.length ? "Download checkpoint report" : "Download Word report";
  download.href = `${historyURL}/${job.id}/report`;
  byId("cancel").hidden = !["Running", "Reviewing", "Preparing"].includes(job.status);
  byId("resume").hidden = job.status !== "Incomplete";
  byId("finalize").hidden = job.status !== "Incomplete";
  const container = byId("categories");
  container.replaceChildren();
  for (const name of ["Security", "PHI", "PII", "Secrets"]) {
    const stats = job.counts.filter(row => row.category === name);
    const total = stats.reduce((sum, row) => sum + row.count, 0);
    const button = node("button", "");
    button.dataset.category = name;
    button.setAttribute("aria-pressed", name === category ? "true" : "false");
    const files = job.affected_files?.[name] || 0;
    button.append(node("strong", name), node("div", `${files.toLocaleString()} affected ${files === 1 ? "file" : "files"}`, "file-count"),
      node("span", `${total.toLocaleString()} ${total === 1 ? "finding" : "findings"}`, "instance-count"),
      ...stats.map(row => node("span", `${row.count.toLocaleString()} ${row.severity}`)));
    button.addEventListener("click", () => {
      category = category === name ? "" : name;
      findingOffset = 0;
      for (const other of container.children) other.setAttribute("aria-pressed", String(other.dataset.category === category));
      byId("findings").replaceChildren();
      showFindings().catch(settingsNotice);
    });
    container.append(button);
    if (name === focusedCategory) button.focus();
  }
}
function listingLocation(item) {
  return [item.path || "(input root)", item.member, item.line ? `line ${item.line}` : "", item.column].filter(Boolean).join(" · ");
}
function sourcePath(path, root) {
  if (!path || path === "(input root)") return root;
  if (path === "Relative source path unavailable") return path;
  return `${root}/${path}`;
}
function violationRow(item, auditID, filePath, root) {
  const issue = node("article", "", "violation");
  const label = node("div", "", "violation-title");
  label.append(node("strong", item.title), node("span", item.verdict_label, `verdict verdict-${item.verdict}`),
    node("span", `${item.category} · ${item.severity} · ${item.count.toLocaleString()} ${item.count === 1 ? "occurrence" : "occurrences"}`, item.severity));
  const fields = node("dl", "");
  const locationPrefix = filePath + " · ";
  if (item.location.startsWith(locationPrefix)) {
    fields.append(node("dt", "Finding location"), node("dd", item.location.slice(locationPrefix.length)));
  }
  const decided = item.verdict_source === "rules" ? "Rules" : item.verdict_source === "operator" ? "Operator" : item.verdict_source.replace(/^model:/, "Model ");
  const rows = [["Verdict", `${item.verdict_label} · decided by ${decided}${item.verdict_reason ? " · " + item.verdict_reason : ""}`],
                ["Why it matters", item.rationale], ["Counts", item.counts], ["Masked examples", item.example],
                ["Detected by", `${item.source} · ${item.confidence} confidence`], ["Recommended action", item.remediation]];
  if (item.agreement !== null && item.agreement !== undefined) rows.splice(1, 0, ["Second opinion", item.agreement ? "The primary model agreed with the first model." : "The primary model disagreed; its verdict stands."]);
  if (item.related) rows.push(["Correlated", `${item.related} related finding(s) in other files`]);
  if (item.approximate) rows.push(["Coverage", "Approximate: found in the readable strings of a database file."]);
  for (const [heading, value] of rows) {
    if (value) fields.append(node("dt", heading), node("dd", value));
  }
  const original = node("div", "", "original-evidence");
  const reveal = node("button", "Check original example", "quiet sample-button");
  reveal.type = "button";
  reveal.addEventListener("click", async () => {
    if (original.childElementCount) {
      original.replaceChildren();
      reveal.textContent = "Check original example";
      return;
    }
    reveal.disabled = true;
    const checking = node("p", item.deep ? "Restoring a temporary database copy to verify the example…" :
      "Checking the saved audit’s source…");
    original.append(checking);
    const isViewing = () => original.firstChild === checking && issue.isConnected
      && issue.closest("details").open && auditID === selected && csrf;
    try {
      const result = await api(`${historyURL}/${auditID}/findings/${item.finding_id}/original`, "POST");
      if (!isViewing()) return;
      original.replaceChildren();
      for (const match of result.items) {
        const sample = node("div", "", "original-example");
        const location = [match.path !== filePath ? sourcePath(match.path, root) : "", match.member,
          match.line ? `line ${match.line}` : ""].filter(Boolean).join(" · ");
        if (match.value || match.excerpt) {
          sample.append(node("strong", match.column || (match.value ? "Original value" : "Original excerpt")));
          sample.append(node("pre", match.value || match.excerpt));
          if (match.value && match.excerpt && match.excerpt !== match.value) {
            const context = node("details", "", "example-context");
            context.append(node("summary", "Source excerpt"), node("pre", match.excerpt));
            sample.append(context);
          }
        }
        if (match.detail) sample.append(node("p", match.detail));
        if (location) sample.append(node("div", location, "example-location"));
        original.append(sample);
      }
      if (result.missing || !result.items.length) {
        original.append(node("p", item.deep
          ? "Unable to verify the saved example. Check that the original database backup is still at the audited path and contains the same values."
          : "An original example could not be matched in the saved audit’s source. The file may have moved or changed."));
      }
    } catch (error) {
      if (isViewing()) {
        original.replaceChildren(node("p", error.message, "notice"));
      }
    } finally {
      reveal.disabled = false;
      reveal.textContent = original.childElementCount ? "Hide original example" : "Check original example";
    }
  });
  const tools = node("div", "", "verdict-actions");
  const status = node("p", "", "filter-help");
  const verdictButton = (text, handler) => {
    const button = node("button", text, "quiet");
    button.type = "button";
    button.addEventListener("click", async () => {
      button.disabled = true;
      try { status.textContent = await handler(); await refresh(true); }
      catch (error) { status.textContent = error.message; }
      finally { button.disabled = false; }
    });
    return button;
  };
  if (item.verdict !== "placeholder" && item.verdict !== "not_sensitive" && !["vendor-key", "private-key"].includes(item.rule)) {
    tools.append(verdictButton("Mark as false positive", async () => {
      const reason = window.prompt("Why is this a false positive? Future audits will hide matching values.");
      if (!reason) return "";
      const rule = await api(`${historyURL}/${auditID}/findings/${item.finding_id}/suppress`, "POST", {reason, verdict: "placeholder", scope: "value"});
      return `Saved false-positive rule for ${rule.rule}.`;
    }));
  }
  if (item.verdict !== "real") {
    tools.append(verdictButton("Confirm real", async () => {
      const reason = window.prompt("Reason for confirming this finding as real?", "Verified by operator");
      if (!reason) return "";
      return (await api(`${historyURL}/${auditID}/findings/${item.finding_id}/verdict`, "POST", {verdict: "real", reason})).status;
    }));
  }
  issue.append(label, fields, reveal, original, tools, status);
  return issue;
}
function clearOriginals(details) {
  for (const original of details.querySelectorAll(".original-evidence")) original.replaceChildren();
  for (const button of details.querySelectorAll(".sample-button")) button.textContent = "Check original example";
}
function findingRow(item, auditID) {
  const details = node("details", "", "row file-row");
  details.dataset.finding = item.file_key;
  details.dataset.version = JSON.stringify(item);
  const heading = node("summary", "");
  const name = item.filename || (item.path === "(input root)" ? auditInput : "Filename unavailable");
  heading.append(node("span", name, "file-path"),
    node("span", `${item.severity.toUpperCase()} · ${item.count.toLocaleString()} ${item.count === 1 ? "finding" : "findings"}`, `file-meta ${item.severity}`));
  const path = node("dl", "", "finding-path");
  path.append(node("dt", "File path"), node("dd", sourcePath(item.path, auditInput)));
  if (item.member) path.append(node("dt", "Member"), node("dd", item.member));
  details.append(heading, path, ...item.issues.map(issue => violationRow(issue, auditID, item.path, auditInput)));
  details.addEventListener("toggle", () => { if (!details.open) clearOriginals(details); });
  return details;
}
function pagination(prefix, offset, total) {
  assign(prefix + "-page", total ? `${offset + 1}–${Math.min(offset + pageSize, total)} of ${total}` : "0 results");
  byId(prefix + "-prev").disabled = offset === 0;
  byId(prefix + "-next").disabled = offset + pageSize >= total;
}
async function showFindings() {
  if (!selected) return;
  const id = selected, request = ++findingRequest;
  const query = new URLSearchParams({offset: findingOffset, limit: pageSize});
  if (category) query.set("category", category);
  for (const filter of filters) if (byId(filter).value) query.set(filter, byId(filter).value);
  const result = await api(`${historyURL}/${id}/affected-files?${query}`);
  if (id !== selected || request !== findingRequest) return;
  const list = byId("findings");
  assign("findings-scope", category || "All categories");
  if (!result.items.length) {
    list.replaceChildren(node("p", "No files match these filters.", "filter-help"));
    pagination("f", findingOffset, result.total);
    return;
  }
  const existing = new Map([...list.children].map(row => [row.dataset.finding, row]));
  const rows = result.items.map(item => {
    const old = existing.get(item.file_key);
    if (old?.dataset.version === JSON.stringify(item)) return old;
    const row = findingRow(item, id);
    row.open = Boolean(old?.open);
    return row;
  });
  if (rows.length !== list.children.length || rows.some((row, index) => row !== list.children[index])) {
    list.replaceChildren(...rows);
  }
  pagination("f", findingOffset, result.total);
}
async function showCoverage() {
  const id = selected, request = ++coverageRequest;
  const query = new URLSearchParams({offset: coverageOffset, limit: pageSize, gaps_only: byId("gaps").checked});
  const result = await api(`${historyURL}/${id}/coverage?${query}`);
  if (id !== selected || request !== coverageRequest) return;
  byId("coverage").replaceChildren(...result.items.map(row => {
    const item = node("article", "", "row");
    item.append(node("strong", listingLocation(row)), node("p", [row.status, row.kind, ...row.reasons].filter(Boolean).join(" · ")));
    return item;
  }));
  pagination("c", coverageOffset, result.total);
}
byId("hidden-toggle").addEventListener("click", () => {
  byId("verdict").value = byId("verdict").value === "hidden" ? "visible" : "hidden";
  findingOffset = 0; showFindings().catch(settingsNotice);
});
let qualificationTimer = 0;
function renderQualification(data) {
  const body = byId("qualification-body");
  const run = data.run;
  const running = run?.status === "running";
  const button = byId("qualification-run");
  button.disabled = running || !data.configured;
  button.textContent = data.available ? "Run qualification again" : "Run qualification";
  const progress = byId("qualification-progress");
  progress.hidden = !running;
  if (running && run.total) { progress.max = run.total; progress.value = run.done; } else progress.removeAttribute("value");
  let status = "";
  if (!data.configured) status = "Configure a primary model in Settings → Models first.";
  else if (running) status = `${run.message || "Running"}${run.total ? ` · ${run.done.toLocaleString()} / ${run.total.toLocaleString()} test items` : ""}`;
  else if (run?.status === "failed") status = `The last run did not finish: ${run.message}.`;
  assign("qualification-status", status);
  body.replaceChildren();
  if (!data.available) {
    body.append(node("p", "No qualification results on this installation yet, so audits use the rules alone. Run qualification once your model servers are set up."));
    return;
  }
  const corpus = data.corpus_items ? `${data.corpus_items.toLocaleString()} from your own test corpus, the rest built in` : "all built in";
  body.append(node("p", `Test set: ${data.set_size.toLocaleString()} labeled items (${corpus}) · last run ${new Date(data.generated).toLocaleString()}`, "filter-help"));
  const table = node("table", "", "qualification-table");
  const head = node("tr", "");
  for (const [title, key] of [["Model"], ["Finding type", "categories"], ["Test items"], ["Hides only fake data", "qualification-precision"],
    ["Keeps real issues", "qualification-recall"], ["Usable answers", "qualification-valid"], ["Seconds per item", "qualification-seconds"],
    ["Used in audits"]]) {
    const th = node("th", title);
    if (key) th.append(" ", infoButton(key));
    head.append(th);
  }
  table.append(head);
  const pct = value => value === null || value === undefined ? "—" : `${(value * 100).toFixed(1)}%`;
  for (const [name, entry] of Object.entries(data.models)) {
    const stale = !entry.in_use;
    const label = node("td", "");
    label.append(node("strong", name), node("span", entry.model || "", "model-id"));
    if (stale) label.append(node("span", entry.current_model ? `Not used: this slot now runs ${entry.current_model}. Run qualification again.` : "Not used: this slot is not configured.", "stale-note"));
    if (entry.error) {
      const tr = node("tr", "", stale ? "stale-row" : "");
      const cell = node("td", `Could not be tested: ${entry.error}`);
      cell.colSpan = 7;
      tr.append(label, cell);
      table.append(tr);
      continue;
    }
    const kinds = Object.entries(entry.task_types || {});
    kinds.forEach(([kind, row], index) => {
      const tr = node("tr", "", stale ? "stale-row" : "");
      if (index === 0) { label.rowSpan = kinds.length; tr.append(label); }
      const used = row.qualified && !stale ? "Yes" : stale ? "No (model changed)" : `No: ${row.reason}`;
      tr.append(node("td", data.task_labels[kind] || kind), node("td", `${row.items} (${row.real_items} real, ${row.placeholder_items} fake)`),
        node("td", pct(row.precision_placeholder)), node("td", pct(row.recall_real)), node("td", pct(row.valid_json_rate)),
        node("td", itemSeconds(row, entry.lanes)), node("td", used, row.qualified && !stale ? "qualified-yes" : "qualified-no"));
      table.append(tr);
    });
  }
  body.append(table);
}
function itemSeconds(row, lanes) {
  if (row.mean_seconds === null || row.mean_seconds === undefined) return "—";
  if (row.effective_seconds === undefined || row.effective_seconds === null)
    return `${row.mean_seconds} per request${lanes > 1 ? ` (${lanes} lanes; run again to measure per item)` : ""}`;
  return lanes > 1 ? `${row.effective_seconds} (${lanes} lanes, ${row.mean_seconds} per request)` : String(row.effective_seconds);
}
async function refreshQualification() {
  clearTimeout(qualificationTimer);
  const data = await api("/api/settings/qualification");
  renderQualification(data);
  if (data.run?.status === "running" && currentSection === "qualification") qualificationTimer = setTimeout(() => refreshQualification().catch(() => {}), 2000);
}
async function openQualification() {
  assign("qualification-error", "");
  byId("qualification-body").replaceChildren();
  await refreshQualification();
}
action("qualification-run", async () => {
  assign("qualification-error", "");
  try {
    await api("/api/settings/qualification/run", "POST");
    await refreshQualification();
  } catch (error) { assign("qualification-error", error.message); }
});
function ruleSwitch(checked, label, onChange) {
  const wrap = node("label", "", "rule-switch");
  const input = node("input", "");
  const state = node("span", checked ? "On" : "Off");
  input.type = "checkbox";
  input.checked = checked;
  input.setAttribute("role", "switch");
  input.setAttribute("aria-label", label);
  input.addEventListener("change", async () => {
    input.disabled = true;
    try { await onChange(input.checked); } catch { input.checked = !input.checked; }
    finally { input.disabled = false; state.textContent = input.checked ? "On" : "Off"; }
  });
  wrap.append(input, state);
  return wrap;
}
function suppressionNotice(error) { assign("suppressions-error", error.message); }
async function loadSuppressions() {
  const data = await api("/api/settings/suppressions");
  byId("builtin-body").replaceChildren(...data.builtin.map(check => {
    const row = node("article", "", "rule-row" + (check.enabled ? "" : " off"));
    const text = node("div", "");
    text.append(node("strong", check.title), node("p", check.description));
    const toggle = ruleSwitch(check.enabled, check.title, async enabled => {
      try {
        await api(`/api/settings/builtin-checks/${check.id}`, "PUT", {enabled});
        row.classList.toggle("off", !enabled);
        assign("suppressions-error", "");
      } catch (error) { suppressionNotice(error); throw error; }
    });
    row.append(toggle, text, node("span", ""));
    return row;
  }));
  byId("suppressions-body").replaceChildren(...(data.items.length ? data.items.map(rule => {
    const row = node("article", "", "rule-row" + (rule.enabled ? "" : " off"));
    const text = node("div", "");
    const where = rule.path || rule.pattern || "*";
    text.append(node("strong", `${rule.title || rule.rule} · ${where === "*" ? "every file" : where}${rule.column ? " · column " + rule.column : ""}`),
      node("p", [rule.verdict === "not_sensitive" ? "Not sensitive" : "Placeholder", rule.reason,
                 rule.values ? `${rule.values} specific value(s)` : "all values",
                 rule.origin === "settings" ? "added in Settings" : "from a finding",
                 new Date(rule.created).toLocaleDateString()].join(" · ")));
    const toggle = ruleSwitch(rule.enabled, "Rule " + rule.title, async enabled => {
      try {
        await api(`/api/settings/suppressions/${rule.id}`, "PATCH", {enabled});
        row.classList.toggle("off", !enabled);
        assign("suppressions-error", "");
      } catch (error) { suppressionNotice(error); throw error; }
    });
    const remove = node("button", "Delete", "quiet");
    remove.type = "button";
    remove.addEventListener("click", async () => {
      if (!window.confirm("Delete this false-positive rule?")) return;
      try { await api(`/api/settings/suppressions/${rule.id}`, "DELETE"); await loadSuppressions(); }
      catch (error) { suppressionNotice(error); }
    });
    const tools = node("div", "", "actions");
    tools.append(remove);
    row.append(toggle, text, tools);
    return row;
  }) : [node("p", "No rules yet. Use Mark as false positive on a finding, or add one below.", "filter-help")]));
  const family = byId("suppression-family");
  const previous = family.value;
  ruleFamilies = new Map(data.families.map(item => [JSON.stringify([item.rule, item.custom_id || null]), item]));
  family.replaceChildren(...data.families.map(item => new Option(item.title, JSON.stringify([item.rule, item.custom_id || null]))));
  if ([...family.options].some(option => option.value === previous)) family.value = previous;
  showRuleExamples();
}
let ruleFamilies = new Map();
// Each field's example text follows the chosen finding type.
function showRuleExamples() {
  const form = byId("suppression-form");
  const examples = ruleFamilies.get(form.elements.namedItem("family").value)?.examples;
  if (!examples) return;
  for (const name of ["path_pattern", "values", "column", "reason"]) form.elements.namedItem(name).placeholder = examples[name];
  form.elements.namedItem("values").closest("label").classList.toggle("not-used", !examples.uses_values);
  form.elements.namedItem("column").closest("label").classList.toggle("not-used", !examples.uses_column);
}
function ruleDraft(form, raw = false) {
  const [rule, customId] = JSON.parse(form.elements.namedItem("family").value || "[\"\", null]");
  const lines = form.elements.namedItem("values").value.split("\n").filter(line => line.trim()).map(line => raw ? line : line.trim());
  return {rule, custom_id: customId, path_pattern: form.elements.namedItem("path_pattern").value.trim() || "*",
          values: lines, column: form.elements.namedItem("column").value.trim() || null,
          verdict: form.elements.namedItem("verdict").value, reason: form.elements.namedItem("reason").value.trim()};
}
function addRuleValue(value, chip) {
  const field = byId("suppression-form").elements.namedItem("values");
  const lines = field.value.split("\n").filter(line => line.trim());
  if (!lines.some(line => line.trim().toLowerCase() === value.trim().toLowerCase())) {
    lines.push(value);
    field.value = lines.join("\n");
  }
  chip.classList.add("added");
  chip.title = "Added to Only these values; test again to see the effect";
}
function clearRuleTest() {
  byId("rule-test-result").hidden = true;
  byId("rule-test-result").replaceChildren();
}
function showRuleTest(result) {
  const box = byId("rule-test-result");
  box.className = "rule-test " + result.status;
  const label = {ok: "Works as intended", warning: "Check before saving", error: "Fix before saving"}[result.status];
  const parts = [node("h4", label), node("p", result.summary)];
  for (const [title, items] of [["Problems", result.problems], ["Warnings", result.warnings], ["Notes", result.notes]]) {
    if (!items.length) continue;
    const list = node("ul", "");
    list.append(...items.map(item => node("li", item)));
    parts.push(node("strong", title), list);
  }
  const sample = result.sample;
  if (sample && sample.target_files) {
    const counts = [`Target: ${sample.target_files.toLocaleString()} files`, `matching the path: ${sample.matching_files.toLocaleString()}`];
    if (sample.files_with_values !== null && sample.files_with_values !== undefined) counts.push(`containing your values: ${sample.files_with_values.toLocaleString()}`);
    counts.push(`scanned: ${sample.scanned_files.toLocaleString()}`, `findings of this type: ${sample.family_findings.toLocaleString()}`, `would hide: ${sample.would_hide.toLocaleString()}`);
    parts.push(node("p", counts.join(" · "), "filter-help"));
    if (sample.detected_values.length) {
      parts.push(node("strong", "Detected values in the sample"),
        node("p", "Exactly as found. A listed value must equal one of these (letter case and surrounding spaces aside). Click a value to add it to Only these values.", "filter-help"));
      const chips = node("div", "", "value-chips");
      chips.append(...sample.detected_values.map(item => {
        const chip = node("button", item.value, "value-chip" + (item.listed ? " listed" : ""));
        chip.type = "button";
        chip.title = `${item.type} · in ${item.findings} sampled finding(s)` + (item.listed ? " · matches a listed value" : " · click to add to the values");
        chip.addEventListener("click", () => addRuleValue(item.value, chip));
        return chip;
      }));
      parts.push(chips);
    }
    if (sample.examples.length) {
      const table = node("table", "", "rule-test-table");
      const head = node("tr", "");
      head.append(...["", "File", "Type", "Column", "Detected values", "Verdict now"].map(text => node("th", text)));
      table.append(head, ...sample.examples.map(row => {
        const line = node("tr", "", row.hidden ? "hidden-row" : "kept-row");
        const cell = node("td", "");
        if (row.values.length) {
          cell.append(...row.values.map(item => {
            const value = node("button", item.value, "value-chip" + (item.listed ? " listed" : ""));
            value.type = "button";
            value.title = (item.line ? `Line ${item.line}` : "") + (item.listed ? " · matches a listed value" : " · click to add to the values");
            value.addEventListener("click", () => addRuleValue(item.value, value));
            return value;
          }));
          if (row.distinct > row.values.length) cell.append(node("span", ` +${(row.distinct - row.values.length).toLocaleString()} more`, "muted"));
        } else {
          cell.append(node("span", row.example ? `${row.example} (no single value to match)` : "No single value to match", "muted"));
        }
        line.append(node("td", row.hidden ? "Hidden" : "Kept"), node("td", row.path + (row.line ? `:${row.line}` : "")), node("td", row.type),
          node("td", row.column || "—"), cell, node("td", (row.verdict || "").replace("_", " ")));
        return line;
      }));
      parts.push(table);
    }
  }
  box.replaceChildren(...parts);
  box.hidden = false;
}
async function openRules() { assign("suppressions-error", ""); await loadSuppressions(); }
byId("suppression-family").addEventListener("change", () => { showRuleExamples(); clearRuleTest(); });
byId("suppression-form").addEventListener("input", clearRuleTest);
action("rule-help-button", () => byId("rule-help-dialog").showModal());
action("suppression-test", async () => {
  const button = byId("suppression-test");
  button.textContent = "Testing…";
  assign("suppressions-error", "");
  try { showRuleTest(await api("/api/settings/suppressions/test", "POST", ruleDraft(byId("suppression-form"), true))); }
  catch (error) { suppressionNotice(error); }
  finally { button.textContent = "Test rule"; }
});
byId("suppression-form").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const body = ruleDraft(form);
  const button = byId("suppression-save");
  button.disabled = true;
  try {
    await api("/api/settings/suppressions", "POST", body);
    form.reset();
    clearRuleTest();
    assign("suppressions-error", "");
    await loadSuppressions();
  } catch (error) { suppressionNotice(error); }
  finally { button.disabled = false; }
});
// Custom patterns
let editingPattern = "";
const customHelp = {
  exact: "Exact values match whole words, ignoring case unless you choose otherwise; any spacing between words matches.",
  format: "# is a digit, @ is a letter, * is a letter or digit, {6} or {6,8} repeats the previous token, \\ makes the next character literal. Other characters match themselves. Example: MRN-####### or @@#{6,8}.",
  regex: "An RE2 regular expression (no look-around or back-references). The whole match is reported. Example: \\bPT[0-9]{8}\\b.",
};
function customKind() {
  const kind = byId("custom-kind").value;
  byId("custom-values-label").hidden = kind !== "exact";
  byId("custom-pattern-label").hidden = kind === "exact";
  byId("custom-pattern-label").querySelector("input").placeholder = kind === "format" ? "e.g. MRN-#######" : "e.g. \\bPT[0-9]{8}\\b";
  assign("custom-help", customHelp[kind]);
}
byId("custom-kind").addEventListener("change", customKind);
function customBody() {
  const form = byId("custom-form").elements;
  const kind = form.namedItem("kind").value;
  return {
    name: form.namedItem("name").value.trim(), kind,
    values: kind === "exact" ? form.namedItem("values").value.split("\n").map(line => line.trim()).filter(Boolean) : [],
    pattern: kind === "exact" ? null : form.namedItem("pattern").value,
    category: form.namedItem("category").value, severity: form.namedItem("severity").value,
    verdict: form.namedItem("verdict").value, case_sensitive: form.namedItem("case_sensitive").checked,
    enabled: form.namedItem("enabled").checked,
  };
}
function resetCustomForm() {
  editingPattern = "";
  byId("custom-form").reset();
  clearPatternTest();
  assign("custom-error", "");
  assign("custom-editor-title", "Add a pattern");
  assign("custom-save", "Save pattern");
  customKind();
}
function editPattern(item) {
  resetCustomForm();
  editingPattern = item.id;
  const form = byId("custom-form").elements;
  for (const name of ["name", "kind", "category", "severity", "verdict"]) form.namedItem(name).value = item[name];
  form.namedItem("values").value = item.values.join("\n");
  form.namedItem("pattern").value = item.pattern || "";
  form.namedItem("case_sensitive").checked = item.case_sensitive;
  form.namedItem("enabled").checked = item.enabled;
  assign("custom-editor-title", `Edit “${item.name}”`);
  assign("custom-save", "Save changes");
  customKind();
  byId("custom-editor").open = true;
  form.namedItem("name").focus();
}
async function loadCustomPatterns() {
  const data = await api("/api/settings/custom-patterns");
  byId("custom-body").replaceChildren(...(data.items.length ? data.items.map(item => {
    const row = node("article", "", "rule-row" + (item.enabled ? "" : " off"));
    const text = node("div", "");
    const what = item.kind === "exact" ? `${item.values.length} exact ${item.values.length === 1 ? "value" : "values"}`
      : `${item.kind === "format" ? "Format" : "Regular expression"} ${item.pattern}`;
    text.append(node("strong", item.name),
      node("p", [what, item.category, item.severity, item.verdict === "real" ? "Real" : "Needs review",
                 item.case_sensitive ? "case-sensitive" : "any case"].join(" · ")));
    const toggle = ruleSwitch(item.enabled, "Pattern " + item.name, async enabled => {
      try {
        await api(`/api/settings/custom-patterns/${item.id}`, "PUT", {...item, id: undefined, created: undefined, enabled});
        item.enabled = enabled;
        row.classList.toggle("off", !enabled);
        assign("custom-list-error", "");
      } catch (error) { assign("custom-list-error", error.message); throw error; }
    });
    const edit = node("button", "Edit", "quiet");
    edit.type = "button";
    edit.addEventListener("click", () => editPattern(item));
    const remove = node("button", "Delete", "quiet");
    remove.type = "button";
    remove.addEventListener("click", async () => {
      if (!window.confirm(`Delete the custom pattern “${item.name}”?`)) return;
      try {
        await api(`/api/settings/custom-patterns/${item.id}`, "DELETE");
        if (editingPattern === item.id) resetCustomForm();
        await loadCustomPatterns();
      } catch (error) { assign("custom-list-error", error.message); }
    });
    const tools = node("div", "", "actions");
    tools.append(edit, remove);
    row.append(toggle, text, tools);
    return row;
  }) : [node("p", "No custom patterns yet.", "filter-help")]));
}
async function openPatterns() {
  assign("custom-list-error", "");
  resetCustomForm();
  await loadCustomPatterns();
}
action("custom-cancel", resetCustomForm);
function clearPatternTest() {
  byId("custom-test-result").hidden = true;
  byId("custom-test-result").replaceChildren();
}
function highlighted(example) {
  const cell = node("td", "", "match-line");
  cell.append(document.createTextNode(example.text.slice(0, example.start)), node("mark", example.text.slice(example.start, example.end)),
    document.createTextNode(example.text.slice(example.end)));
  return cell;
}
function showPatternTest(result) {
  const box = byId("custom-test-result");
  box.className = "rule-test " + result.status;
  const label = {ok: "Works as intended", warning: "Check before saving", error: "Fix before saving"}[result.status];
  const parts = [node("h4", label), node("p", result.summary)];
  for (const [title, items] of [["Problems", result.problems], ["Warnings", result.warnings], ["Notes", result.notes]]) {
    if (!items.length) continue;
    const list = node("ul", "");
    list.append(...items.map(item => node("li", item)));
    parts.push(node("strong", title), list);
  }
  const sample = result.sample;
  if (sample && sample.target_files) {
    const counts = [`Target: ${sample.target_files.toLocaleString()} files`, `text searched: ${sample.searched_files.toLocaleString()}${sample.search_complete ? "" : " (stopped early)"}`,
      `files with matches: ${sample.files_with_matches.toLocaleString()}`, `matches: ${sample.matches.toLocaleString()}`,
      `audit engine scanned: ${sample.scanned_files.toLocaleString()}`, `confirmed in: ${sample.audit_findings.toLocaleString()}`];
    parts.push(node("p", counts.join(" · "), "filter-help"));
    if (sample.values.length) {
      parts.push(node("strong", "Matched values"), node("p", "Exactly as found, most frequent first.", "filter-help"));
      const chips = node("div", "", "value-chips");
      chips.append(...sample.values.map(item => {
        const chip = node("span", item.value, "value-chip static");
        chip.title = `${item.count.toLocaleString()} match(es) in ${item.files.toLocaleString()} file(s)`;
        if (item.count > 1) chip.append(node("small", ` ×${item.count.toLocaleString()}`));
        return chip;
      }));
      parts.push(chips);
    }
    if (sample.examples.length) {
      parts.push(node("strong", "Matches in Target"));
      const table = node("table", "", "rule-test-table");
      const head = node("tr", "");
      head.append(...["File", "Line", "Matched text in its line"].map(text => node("th", text)));
      table.append(head, ...sample.examples.map(example => {
        const row = node("tr", "");
        row.append(node("td", example.path), node("td", String(example.line)), highlighted(example));
        return row;
      }));
      parts.push(table);
    }
    if (sample.audit.length) {
      parts.push(node("strong", "What an audit reports in the scanned files"));
      const table = node("table", "", "rule-test-table");
      const head = node("tr", "");
      head.append(...["File", "Matched values", "Verdict", "Also reported as", "Your rules"].map(text => node("th", text)));
      table.append(head, ...sample.audit.map(item => {
        const row = node("tr", "");
        const values = node("td", "");
        values.append(...item.values.map(value => node("span", value, "value-chip static")));
        if (item.distinct > item.values.length) values.append(node("span", ` +${(item.distinct - item.values.length).toLocaleString()} more`, "muted"));
        row.append(node("td", item.path + (item.line ? `:${item.line}` : "")), values, node("td", (item.verdict || "").replace("_", " ")),
          node("td", item.also_reported_as.join(", ") || "—"), node("td", item.hidden ? "Hidden" : "—"));
        return row;
      }));
      parts.push(table);
    }
  }
  box.replaceChildren(...parts);
  box.hidden = false;
}
action("pattern-help-button", () => byId("pattern-help-dialog").showModal());
action("custom-test", async () => {
  const button = byId("custom-test");
  button.textContent = "Testing…";
  assign("custom-error", "");
  try { showPatternTest(await api("/api/settings/custom-patterns/test", "POST", {...customBody(), pattern_id: editingPattern || null})); }
  catch (error) { clearPatternTest(); assign("custom-error", error.message); }
  finally { button.textContent = "Test pattern"; }
});
byId("custom-form").addEventListener("input", clearPatternTest);
byId("custom-kind").addEventListener("change", clearPatternTest);
byId("custom-form").addEventListener("submit", async event => {
  event.preventDefault();
  const button = byId("custom-save");
  button.disabled = true;
  assign("custom-error", "");
  try {
    if (editingPattern) await api(`/api/settings/custom-patterns/${editingPattern}`, "PUT", customBody());
    else await api("/api/settings/custom-patterns", "POST", customBody());
    resetCustomForm();
    byId("custom-editor").open = false;
    await loadCustomPatterns();
  } catch (error) { assign("custom-error", error.message); }
  finally { button.disabled = false; }
});
for (const filter of filters) byId(filter).addEventListener("change", () => {
  findingOffset = 0; showFindings().catch(settingsNotice);
});
byId("gaps").addEventListener("change", () => { coverageOffset = 0; showCoverage().catch(settingsNotice); });
for (const [id, direction] of [["f-prev", -1], ["f-next", 1]]) {
  byId(id).addEventListener("click", () => { findingOffset = Math.max(0, findingOffset + pageSize * direction); showFindings().catch(settingsNotice); });
}
for (const [id, direction] of [["c-prev", -1], ["c-next", 1]]) {
  byId(id).addEventListener("click", () => { coverageOffset = Math.max(0, coverageOffset + pageSize * direction); showCoverage().catch(settingsNotice); });
}
async function refresh(force = false) {
  if (!csrf || (pendingRefresh && !force)) return;
  const generation = authGeneration;
  pendingRefresh = true;
  try {
    const audits = await api(historyURL);
    if (generation !== authGeneration) return;
    if (selected !== "" && !audits.some(audit => audit.id === selected)) selectAudit(audits[0]?.id || "");
    if (!selected && audits.length) selectAudit(audits[0].id);
    historyPanel(audits);
    byId("empty").hidden = Boolean(selected);
    byId("audit").hidden = !selected;
    if (!selected) return;
    const id = selected;
    const job = await api(`${historyURL}/${id}`);
    if (selected !== id || generation !== authGeneration) return;
    updateHistoryDetail(job);
    const stamp = JSON.stringify([job.id, job.status, job.phases, job.counts, job.report, job.processed_items, job.total_files, job.total_folders, job.elapsed_seconds, job.models, job.pending_model_evidence, job.stage_progress, job.affected_files, job.model_activity, job.verdict_counts, job.review_summary]);
    if (force || stamp !== currentStamp) {
      currentStamp = stamp;
      statusPanel(job);
      await Promise.all([showCoverage(), showFindings()]);
    }
  } finally { pendingRefresh = false; }
}
window.addEventListener("pagehide", () => {
  for (const details of byId("findings").querySelectorAll("details[open]")) {
    details.open = false;
    clearOriginals(details);
  }
});
// ---------------------------------------------------------------------------------------------------------
// Explanations behind the (i) buttons. Each entry: title, optional intro, optional [term, text] items, optional outro.
const INFO = {
  severity: {title: "Severity", items: [
    ["Critical", "private keys and vendor-format keys (cloud keys, GitHub tokens and similar), always; PHI or PII judged Real with at least 1,000 records in one finding; a credentials column with at least 1,000 real values."],
    ["High", "the default for identity data, credentials and PHI below 1,000 records."],
    ["Medium", "contact details alone (emails, phones, addresses) with no name or strong identifier in the same table, dependency vulnerabilities, and some exposures."],
    ["Low", "email addresses outside data files, and anything a false-positive rule hides."]],
    outro: "Custom patterns use the severity set for the pattern. AI review changes verdicts, not severity."},
  confidence: {title: "Confidence", intro: "How strongly the detection itself is supported. It is separate from the verdict (Real, Needs review, Placeholder).", items: [
    ["High", "validated structure or strong context: a checksum, a known vendor key format, a labeled column or a recognized file format."],
    ["Medium", "a pattern match with partial context, such as a dependency advisory or a value without a nearby label."],
    ["Low", "a weak signal, such as a file name that suggests an export or a generic random-looking string."]]},
  categories: {title: "Categories", items: [
    ["PHI", "protected health information: a person identifier (name, SSN, date of birth, record number) together with health information such as a diagnosis, medication or procedure, in the same row or paragraph."],
    ["PII", "personal identifiers without health information: names, SSNs, card numbers, email addresses, phone numbers, street addresses."],
    ["Secrets", "passwords, API keys, tokens, private keys and credentials in configuration, code or data."],
    ["Security", "exposures and weaknesses: insecure settings such as debug mode or disabled TLS checks, internal hostnames, vulnerable dependencies."]]},
  "use-models": {title: "Use local models", intro: "When on, the next audit asks your local model servers (Settings → Models) to judge uncertain findings, double-check placeholders, confirm real issues and link findings across files, for the finding types each model qualified for.",
    outro: "When off, or with no model configured, the audit uses the rules alone. The file scan always runs either way."},
  coverage: {title: "Inspection coverage", intro: "How far Auditor got with each file, and with each member of an archive or document.", items: [
    ["Inspected", "read in full."], ["Partial", "read up to a size limit, or some parts could not be read."],
    ["Skipped", "not opened: encrypted, a link or special file, an unsupported format, or over a safety limit."],
    ["Failed", "unreadable, or it changed while being read."], ["Pending review", "scanned, with findings still waiting for model review."]],
    outro: "Each entry gives the reason. Fully inspected entries are hidden while Show gaps only is ticked."},
  lanes: {title: "Requested lanes", intro: "How many requests Auditor sends to this server at the same time. More lanes finish sooner only while the server can work on that many at once; beyond that, requests wait in the server's queue and each one takes longer.",
    items: [["Lanes used", "the lowest of Requested lanes, Server capacity (when filled in), the limit the server advertises (asked when an audit or qualification starts) and Auditor's limit of 8."],
      ["Ollama", "Ollama advertises no limit, so an Ollama server gets one lane unless Server capacity says it takes more (its OLLAMA_NUM_PARALLEL setting)."]],
    outro: "The line under each slot shows what it will use. Model qualification measures time per item with those lanes, which shows whether more lanes help."},
  capacity: {title: "Server capacity", intro: "How many requests this server can work on in parallel, as set on the server itself (for example vLLM's max-num-seqs, llama.cpp's --parallel or Ollama's OLLAMA_NUM_PARALLEL). Auditor never sends more lanes than this.",
    outro: "Leave it empty when the server advertises its own limit; Auditor asks for it when an audit starts. Many servers advertise nothing, and then this field is the only limit Auditor knows besides its own limit of 8."},
  "key-file": {title: "Key file", intro: "For a server that requires an API key: put the key in a file in ~/.config/auditor/keys/ on this computer and enter only the file name here, such as primary.key.",
    outro: "Only a file name is accepted, so the dashboard cannot be used to read other files."},
  "server-type": {title: "Server type", items: [["OpenAI-compatible", "vLLM, llama.cpp, LM Studio and other servers with an OpenAI-style API."], ["Ollama", "Ollama's own API."]]},
  "quiet-hours": {title: "Quiet hours", intro: "Times (local) when Auditor sends no work to this model, for example while its machine is needed for something else. Leave both empty to use it at any time.", items: [
    ["Helpers", "a helper inside its quiet hours gets no work; one in quiet hours when an audit starts sits that audit out."],
    ["Primary model", "AI review needs it, so in its quiet hours review pauses: the audit ends as Incomplete with the reviewed findings kept, and Resume review continues later."]],
    outro: "A window that crosses midnight, such as 22:00 to 06:00, works as expected."},
  "builtin-confidence": {title: "Minimum finding confidence", intro: "Hides Auditor's own lower-confidence findings unless they are judged Real. Real findings are always kept.",
    items: [["All confidence levels", "keep everything (the default)."], ["Medium and high", "drop low-confidence findings that are not Real."], ["High only", "keep only high-confidence findings and Real ones."]]},
  "gitleaks-generic": {title: "Generic API-key matches", intro: "Gitleaks' generic rule flags any long, random-looking value assigned to a key-like name. It catches token types no specific rule knows, but also produces more false positives."},
  "ds-keyword": {title: "Keyword-based matches", intro: "detect-secrets flags values assigned to names such as password, secret or token, even when the value does not look random. Useful for weak passwords; noisier in code."},
  entropy: {title: "Minimum Base64 entropy", intro: "detect-secrets flags Base64-looking strings whose randomness is at least this many bits per character. Higher values report fewer, more random-looking strings.",
    outro: "Allowed range 3 to 6; the tool's default is 4.5."},
  "presidio-score": {title: "Minimum confidence score", intro: "Presidio scores each person name it recognizes in documents from 0 to 1. Names below this score are ignored; higher values report fewer, more certain names. The default is 0.7."},
  "role-addresses": {title: "Role mailbox names", intro: "Names of shared mailboxes, such as helpdesk or it-support. Addresses with these names before the @ are treated as not personal data, on any domain.",
    outro: "Common role names (info, support, noreply and similar) are built in."},
  "allowed-domains": {title: "Organization or service email domains", intro: "Every address at these domains is treated as an organization or service address, not personal data.",
    outro: "Add only domains used for services and notifications. Adding the domain your staff use would hide their personal addresses too."},
  "internal-domains": {title: "Internal DNS domains", intro: "Your organization's internal DNS domains, such as corp.local. Hostnames under them found in connection strings are reported as internal hostnames.",
    outro: "Common internal endings such as .internal, .local and .corp are recognized without this list."},
  "scan-workers": {title: "Scan workers", intro: "How many files Auditor reads and checks at the same time. More workers finish large audits sooner but use more CPU and memory; each worker may use up to its memory limit.",
    outro: "Auto keeps one CPU free for the dashboard and starts at most 16 workers. On a large server, choose a fixed number to use more CPUs, up to 256; the scan sandbox's file and process limits grow with it. More workers than CPUs, or more worker memory than the computer has, gives no gain and shows a warning."},
  "osv-fixes": {title: "Only ranges with a known fix", intro: "Reports a dependency vulnerability only when the advisory names a fixed version, so every finding has an upgrade path. Advisories without a fix are left out."},
  "rule-applies": {title: "Applies to", intro: "The finding type the rule hides. Every rule hides any type that also matches the other fields.",
    outro: "Vendor-format keys and private keys can never be hidden; revoke and replace them instead."},
  "rule-mark": {title: "Mark as", items: [["Placeholder", "test, example or fake data."], ["Not sensitive", "real data that is not a problem, such as a public support address or a documented sample value."]],
    outro: "Both hide matching findings from the default view and the report's main sections. They stay counted and visible under Hidden as placeholder."},
  "pattern-type": {title: "Pattern type", items: [["Exact values", "a list of literal values, such as full names."], ["Format", "a mask: # is a digit, @ a letter, * a letter or digit, {6} repeats the previous token."], ["Regular expression", "an RE2 expression for shapes a format cannot describe."]],
    outro: "? How custom patterns work explains each type in full."},
  "pattern-verdict": {title: "Verdict", items: [["Real", "every match is reported as a real issue."], ["Needs review", "matches go to the review step: local models when they are on and qualified, otherwise you."]]},
  "qualification-precision": {title: "Hides only fake data", intro: "Of the examples the model called placeholder or not sensitive, the share that really were fake. It must be at least 97%, so the model does not hide real issues."},
  "qualification-recall": {title: "Keeps real issues", intro: "Of the real examples, the share the model called Real. It must be at least 95%."},
  "qualification-valid": {title: "Usable answers", intro: "The share of answers that came back in the expected format. Other answers count as failures."},
  "qualification-seconds": {title: "Seconds per item", intro: "Time per test item on this installation's server, with its parallel lanes taken into account. The time of one request is shown alongside.",
    outro: "Results recorded before this was measured show the time per request only."},
};
function infoButton(key) {
  const button = node("button", "", "info");
  button.type = "button";
  button.dataset.info = key;
  button.append(Object.assign(document.createElement("span"), {textContent: "i", ariaHidden: "true"}));
  labelInfo(button);
  return button;
}
function labelInfo(button) {
  const entry = INFO[button.dataset.info];
  if (!entry) return;
  button.setAttribute("aria-label", `What ${entry.title} means`);
  button.setAttribute("aria-haspopup", "dialog");
  button.setAttribute("aria-expanded", "false");
  button.setAttribute("aria-controls", "info-popover");
}
let infoOwner = null;
function closeInfo() {
  const pop = byId("info-popover");
  if (!pop || pop.hidden) return;
  pop.hidden = true;
  if (infoOwner) infoOwner.setAttribute("aria-expanded", "false");
  infoOwner = null;
}
function openInfo(button) {
  const entry = INFO[button.dataset.info];
  if (!entry) return;
  const pop = byId("info-popover");
  assign("info-popover-title", entry.title);
  const body = [];
  if (entry.intro) body.push(node("p", entry.intro));
  if (entry.items) {
    const list = node("dl", "");
    for (const [term, text] of entry.items) list.append(node("dt", term), node("dd", text));
    body.push(list);
  }
  if (entry.outro) body.push(node("p", entry.outro, "info-outro"));
  byId("info-popover-body").replaceChildren(...body);
  if (infoOwner) infoOwner.setAttribute("aria-expanded", "false");
  infoOwner = button;
  button.setAttribute("aria-expanded", "true");
  pop.hidden = false;
  const box = button.getBoundingClientRect();
  const width = pop.offsetWidth, height = pop.offsetHeight;
  const left = Math.min(Math.max(12, box.left + box.width / 2 - 28), window.innerWidth - width - 12);
  const below = box.bottom + 10;
  const top = below + height > window.innerHeight - 12 && box.top - height - 10 > 12 ? box.top - height - 10 : below;
  pop.style.left = `${left}px`;
  pop.style.top = `${top}px`;
  pop.style.setProperty("--arrow", `${Math.min(Math.max(16, box.left + box.width / 2 - left), width - 16)}px`);
  pop.classList.toggle("above", top < box.top);
  byId("info-close").focus({preventScroll: true});
}
document.addEventListener("click", event => {
  const button = event.target.closest(".info");
  if (button) {
    event.preventDefault();
    event.stopPropagation();
    if (infoOwner === button) closeInfo(); else openInfo(button);
    return;
  }
  if (!event.target.closest("#info-popover")) closeInfo();
}, true);
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && infoOwner) { const owner = infoOwner; closeInfo(); owner.focus(); }
});
window.addEventListener("resize", closeInfo);
window.addEventListener("scroll", closeInfo, {passive: true, capture: true});
action("info-close", () => { const owner = infoOwner; closeInfo(); owner?.focus(); });
for (const button of document.querySelectorAll(".info")) labelInfo(button);

// ---------------------------------------------------------------------------------------------------------
// Pages: #/audits (default) and #/settings/<section>, so the browser's Back button moves between them.
const settingsSections = {models: openModelSettings, qualification: openQualification, rules: openRules,
  patterns: openPatterns, detection: openToolSettings, performance: openPerformance, lock: openLockSettings};
let currentSection = "", loadedSection = "", toastTimer = 0;
function toast(text, failed = false) {
  const box = byId("settings-toast");
  box.textContent = text;
  box.classList.toggle("failed", failed);
  box.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { box.hidden = true; }, failed ? 8000 : 4500);
}
function leaveSection(previous) {
  if (previous === "models") discoveryRequest++;
  if (previous === "qualification") clearTimeout(qualificationTimer);
  if (previous === "patterns") resetCustomForm();
  if (previous === "rules") clearRuleTest();
}
async function route(force = false) {
  closeInfo();
  const match = location.hash.match(/^#\/settings(?:\/([a-z]+))?\/?$/);
  const section = match ? (settingsSections[match[1]] ? match[1] : "models") : "";
  const about = !section && location.hash === "#/about";
  const wasAbout = !byId("about-view").hidden;
  if (match && match[1] !== section) history.replaceState(null, "", `#/settings/${section}`);
  const previous = currentSection;
  if (previous && previous !== section) { leaveSection(previous); loadedSection = ""; }
  currentSection = section;
  byId("audits-view").hidden = Boolean(section) || about;
  byId("settings-view").hidden = !section;
  byId("about-view").hidden = !about;
  byId("settings-toast").hidden = true;
  const current = (element, on) => on ? element.setAttribute("aria-current", "page") : element.removeAttribute("aria-current");
  current(byId("nav-audits"), !section && !about);
  current(byId("model-settings"), Boolean(section));
  current(byId("about"), about);
  for (const link of document.querySelectorAll(".settings-nav a")) current(link, link.dataset.section === section);
  for (const panel of document.querySelectorAll("#settings-view .settings-section")) panel.hidden = panel.dataset.section !== section;
  if (about) {
    document.title = "About · Auditor";
    if (!wasAbout) window.scrollTo({top: 0});
    return;
  }
  if (!section) { document.title = "Auditor"; return; }
  const title = document.querySelector(`.settings-nav a[data-section="${section}"] .nav-title`).textContent;
  document.title = `${title} · Settings · Auditor`;
  if (!csrf || (loadedSection === section && !force)) return;
  if (previous !== section) window.scrollTo({top: 0});
  loadedSection = section;
  // The section takes no input until its saved values are on screen, so nothing is saved half-loaded.
  const panel = byId(`settings-${section}`);
  panel.inert = true;
  panel.setAttribute("aria-busy", "true");
  try { await settingsSections[section](); } catch (error) { toast(error.message, true); }
  finally { panel.inert = false; panel.removeAttribute("aria-busy"); }
}
window.addEventListener("hashchange", () => route());
(function aboutTopics() {
  const headings = [...byId("about-article").querySelectorAll("h2[id]")];
  const links = headings.map(heading => {
    const link = node("button", "", "about-topic");
    link.type = "button";
    link.dataset.target = heading.id;
    link.append(node("span", heading.textContent, "nav-title"));
    link.addEventListener("click", () => {
      chosenAt = Date.now();
      mark(heading.id);
      heading.scrollIntoView({behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start"});
      heading.setAttribute("tabindex", "-1");
      heading.focus({preventScroll: true});
    });
    return link;
  });
  byId("about-nav").replaceChildren(...links);
  // Mark the topic being read; a clicked topic stays marked while the page scrolls to it.
  let chosenAt = 0;
  function mark(id) {
    for (const link of links) link.dataset.target === id ? link.setAttribute("aria-current", "true") : link.removeAttribute("aria-current");
  }
  const visible = new Set();
  const observer = new IntersectionObserver(entries => {
    for (const entry of entries) entry.isIntersecting ? visible.add(entry.target.id) : visible.delete(entry.target.id);
    const first = headings.find(heading => visible.has(heading.id));
    if (first && Date.now() - chosenAt > 1000) mark(first.id);
  }, {rootMargin: "-80px 0px -55% 0px"});
  headings.forEach(heading => observer.observe(heading));
})();
showLogin();
customKind();
if (location.protocol === "https:") {
  loadLockSetting();
  api("/api/session").then(result => showWorkspace(result.csrf)).catch(() => {});
  setInterval(() => refresh().catch(settingsNotice), 2500);
}

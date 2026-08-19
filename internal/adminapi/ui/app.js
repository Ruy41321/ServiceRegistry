"use strict";

// The access token lives here and nowhere else: not in localStorage, not in
// sessionStorage, not in a cookie. Closing the tab ends the session, and no
// script that outlives this page can pick it up.
let accessToken = null;
let editing = null; // {key, environment} while editing an existing record

const el = (id) => document.getElementById(id);

const views = {
  login: el("login-view"),
  panel: el("panel-view"),
};

function show(view) {
  views.login.hidden = view !== "login";
  views.panel.hidden = view !== "panel";
}

function setMessage(node, text) {
  node.textContent = text || "";
  node.hidden = !text;
}

async function api(method, path, body) {
  const headers = {};
  if (accessToken) headers["Authorization"] = "Bearer " + accessToken;
  if (body !== undefined) headers["Content-Type"] = "application/json";

  const response = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });

  if (response.status === 401) {
    accessToken = null;
    show("login");
    throw new Error("Session expired, sign in again.");
  }
  if (response.status === 204) return null;

  const payload = await response.json().catch(() => null);
  if (!response.ok) {
    throw new Error((payload && payload.message) || "Request failed (" + response.status + ")");
  }
  return payload;
}

/* ---------------------------------------------------------------- login */

el("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  setMessage(el("login-error"), "");
  try {
    const result = await api("POST", "/admin/api/auth/login", {
      username: el("login-username").value,
      password: el("login-password").value,
    });
    accessToken = result.accessToken;
    el("login-password").value = "";
    show("panel");
    await refreshAll();
  } catch (err) {
    setMessage(el("login-error"), err.message);
  }
});

el("logout-button").addEventListener("click", async () => {
  try {
    await api("POST", "/admin/api/auth/logout");
  } catch {
    // The token is dropped locally either way.
  }
  accessToken = null;
  show("login");
});

/* ---------------------------------------------------------------- panel */

async function refreshAll() {
  setMessage(el("panel-error"), "");
  try {
    const session = await api("GET", "/admin/api/session");
    el("session-info").textContent =
      session.username + " · session until " + formatTime(session.expiresAt);
    fillEnvironments(session.environments);

    const key = await api("GET", "/admin/api/pubkey");
    el("key-id").textContent = key.keyId;
    el("public-key").textContent = key.publicKey;

    await loadServices();
  } catch (err) {
    setMessage(el("panel-error"), err.message);
  }
}

function fillEnvironments(environments) {
  const select = el("field-environment");
  if (select.options.length === environments.length) return;
  select.replaceChildren();
  for (const name of environments) {
    const option = document.createElement("option");
    option.value = name;
    option.textContent = name;
    select.append(option);
  }
}

async function loadServices() {
  const result = await api("GET", "/admin/api/services");
  renderServices(result.services || []);
}

function renderServices(services) {
  const body = el("services-body");
  body.replaceChildren();
  el("empty-state").hidden = services.length > 0;

  for (const svc of services) {
    const row = document.createElement("tr");
    row.append(
      cell(svc.key, "code"),
      cell(svc.environment),
      cell(svc.displayName),
      cell(svc.baseUrl, "url"),
      statusCell(svc.enabled),
      cell(formatTime(svc.updatedAt)),
      actionsCell(svc),
    );
    body.append(row);
  }
}

function cell(text, className) {
  const td = document.createElement("td");
  td.textContent = text;
  if (className) td.className = className;
  return td;
}

function statusCell(enabled) {
  const td = document.createElement("td");
  const span = document.createElement("span");
  span.className = "badge " + (enabled ? "on" : "off");
  span.textContent = enabled ? "enabled" : "disabled";
  td.append(span);
  return td;
}

function actionsCell(svc) {
  const td = document.createElement("td");
  td.className = "row-actions";

  td.append(
    actionButton("Edit", "link", () => startEditing(svc)),
    actionButton(svc.enabled ? "Disable" : "Enable", "link", () => toggleEnabled(svc)),
    actionButton("Delete", "link danger", () => removeService(svc)),
  );
  return td;
}

function actionButton(label, className, onClick) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = className;
  button.textContent = label;
  button.addEventListener("click", onClick);
  return button;
}

/* ----------------------------------------------------------------- form */

const form = el("service-form");

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  setMessage(el("form-error"), "");
  setMessage(el("panel-notice"), "");

  const payload = {
    key: el("field-key").value.trim(),
    environment: el("field-environment").value,
    displayName: el("field-display-name").value.trim(),
    baseUrl: el("field-base-url").value.trim(),
    enabled: el("field-enabled").checked,
  };

  try {
    if (editing) {
      const path = "/admin/api/services/" +
        encodeURIComponent(editing.key) + "/" + encodeURIComponent(editing.environment);
      await api("PUT", path, {
        displayName: payload.displayName,
        baseUrl: payload.baseUrl,
        enabled: payload.enabled,
      });
      setMessage(el("panel-notice"), "Updated " + editing.key + " (" + editing.environment + ").");
    } else {
      await api("POST", "/admin/api/services", payload);
      setMessage(el("panel-notice"), "Created " + payload.key + " (" + payload.environment + ").");
    }
    resetForm();
    await loadServices();
  } catch (err) {
    setMessage(el("form-error"), err.message);
  }
});

el("cancel-button").addEventListener("click", resetForm);

function startEditing(svc) {
  editing = { key: svc.key, environment: svc.environment };
  el("form-title").textContent = "Edit " + svc.key + " (" + svc.environment + ")";
  el("field-key").value = svc.key;
  el("field-key").readOnly = true;
  el("field-environment").value = svc.environment;
  el("field-environment").disabled = true;
  el("field-display-name").value = svc.displayName;
  el("field-base-url").value = svc.baseUrl;
  el("field-enabled").checked = svc.enabled;
  el("save-button").textContent = "Save changes";
  el("cancel-button").hidden = false;
  setMessage(el("form-error"), "");
  form.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function resetForm() {
  editing = null;
  form.reset();
  el("form-title").textContent = "Add a service";
  el("field-key").readOnly = false;
  el("field-environment").disabled = false;
  el("field-enabled").checked = true;
  el("save-button").textContent = "Create";
  el("cancel-button").hidden = true;
  setMessage(el("form-error"), "");
}

async function toggleEnabled(svc) {
  setMessage(el("panel-error"), "");
  const path = "/admin/api/services/" +
    encodeURIComponent(svc.key) + "/" + encodeURIComponent(svc.environment);
  try {
    await api("PUT", path, {
      displayName: svc.displayName,
      baseUrl: svc.baseUrl,
      enabled: !svc.enabled,
    });
    await loadServices();
  } catch (err) {
    setMessage(el("panel-error"), err.message);
  }
}

async function removeService(svc) {
  const confirmed = window.confirm(
    "Delete " + svc.key + " (" + svc.environment + ")?\n\n" +
    "Every client asking for this service will start receiving 404.",
  );
  if (!confirmed) return;

  setMessage(el("panel-error"), "");
  const path = "/admin/api/services/" +
    encodeURIComponent(svc.key) + "/" + encodeURIComponent(svc.environment);
  try {
    await api("DELETE", path);
    if (editing && editing.key === svc.key && editing.environment === svc.environment) {
      resetForm();
    }
    await loadServices();
  } catch (err) {
    setMessage(el("panel-error"), err.message);
  }
}

function formatTime(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

show("login");

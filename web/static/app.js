const state = {
  modules: [],
  cases: [],
  caseId: null,
  counts: {},
  filter: { main: "", sub: "", type: "" },
  offset: 0,
  limit: 100,
  total: 0,
  rows: [],
  detail: null,
  queryTimer: 0,
};

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[ch]));
}

function showError(error) {
  const banner = document.getElementById("banner");
  if (!error) {
    banner.hidden = true;
    banner.textContent = "";
    return;
  }
  banner.hidden = false;
  banner.textContent = error.message || String(error);
}

async function api(path, options) {
  const response = await fetch(path, options);
  let data = {};
  try {
    data = await response.json();
  } catch (error) {
    data = {};
  }
  if (!response.ok) {
    const detail = data.detail ? `${data.error}: ${data.detail}` : data.error;
    throw new Error(detail || response.statusText);
  }
  return data;
}

function fmtSize(size) {
  if (size === null || size === undefined || size === "") return "";
  const n = Number(size);
  if (!Number.isFinite(n)) return "";
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = n / 1024;
  let unit = units[0];
  for (let i = 0; i < units.length; i += 1) {
    unit = units[i];
    if (value < 1024 || i === units.length - 1) break;
    value /= 1024;
  }
  return `${value.toFixed(value >= 10 ? 0 : 1)} ${unit}`;
}

function fmtTime(seconds) {
  if (seconds === null || seconds === undefined || seconds === "") return "";
  const date = new Date(Number(seconds) * 1000);
  if (Number.isNaN(date.getTime())) return String(seconds);
  return date.toISOString().replace(".000Z", "Z");
}

function currentCase() {
  return state.cases.find((item) => item.id === state.caseId) || null;
}

function countOf(type) {
  return state.counts[type] || 0;
}

function sumTypes(predicate) {
  return state.modules.reduce((sum, mod) => (predicate(mod) ? sum + countOf(mod.artefact_type) : sum), 0);
}

function renderCases() {
  const host = document.getElementById("case-list");
  if (!state.cases.length) {
    host.innerHTML = '<p class="hint">No cases yet.</p>';
    return;
  }
  host.innerHTML = state.cases.map((item) => {
    const status = item.ingest_status || item.status || "new";
    const count = item.artefact_count == null ? "" : `${item.artefact_count} artefacts`;
    return `<button type="button" class="case quiet ${item.id === state.caseId ? "active" : ""}" data-act="select-case" data-id="${item.id}">
      <b>${esc(item.name)}</b>
      <small>${esc(item.export_path)}</small>
      <span class="pill ${esc(status)}">${esc(status)}</span>
      <small>${esc(count)}</small>
    </button>
    <button type="button" class="quiet" data-act="delete-case" data-id="${item.id}">Delete</button>`;
  }).join("");
}

function renderTree() {
  const host = document.getElementById("tree");
  if (!state.modules.length) {
    host.innerHTML = '<p class="hint">Modules are not available.</p>';
    return;
  }
  const mains = [];
  state.modules.forEach((mod) => {
    let main = mains.find((item) => item.name === mod.main_category);
    if (!main) {
      main = { name: mod.main_category, subs: [] };
      mains.push(main);
    }
    let sub = main.subs.find((item) => item.name === mod.sub_category);
    if (!sub) {
      sub = { name: mod.sub_category, types: [] };
      main.subs.push(sub);
    }
    sub.types.push(mod);
  });
  const allCount = sumTypes(() => true);
  const active = (main, sub, type) => state.filter.main === main && state.filter.sub === sub && state.filter.type === type;
  let html = `<button type="button" class="${active("", "", "") ? "active" : ""}" data-act="filter" data-main="" data-sub="" data-type="">All <span class="count">${allCount}</span></button>`;
  mains.forEach((main) => {
    const mainCount = sumTypes((mod) => mod.main_category === main.name);
    html += `<button type="button" class="${active(main.name, "", "") ? "active" : ""}" data-act="filter" data-main="${esc(main.name)}" data-sub="" data-type="">${esc(main.name)} <span class="count">${mainCount}</span></button>`;
    main.subs.forEach((sub) => {
      const subCount = sumTypes((mod) => mod.main_category === main.name && mod.sub_category === sub.name);
      html += `<button type="button" class="sub ${active(main.name, sub.name, "") ? "active" : ""}" data-act="filter" data-main="${esc(main.name)}" data-sub="${esc(sub.name)}" data-type="">${esc(sub.name)} <span class="count">${subCount}</span></button>`;
      sub.types.forEach((mod) => {
        html += `<button type="button" class="type ${active(main.name, sub.name, mod.artefact_type) ? "active" : ""}" data-act="filter" data-main="${esc(main.name)}" data-sub="${esc(sub.name)}" data-type="${esc(mod.artefact_type)}">${esc(mod.artefact_type)} <span class="count">${countOf(mod.artefact_type)}</span></button>`;
      });
    });
  });
  const selected = state.modules.find((mod) => mod.artefact_type === state.filter.type);
  if (selected) html += `<p class="desc">${esc(selected.description)}</p>`;
  host.innerHTML = html;
}

function renderTable() {
  const host = document.getElementById("table");
  const item = currentCase();
  const ingest = document.getElementById("ingest");
  ingest.disabled = !item || item.status === "running";
  const summary = document.getElementById("summary");
  if (!item) {
    summary.textContent = "";
    host.innerHTML = '<p class="empty">Create a case from a FallbackMounter export, then ingest it. Each artefact type is a separate command.</p>';
    return;
  }
  summary.textContent = `${state.total} shown in this filter`;
  if (!state.rows.length) {
    host.innerHTML = '<p class="empty">No artefacts in this filter. Ingest the case if it is still new.</p>';
    return;
  }
  const rows = state.rows.map((row) => `<tr class="hit ${state.detail && state.detail.id === row.id ? "selected" : ""}" data-act="open" data-id="${row.id}">
    <td>${esc(row.main_category)} / ${esc(row.sub_category)}</td>
    <td>${esc(row.artefact_type)}</td>
    <td class="path">${esc(row.source_path || row.name || "")}</td>
    <td>${esc(row.volume || "")}</td>
    <td>${esc(fmtSize(row.size))}</td>
    <td class="mono">${esc(fmtTime(row.mtime))}</td>
  </tr>`).join("");
  const page = Math.floor(state.offset / state.limit) + 1;
  const pages = Math.max(1, Math.ceil(state.total / state.limit));
  host.innerHTML = `<table>
    <thead><tr><th>Category</th><th>Type</th><th>Path</th><th>Volume</th><th>Size</th><th>Modified</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>
  <div class="pager">
    <button type="button" class="quiet" data-act="page" data-dir="-1" ${state.offset === 0 ? "disabled" : ""}>Previous</button>
    <span>${page} / ${pages}</span>
    <button type="button" class="quiet" data-act="page" data-dir="1" ${state.offset + state.limit >= state.total ? "disabled" : ""}>Next</button>
  </div>`;
}

function renderDetail() {
  const host = document.getElementById("detail");
  const row = state.detail;
  if (!row) {
    host.innerHTML = "";
    return;
  }
  const fields = [
    ["Volume", row.volume],
    ["Path", row.source_path],
    ["Name", row.name],
    ["Meta", row.meta_path],
    ["Content", row.content_path],
    ["Size", row.size == null ? "" : `${row.size} bytes (${fmtSize(row.size)})`],
    ["Modified", fmtTime(row.mtime)],
    ["MD5", row.md5],
    ["SHA1", row.sha1],
  ];
  const attrs = row.attributes && typeof row.attributes === "object" ? row.attributes : {};
  Object.keys(attrs).sort().forEach((key) => {
    const value = attrs[key];
    fields.push([key, typeof value === "object" ? JSON.stringify(value) : String(value)]);
  });
  host.innerHTML = `<div class="crumb">${esc(row.main_category)} / ${esc(row.sub_category)} / ${esc(row.artefact_type)}</div>
    <h3>${esc(row.name || row.source_path || "Artefact")}</h3>
    <dl>${fields.map(([key, value]) => `<dt>${esc(key)}</dt><dd>${esc(value || "")}</dd>`).join("")}</dl>`;
}

function render() {
  renderCases();
  renderTree();
  renderTable();
  renderDetail();
}

async function loadCases() {
  const data = await api("/api/cases");
  state.cases = data.cases;
  if (state.caseId && !state.cases.some((item) => item.id === state.caseId)) {
    state.caseId = null;
    state.rows = [];
    state.detail = null;
    state.counts = {};
  }
}

async function loadArtefacts() {
  if (!state.caseId) {
    state.rows = [];
    state.total = 0;
    state.counts = {};
    return;
  }
  const params = new URLSearchParams();
  if (state.filter.main) params.set("main", state.filter.main);
  if (state.filter.sub) params.set("sub", state.filter.sub);
  if (state.filter.type) params.set("type", state.filter.type);
  const query = document.getElementById("q").value.trim();
  if (query) params.set("q", query);
  params.set("offset", String(state.offset));
  params.set("limit", String(state.limit));
  const [counts, page] = await Promise.all([
    api(`/api/cases/${state.caseId}/counts`),
    api(`/api/cases/${state.caseId}/artefacts?${params.toString()}`),
  ]);
  state.counts = counts.counts;
  state.rows = page.artefacts;
  state.total = page.total;
  if (state.detail && !state.rows.some((row) => row.id === state.detail.id)) {
    const still = await api(`/api/artefacts/${state.detail.id}`).catch(() => null);
    if (!still || still.case_id !== state.caseId) state.detail = null;
  }
}

async function openArtefact(id) {
  state.detail = await api(`/api/artefacts/${id}`);
  render();
}

async function selectCase(id) {
  state.caseId = id;
  state.offset = 0;
  state.detail = null;
  state.filter = { main: "", sub: "", type: "" };
  await loadArtefacts();
  render();
}

async function ingestCase(id) {
  const button = document.getElementById("ingest");
  button.disabled = true;
  try {
    await api(`/api/cases/${id}/ingest`, { method: "POST" });
    await loadCases();
    if (state.caseId === id) await loadArtefacts();
    showError(null);
    render();
  } finally {
    button.disabled = !currentCase();
  }
}

async function boot() {
  const health = document.getElementById("health");
  try {
    const status = await api("/api/health");
    health.textContent = "database ready";
    health.className = "health ok";
    const [modules, evidence] = await Promise.all([api("/api/modules"), api("/api/evidence")]);
    state.modules = modules.modules;
    const hint = document.getElementById("evidence-hint");
    hint.textContent = `Evidence root ${evidence.root}. The path has to stay inside it.`;
    const input = document.getElementById("export-path");
    if (!input.value && evidence.exports.length) input.value = evidence.exports[0];
    else if (!input.value) input.value = status.evidence_root;
    await loadCases();
    if (!state.caseId && state.cases.length) state.caseId = state.cases[0].id;
    await loadArtefacts();
    render();
  } catch (error) {
    health.textContent = "database unavailable";
    health.className = "health bad";
    showError(error);
  }
}

document.getElementById("new-case").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const body = {
    name: form.name.value,
    export_path: form.export_path.value,
  };
  form.querySelector("button").disabled = true;
  try {
    const created = await api("/api/cases", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    state.caseId = created.id;
    state.offset = 0;
    state.filter = { main: "", sub: "", type: "" };
    state.detail = null;
    await ingestCase(created.id);
    await loadCases();
    await loadArtefacts();
    showError(null);
    render();
  } catch (error) {
    showError(error);
    await loadCases().catch(() => {});
    render();
  } finally {
    form.querySelector("button").disabled = false;
  }
});

document.getElementById("ingest").addEventListener("click", async () => {
  if (!state.caseId) return;
  try {
    await ingestCase(state.caseId);
    await loadCases();
    await loadArtefacts();
    showError(null);
    render();
  } catch (error) {
    showError(error);
    await loadCases().catch(() => {});
    render();
  }
});

document.getElementById("q").addEventListener("input", () => {
  clearTimeout(state.queryTimer);
  state.queryTimer = setTimeout(async () => {
    state.offset = 0;
    try {
      await loadArtefacts();
      showError(null);
      render();
    } catch (error) {
      showError(error);
    }
  }, 200);
});

document.body.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-act]");
  if (!button) return;
  const act = button.dataset.act;
  try {
    if (act === "select-case") {
      await selectCase(Number(button.dataset.id));
      showError(null);
      return;
    }
    if (act === "delete-case") {
      const id = Number(button.dataset.id);
      const item = state.cases.find((row) => row.id === id);
      if (!item || !window.confirm(`Delete case ${item.name}?`)) return;
      await api(`/api/cases/${id}`, { method: "DELETE" });
      if (state.caseId === id) {
        state.caseId = null;
        state.detail = null;
        state.rows = [];
      }
      await loadCases();
      await loadArtefacts();
      showError(null);
      render();
      return;
    }
    if (act === "filter") {
      state.filter = {
        main: button.dataset.main || "",
        sub: button.dataset.sub || "",
        type: button.dataset.type || "",
      };
      state.offset = 0;
      await loadArtefacts();
      showError(null);
      render();
      return;
    }
    if (act === "page") {
      state.offset = Math.max(0, state.offset + Number(button.dataset.dir) * state.limit);
      await loadArtefacts();
      render();
      return;
    }
    if (act === "open") {
      await openArtefact(Number(button.dataset.id));
      showError(null);
    }
  } catch (error) {
    showError(error);
  }
});

boot();

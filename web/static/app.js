const state = {
  modules: [],
  cases: [],
  caseId: null,
  counts: {},
  bookmarks: [],
  tags: [],
  tagCounts: {},
  tagNames: ["Bookmark", "Follow Up", "Notable"],
  summary: null,
  files: null,
  tree: null,
  filePath: "/",
  viewer: "preview",
  filter: { main: "", sub: "", type: "", tag: "" },
  offset: 0,
  limit: 100,
  total: 0,
  rows: [],
  detail: null,
  view: "table",
  queryTimer: 0,
  pollTimer: 0,
  images: [],
  partitions: [],
  probes: {},
  assembly: [],
  assemblyReady: false,
  knownPartitions: [],
  process: {},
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
  const type = response.headers.get("Content-Type") || "";
  if (!type.includes("application/json")) {
    if (!response.ok) throw new Error(response.statusText);
    return response;
  }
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

function isImageRow(row) {
  return ["jpeg-image", "png-image", "exif", "thumbnail-cache"].includes(row.artefact_type);
}

function renderImages() {}

function syncAssembly() {
  const ids = state.partitions.map((item) => item.id);
  if (!ids.length) {
    state.assembly = [];
    state.assemblyReady = false;
    state.knownPartitions = [];
    return;
  }
  if (!state.assemblyReady) {
    state.assembly = ids.slice();
    state.assemblyReady = true;
  } else {
    const known = new Set(ids);
    const previous = new Set(state.knownPartitions);
    state.assembly = state.assembly.filter((id) => known.has(id));
    ids.forEach((id) => {
      if (!previous.has(id) && !state.assembly.includes(id)) state.assembly.push(id);
    });
  }
  state.knownPartitions = ids;
}

function renderAssembly() {
  const host = document.getElementById("assembly");
  syncAssembly();
  if (!state.partitions.length) {
    host.innerHTML = "";
    return;
  }
  host.innerHTML = `<h2>View</h2><p class="hint">Combine partitions in this view.</p>${state.partitions.map((item) => `
    <label class="check">
      <input type="checkbox" data-act="assemble" data-id="${esc(item.id)}" ${state.assembly.includes(item.id) ? "checked" : ""}>
      ${esc(item.id)} <span class="count">${item.artefacts == null ? "" : item.artefacts}</span>
    </label>`).join("")}`;
}

function renderProcessStatus() {}

function renderCases() {
  const host = document.getElementById("case-list");
  if (!state.cases.length) {
    host.innerHTML = '<p class="hint">No cases yet.</p>';
    return;
  }
  host.innerHTML = state.cases.map((item) => {
    const status = item.ingest_status || item.status || "new";
    const count = item.artefact_count == null ? "" : `${item.artefact_count} artefacts`;
    const source = item.source_path || item.export_path || "";
    return `<button type="button" class="case quiet ${item.id === state.caseId ? "active" : ""}" data-act="select-case" data-id="${item.id}">
      <b>${esc(item.name)}</b>
      <small>${esc(source)}</small>
      <span class="pill ${esc(status)}">${esc(status)}</span>
      <small>${esc(count)}</small>
    </button>
    <button type="button" class="quiet" data-act="delete-case" data-id="${item.id}">Delete</button>`;
  }).join("");
}

function renderSummary() {
  const host = document.getElementById("summary-panel");
  if (!state.caseId || !state.summary) {
    host.innerHTML = "";
    return;
  }
  const parts = (state.summary.partitions || []).map((item) => `${esc(item.partition || "none")} ${item.n}`).join(" · ");
  host.innerHTML = `<h2>Summary</h2>
    <p class="hint">${state.summary.artefacts || 0} artefacts, ${state.summary.tagged || 0} tagged.</p>
    <p class="hint">${parts || "No partitions in this view."}</p>`;
}

function renderTags() {
  const host = document.getElementById("tag-list");
  if (!state.caseId) {
    host.innerHTML = "";
    return;
  }
  const names = state.tagNames.length ? state.tagNames : ["Bookmark", "Follow Up", "Notable"];
  host.innerHTML = `<h2>Tags</h2>${names.map((name) => `
    <button type="button" class="quiet bookmark ${state.filter.tag === name ? "active" : ""}" data-act="filter-tag" data-tag="${esc(name)}">
      <b>${esc(name)}</b>
      <small>${state.tagCounts[name] || 0}</small>
    </button>`).join("")}
    ${state.tags.slice(0, 12).map((item) => `
    <button type="button" class="quiet bookmark" data-act="open" data-id="${item.artefact_id}">
      <b>${esc(item.artefact_name || item.source_path || item.artefact_type)}</b>
      <small>${esc(item.name)}${item.comment ? " · " + esc(item.comment) : ""}</small>
    </button>`).join("")}`;
}

function renderBookmarks() {
  const host = document.getElementById("bookmark-list");
  if (!state.caseId) {
    host.innerHTML = "";
    return;
  }
  if (!state.bookmarks.length) {
    host.innerHTML = '<h2>Bookmarks</h2><p class="hint">No bookmarks in this case.</p>';
    return;
  }
  host.innerHTML = `<h2>Bookmarks</h2>${state.bookmarks.map((item) => `
    <button type="button" class="quiet bookmark" data-act="open" data-id="${item.artefact_id}">
      <b>${esc(item.name || item.source_path || item.artefact_type)}</b>
      <small>${esc(item.note || item.artefact_type)}</small>
    </button>`).join("")}`;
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

function pagerHtml() {
  const page = Math.floor(state.offset / state.limit) + 1;
  const pages = Math.max(1, Math.ceil(state.total / state.limit));
  return `<div class="pager">
    <button type="button" class="quiet" data-act="page" data-dir="-1" ${state.offset === 0 ? "disabled" : ""}>Previous</button>
    <span>${page} / ${pages}</span>
    <button type="button" class="quiet" data-act="page" data-dir="1" ${state.offset + state.limit >= state.total ? "disabled" : ""}>Next</button>
  </div>`;
}

function treeHtml(node, partition) {
  const children = (node && node.children) || [];
  return children.map((child) => {
    if (child.kind === "dir") {
      return `<details open><summary>${esc(child.name)}</summary>${treeHtml(child, partition)}</details>`;
    }
    return `<button type="button" class="quiet file-row" data-act="open-file" data-id="${esc(child.id || "")}" data-partition="${esc(partition)}" data-path="${esc(child.path || "")}"><b>${esc(child.name)}</b><small>${esc(fmtSize(child.size))}</small></button>`;
  }).join("");
}

function renderTable() {
  const host = document.getElementById("table");
  const item = currentCase();
  const summary = document.getElementById("summary");
  document.getElementById("view-table").classList.toggle("active", state.view === "table");
  document.getElementById("view-gallery").classList.toggle("active", state.view === "gallery");
  document.getElementById("view-timeline").classList.toggle("active", state.view === "timeline");
  document.getElementById("view-files").classList.toggle("active", state.view === "files");
  const report = document.getElementById("report");
  report.href = item ? `/api/cases/${item.id}/report` : "#";
  if (!item) {
    summary.textContent = "";
    host.innerHTML = '<p class="empty">This case folder has no review data yet. Process it with fallbackproc first.</p>';
    return;
  }
  if (item.status === "running") {
    summary.textContent = "processing";
    host.innerHTML = '<p class="empty">This case is being processed. Other clients can still open finished cases.</p>';
    return;
  }
  summary.textContent = `${state.total} shown in this filter`;
  if (!state.rows.length) {
    host.innerHTML = '<p class="empty">No artefacts in this filter. Process the case if it is still new.</p>';
    return;
  }
  if (state.view === "gallery") {
    const cards = state.rows.map((row) => {
      const preview = isImageRow(row) ? `<img src="/api/artefacts/${row.id}/preview" alt="">` : `<span>${esc(row.artefact_type)}</span>`;
      return `<button type="button" class="card ${state.detail && state.detail.id === row.id ? "selected" : ""}" data-act="open" data-id="${row.id}">
        <div class="thumb">${preview}</div>
        <small>${esc(row.name || row.source_path || "")}</small>
      </button>`;
    }).join("");
    host.innerHTML = `<div class="gallery">${cards}</div>${pagerHtml()}`;
    return;
  }
  if (state.view === "files") {
    const parts = (state.tree && state.tree.partitions) || [];
    if (!parts.length) {
      host.innerHTML = '<p class="empty">No files/folder tree is stored in this case yet.</p>';
      return;
    }
    host.innerHTML = `<div class="file-tree">${parts.map((part) => `
      <details open>
        <summary>${esc(part.partition)} <span class="count">${part.files || 0}</span></summary>
        ${treeHtml(part.root, part.partition)}
      </details>`).join("")}</div>`;
    return;
  }
  if (state.view === "timeline") {
    const groups = [];
    state.rows.forEach((row) => {
      const stamp = fmtTime(row.mtime);
      const day = stamp ? stamp.slice(0, 10) : "Unknown time";
      let group = groups.find((item) => item.day === day);
      if (!group) {
        group = { day, rows: [] };
        groups.push(group);
      }
      group.rows.push(row);
    });
    host.innerHTML = `<div class="timeline">${groups.map((group) => `
      <section>
        <h3>${esc(group.day)}</h3>
        ${group.rows.map((row) => `<button type="button" class="event ${state.detail && state.detail.id === row.id ? "selected" : ""}" data-act="open" data-id="${row.id}">
          <span class="mono">${esc(fmtTime(row.mtime) || "—")}</span>
          <b>${esc(row.name || row.source_path || row.artefact_type)}</b>
          <small>${esc(row.artefact_type)} · ${esc(row.source_path || "")}</small>
        </button>`).join("")}
      </section>`).join("")}</div>${pagerHtml()}`;
    return;
  }
  const rows = state.rows.map((row) => `<tr class="hit ${state.detail && state.detail.id === row.id ? "selected" : ""}" data-act="open" data-id="${row.id}">
    <td>${esc(row.main_category)} / ${esc(row.sub_category)}</td>
    <td>${esc(row.artefact_type)}</td>
    <td class="path">${esc(row.source_path || row.name || "")}</td>
    <td>${esc(row.volume || "")}</td>
    <td>${esc(row.partition || "")}</td>
    <td>${esc(fmtSize(row.size))}</td>
    <td class="mono">${esc(fmtTime(row.mtime))}</td>
  </tr>`).join("");
  host.innerHTML = `<table>
    <thead><tr><th>Category</th><th>Type</th><th>Path</th><th>Volume</th><th>Partition</th><th>Size</th><th>Modified</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>${pagerHtml()}`;
}

async function renderDetail() {
  const host = document.getElementById("detail");
  const row = state.detail;
  if (!row) {
    host.innerHTML = "";
    return;
  }
  const fields = [
    ["Partition", row.partition],
    ["Volume", row.volume],
    ["Path", row.source_path],
    ["Name", row.name],
    ["Work", row.work_path],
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
  let preview = "";
  if (isImageRow(row)) {
    preview = `<img class="preview" src="/api/artefacts/${row.id}/preview" alt="">`;
  } else if (row.artefact_type === "mpeg-audio") {
    preview = `<audio controls src="/api/artefacts/${row.id}/preview"></audio>`;
  }
  let text = "";
  let hex = "";
  try {
    const textResp = await fetch(`/api/artefacts/${row.id}/text`);
    if (textResp.ok) text = await textResp.text();
  } catch (error) {
    text = "";
  }
  try {
    const hexResp = await fetch(`/api/artefacts/${row.id}/hex`);
    if (hexResp.ok) hex = await hexResp.text();
  } catch (error) {
    hex = "";
  }
  const tags = row.tags || [];
  const tab = state.viewer || "preview";
  let pane = "";
  if (tab === "preview") pane = preview || '<p class="hint">No application preview for this item.</p>';
  else if (tab === "text") pane = text ? `<pre class="viewer">${esc(text)}</pre>` : '<p class="hint">No extracted text.</p>';
  else if (tab === "hex") pane = hex ? `<pre class="viewer hex">${esc(hex)}</pre>` : '<p class="hint">No hex dump.</p>';
  else pane = `<dl>${fields.map(([key, value]) => `<dt>${esc(key)}</dt><dd>${esc(value || "")}</dd>`).join("")}</dl>`;
  host.innerHTML = `<div class="crumb">${esc(row.main_category)} / ${esc(row.sub_category)} / ${esc(row.artefact_type)}</div>
    <h3>${esc(row.name || row.source_path || "Artefact")}</h3>
    <div class="detail-actions">
      <button type="button" class="quiet ${tab === "preview" ? "active" : ""}" data-act="viewer" data-tab="preview">Preview</button>
      <button type="button" class="quiet ${tab === "text" ? "active" : ""}" data-act="viewer" data-tab="text">Text</button>
      <button type="button" class="quiet ${tab === "hex" ? "active" : ""}" data-act="viewer" data-tab="hex">Hex</button>
      <button type="button" class="quiet ${tab === "metadata" ? "active" : ""}" data-act="viewer" data-tab="metadata">Metadata</button>
    </div>
    <div class="detail-actions">
      <select id="tag-name">${state.tagNames.map((name) => `<option value="${esc(name)}">${esc(name)}</option>`).join("")}<option value="__new__">New tag…</option></select>
      <input id="tag-comment" type="text" placeholder="Comment" maxlength="200">
      <button type="button" data-act="tag" data-id="${row.id}">Tag</button>
      <button type="button" class="quiet" data-act="bookmark" data-id="${row.id}">Bookmark</button>
    </div>
    ${tags.length ? `<p class="hint">${tags.map((item) => `${esc(item.name)}${item.comment ? ": " + esc(item.comment) : ""} <button type="button" class="quiet" data-act="untag" data-id="${row.id}" data-tag="${esc(item.name)}">Remove</button>`).join(" · ")}</p>` : ""}
    ${pane}`;
}

function render() {
  renderImages();
  renderAssembly();
  renderProcessStatus();
  renderSummary();
  renderCases();
  renderTags();
  renderBookmarks();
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
    state.bookmarks = [];
  }
}

async function loadArtefacts() {
  if (!state.caseId) {
    state.rows = [];
    state.total = 0;
    state.counts = {};
    state.bookmarks = [];
    return;
  }
  syncAssembly();
  if (state.partitions.length && !state.assembly.length) {
    state.rows = [];
    state.total = 0;
    state.counts = {};
    const marks = await api(`/api/cases/${state.caseId}/bookmarks`);
    state.bookmarks = marks.bookmarks;
    return;
  }
  const params = new URLSearchParams();
  if (state.filter.main) params.set("main", state.filter.main);
  if (state.filter.sub) params.set("sub", state.filter.sub);
  if (state.filter.type) params.set("type", state.filter.type);
  if (state.filter.tag) params.set("tag", state.filter.tag);
  const query = document.getElementById("q").value.trim();
  if (query) params.set("q", query);
  params.set("offset", String(state.offset));
  params.set("limit", String(state.view === "gallery" ? 60 : state.limit));
  params.set("sort", state.view === "timeline" ? "timeline" : "tree");
  const countParams = new URLSearchParams();
  if (state.assembly.length) {
    params.set("partitions", state.assembly.join(","));
    countParams.set("partitions", state.assembly.join(","));
  }
  const countQuery = countParams.toString();
  const fileParams = new URLSearchParams();
  fileParams.set("path", state.filePath || "/");
  if (state.assembly.length) fileParams.set("partitions", state.assembly.join(","));
  const [counts, page, marks, tagged, summary, files, tree] = await Promise.all([
    api(`/api/cases/${state.caseId}/counts${countQuery ? `?${countQuery}` : ""}`),
    api(`/api/cases/${state.caseId}/artefacts?${params.toString()}`),
    api(`/api/cases/${state.caseId}/bookmarks`),
    api(`/api/cases/${state.caseId}/tags`),
    api(`/api/cases/${state.caseId}/summary${countQuery ? `?${countQuery}` : ""}`),
    api(`/api/cases/${state.caseId}/files?${fileParams.toString()}`),
    api(`/api/cases/${state.caseId}/tree${countQuery ? `?${countQuery}` : ""}`),
  ]);
  state.counts = counts.counts;
  state.rows = page.artefacts;
  state.total = page.total;
  state.bookmarks = marks.bookmarks;
  state.tags = tagged.tags || [];
  state.tagCounts = tagged.counts || {};
  state.tagNames = tagged.names || state.tagNames;
  state.summary = summary;
  state.files = files;
  state.tree = tree;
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
  state.filter = { main: "", sub: "", type: "", tag: "" };
  state.filePath = "/";
  await loadArtefacts();
  render();
  schedulePoll();
}

async function loadImages() {
  const data = await api("/api/images");
  state.images = data.images || [];
  state.partitions = data.partitions || [];
  state.process = data.process || {};
  syncAssembly();
}

function schedulePoll() {
  clearTimeout(state.pollTimer);
  const busy = state.cases.some((item) => item.status === "running" || item.ingest_status === "running");
  if (!busy && !state.caseId) return;
  state.pollTimer = setTimeout(async () => {
    try {
      const previous = currentCase();
      await loadCases();
      const item = currentCase();
      if (state.caseId && (busy || (item && previous && item.status !== previous.status))) {
        await loadImages();
        await loadArtefacts();
        render();
      } else if (state.caseId) {
        const marks = await api(`/api/cases/${state.caseId}/bookmarks`);
        state.bookmarks = marks.bookmarks;
        renderCases();
        renderBookmarks();
      } else {
        renderCases();
      }
      showError(null);
    } catch (error) {
      showError(error);
    }
    schedulePoll();
  }, busy ? 1500 : 3000);
}

async function boot() {
  const health = document.getElementById("health");
  try {
    const status = await api("/api/health");
    health.textContent = "ready for several clients";
    health.className = "health ok";
    const [modules, evidence] = await Promise.all([api("/api/modules"), api("/api/images")]);
    state.modules = modules.modules;
    state.images = evidence.images || [];
    state.partitions = evidence.partitions || [];
    state.process = evidence.process || {};
    syncAssembly();
    if (status.case && status.case.name) {
      document.querySelector(".brand span").textContent = `Review of ${status.case.name}`;
    }
    await loadCases();
    if (!state.caseId && state.cases.length) state.caseId = state.cases[0].id;
    await loadArtefacts();
    render();
    schedulePoll();
  } catch (error) {
    health.textContent = "database unavailable";
    health.className = "health bad";
    showError(error);
  }
}

document.getElementById("view-table").addEventListener("click", async () => {
  state.view = "table";
  state.offset = 0;
  await loadArtefacts();
  render();
});
document.getElementById("view-gallery").addEventListener("click", async () => {
  state.view = "gallery";
  state.offset = 0;
  await loadArtefacts();
  render();
});
document.getElementById("view-timeline").addEventListener("click", async () => {
  state.view = "timeline";
  state.offset = 0;
  await loadArtefacts();
  render();
});
document.getElementById("view-files").addEventListener("click", async () => {
  state.view = "files";
  state.offset = 0;
  await loadArtefacts();
  render();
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
    if (act === "assemble") {
      const id = button.dataset.id;
      if (button.checked) {
        if (!state.assembly.includes(id)) state.assembly.push(id);
      } else {
        state.assembly = state.assembly.filter((item) => item !== id);
      }
      state.offset = 0;
      await loadArtefacts();
      showError(null);
      render();
      return;
    }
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
      schedulePoll();
      return;
    }
    if (act === "viewer") {
      state.viewer = button.dataset.tab || "preview";
      render();
      return;
    }
    if (act === "files") {
      state.filePath = button.dataset.path || "/";
      state.view = "files";
      await loadArtefacts();
      showError(null);
      render();
      return;
    }
    if (act === "filter-tag") {
      state.filter.tag = state.filter.tag === button.dataset.tag ? "" : button.dataset.tag;
      state.offset = 0;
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
        tag: state.filter.tag || "",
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
      return;
    }
    if (act === "open-file") {
      if (button.dataset.id) {
        await openArtefact(Number(button.dataset.id));
      } else {
        const params = new URLSearchParams();
        params.set("partition", button.dataset.partition || "");
        params.set("path", button.dataset.path || "");
        state.detail = await api(`/api/cases/${state.caseId}/open-file?${params.toString()}`);
        render();
      }
      showError(null);
      return;
    }
    if (act === "bookmark") {
      await api(`/api/cases/${state.caseId}/bookmarks`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ artefact_id: Number(button.dataset.id), note: "" }),
      });
      await api(`/api/cases/${state.caseId}/tags`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ artefact_id: Number(button.dataset.id), name: "Bookmark", comment: "" }),
      });
      await openArtefact(Number(button.dataset.id));
      await loadArtefacts();
      render();
      return;
    }
    if (act === "tag") {
      const select = document.getElementById("tag-name");
      let name = select ? select.value : "Bookmark";
      if (name === "__new__") {
        name = window.prompt("Tag name", "") || "";
      }
      const comment = (document.getElementById("tag-comment") || {}).value || "";
      await api(`/api/cases/${state.caseId}/tags`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ artefact_id: Number(button.dataset.id), name, comment }),
      });
      await openArtefact(Number(button.dataset.id));
      await loadArtefacts();
      render();
      return;
    }
    if (act === "untag") {
      await api(`/api/cases/${state.caseId}/tags/${button.dataset.id}?name=${encodeURIComponent(button.dataset.tag)}`, {
        method: "DELETE",
      });
      await openArtefact(Number(button.dataset.id));
      await loadArtefacts();
      render();
    }
  } catch (error) {
    showError(error);
  }
});

boot();

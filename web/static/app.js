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
  viewer: { tab: "preview", hexOffset: 0, tableFilter: "" },
  filter: { main: "", sub: "", type: "", tag: "", from: null, to: null, party: "", peer: "" },
  sort: "tree",
  detailView: null,
  detailKey: "",
  detailToken: 0,
  detailTall: false,
  vizData: null,
  vizWant: "",
  vizKey: "",
  vizHandle: null,
  mapFocus: null,
  offset: 0,
  limit: 150,
  loadingMore: false,
  openDirs: new Set(),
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

const VIZ_VIEWS = ["chart", "map", "graph"];
const VIEWS = ["table", "gallery", "timeline", "files", "chart", "map", "graph"];

/* The view kind a module declares for its artefact type: image, audio, video, text, pdf, html, record, table, email or hex. */
function kindOf(row) {
  const mod = state.modules.find((item) => item.artefact_type === row.artefact_type);
  return (mod && mod.view) || "hex";
}

function emptyFilter() {
  return { main: "", sub: "", type: "", tag: "", from: null, to: null, party: "", peer: "" };
}

/* The query string of the current filter. skip names the parts a view does not narrow by. */
function filterParams(skip = {}) {
  const params = new URLSearchParams();
  ["main", "sub", "type", "tag"].forEach((name) => {
    if (state.filter[name]) params.set(name, state.filter[name]);
  });
  if (!skip.time && state.filter.from !== null) params.set("from", String(state.filter.from));
  if (!skip.time && state.filter.to !== null) params.set("to", String(state.filter.to));
  if (!skip.party && state.filter.party) params.set("party", state.filter.party);
  if (!skip.party && state.filter.peer) params.set("peer", state.filter.peer);
  const query = document.getElementById("q").value.trim();
  if (query) params.set("q", query);
  if (document.getElementById("regex").checked) params.set("regex", "1");
  const sizeMin = document.getElementById("size-min").value.trim();
  const sizeMax = document.getElementById("size-max").value.trim();
  if (sizeMin) params.set("size_min", sizeMin);
  if (sizeMax) params.set("size_max", sizeMax);
  if (document.getElementById("hide-duplicates").checked) params.set("hide_duplicates", "1");
  if (document.getElementById("hide-known").checked) params.set("hide_known", "1");
  if (document.getElementById("carved-only").checked) params.set("carved", "1");
  const attrKey = document.getElementById("attr-key").value.trim();
  const attrValue = document.getElementById("attr-value").value.trim();
  if (attrKey && attrValue) {
    params.set("attr_key", attrKey);
    params.set("attr_value", attrValue);
  }
  const groupBy = document.getElementById("group-by").value;
  if (groupBy) params.set("group", groupBy);
  if (state.assembly.length) params.set("partitions", state.assembly.join(","));
  return params;
}

function effectiveSort() {
  if (state.sort !== "tree") return state.sort;
  return state.view === "timeline" || state.view === "chart" ? "timeline" : "tree";
}

/* Decoded attributes that come first when one artefact type is listed with its own columns. */
const COLUMN_ORDER = ["from", "to", "direction", "subject", "title", "url", "keyword", "currency", "wallet_kind", "body",
  "text", "author", "pages", "duration", "seconds", "program", "target", "encrypted_format", "detected", "extension",
  "latitude", "longitude"];

function typedColumns(rows) {
  const seen = new Map();
  rows.forEach((row) => {
    const attrs = row.attributes || {};
    Object.keys(attrs).forEach((key) => {
      // A flag that is off in every listed row is not worth a column.
      if (FV.genericKeys.has(key) || key === "event" || attrs[key] === null || attrs[key] === "" || attrs[key] === false) return;
      seen.set(key, (seen.get(key) || 0) + 1);
    });
  });
  const rank = (key) => {
    const at = COLUMN_ORDER.indexOf(key);
    return at < 0 ? COLUMN_ORDER.length : at;
  };
  return [...seen.keys()].sort((a, b) => rank(a) - rank(b) || seen.get(b) - seen.get(a) || a.localeCompare(b)).slice(0, 6);
}

function cellText(value) {
  if (value === null || value === undefined) return "";
  const text = typeof value === "object" ? JSON.stringify(value) : String(value);
  return text.length > 140 ? `${text.slice(0, 139)}…` : text;
}

function labelOf(key) {
  const text = String(key).replace(/_/g, " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function renderChips() {
  const host = document.getElementById("chips");
  const chips = [];
  if (state.filter.from !== null && state.filter.to !== null) {
    chips.push(["time", `Time ${fmtTime(state.filter.from)} to ${fmtTime(state.filter.to)}`]);
  }
  if (state.filter.party && state.filter.peer) chips.push(["party", `Between ${state.filter.party} and ${state.filter.peer}`]);
  else if (state.filter.party) chips.push(["party", `With ${state.filter.party}`]);
  if (state.filter.tag) chips.push(["tag", `Tag ${state.filter.tag}`]);
  host.hidden = !chips.length;
  host.innerHTML = chips.map(([name, text]) => `<span class="chip">${esc(text)}
    <button type="button" class="quiet" data-act="chip-clear" data-chip="${name}" aria-label="Remove filter: ${esc(text)}">×</button></span>`).join("");
}

function dropViz() {
  if (state.vizHandle && state.vizHandle.destroy) state.vizHandle.destroy();
  state.vizHandle = null;
  state.vizKey = "";
}

async function applyFilter() {
  state.offset = 0;
  await loadArtefacts();
  showError(null);
  render();
}

/* The chart, map or graph above the list. It is rebuilt only when its data changed, so panning and layout survive other updates. */
function renderViz() {
  const host = document.getElementById("viz");
  const list = document.getElementById("table");
  const item = currentCase();
  const on = VIZ_VIEWS.includes(state.view) && Boolean(state.vizData) && Boolean(item) && item.status !== "running";
  list.hidden = on && state.view === "map";
  if (!on) {
    dropViz();
    host.hidden = true;
    host.innerHTML = "";
    return;
  }
  host.hidden = false;
  host.className = `viz viz-${state.view}`;
  const picked = { party: state.filter.party, peer: state.filter.peer };
  if (state.vizKey === state.vizWant) {
    if (state.view === "graph" && state.vizHandle && state.vizHandle.repaint) state.vizHandle.repaint(picked);
  } else {
    dropViz();
    state.vizKey = state.vizWant;
    if (state.view === "chart") {
      const range = state.filter.from !== null && state.filter.to !== null ? { from: state.filter.from, to: state.filter.to } : null;
      FV.chart(host, state.vizData, {
        range,
        onRange: (from, to) => {
          state.filter.from = from;
          state.filter.to = to;
          applyFilter().catch(showError);
        },
      });
    } else if (state.view === "map") {
      state.vizHandle = FV.map(host, state.vizData.points || [], {
        onOpen: (id) => openArtefact(id).catch(showError),
      });
    } else {
      state.vizHandle = FV.graph(host, state.vizData, {
        picked,
        onParty: (party) => {
          const same = state.filter.party === party && !state.filter.peer;
          state.filter.party = same ? "" : party;
          state.filter.peer = "";
          applyFilter().catch(showError);
        },
        onPair: (party, peer) => {
          state.filter.party = party;
          state.filter.peer = peer;
          applyFilter().catch(showError);
        },
      });
    }
  }
  if (state.view === "map" && state.mapFocus && state.vizHandle && state.vizHandle.focus) {
    state.vizHandle.focus(state.mapFocus.lat, state.mapFocus.lon);
    state.mapFocus = null;
  }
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

function moreHtml() {
  if (state.rows.length >= state.total) {
    return state.total ? `<p class="pager hint">${state.rows.length} of ${state.total}</p>` : "";
  }
  return `<p class="pager hint">${state.rows.length} of ${state.total}. Scroll for more.</p>`;
}

async function loadMore() {
  if (!state.caseId || state.loadingMore || state.rows.length >= state.total) return;
  if (state.view === "files" || state.view === "map" || state.view === "chart" || state.view === "graph") return;
  state.loadingMore = true;
  const host = document.getElementById("table");
  const top = host.scrollTop;
  try {
    const params = filterParams();
    if (state.view === "graph") params.set("linked", "1");
    params.set("offset", String(state.rows.length));
    params.set("limit", String(state.view === "gallery" ? 80 : state.limit));
    params.set("sort", effectiveSort());
    const page = await api(`/api/cases/${state.caseId}/artefacts?${params.toString()}`);
    const seen = new Set(state.rows.map((row) => row.id));
    (page.artefacts || []).forEach((row) => {
      if (!seen.has(row.id)) state.rows.push(row);
    });
    state.total = page.total;
    renderTable();
    host.scrollTop = top;
  } finally {
    state.loadingMore = false;
  }
}

function bindListScroll() {
  const host = document.getElementById("table");
  if (host.dataset.scrollBound !== "1") {
    host.dataset.scrollBound = "1";
    host.addEventListener("scroll", () => {
      if (host.scrollTop + host.clientHeight >= host.scrollHeight - 80) loadMore().catch(showError);
    });
  }
  if (host.scrollHeight <= host.clientHeight + 8 && state.rows.length < state.total) {
    loadMore().catch(showError);
  }
}

function bindTreeToggle() {
  document.querySelectorAll("#table details[data-dir]").forEach((node) => {
    node.addEventListener("toggle", () => {
      const key = node.dataset.dir;
      if (!key) return;
      if (node.open) state.openDirs.add(key);
      else state.openDirs.delete(key);
      const top = document.getElementById("table").scrollTop;
      renderTable();
      document.getElementById("table").scrollTop = top;
    });
  });
}

function dirKey(partition, path) {
  return `${partition}:${path || "/"}`;
}

function treeHtml(node, partition) {
  const children = (node && node.children) || [];
  return children.map((child) => {
    if (child.kind === "dir") {
      const key = dirKey(partition, child.path || child.name);
      const open = state.openDirs.has(key);
      return `<details data-dir="${esc(key)}" ${open ? "open" : ""}><summary>${esc(child.name)}</summary>${open ? treeHtml(child, partition) : ""}</details>`;
    }
    return `<button type="button" class="quiet file-row" data-act="open-file" data-id="${esc(child.id || "")}" data-partition="${esc(partition)}" data-path="${esc(child.path || "")}"><b>${esc(child.name)}</b><small>${esc(fmtSize(child.size))}</small></button>`;
  }).join("");
}

function renderTable() {
  const host = document.getElementById("table");
  const item = currentCase();
  const summary = document.getElementById("summary");
  VIEWS.forEach((name) => {
    const button = document.getElementById(`view-${name}`);
    button.classList.toggle("active", state.view === name);
    button.setAttribute("aria-pressed", state.view === name ? "true" : "false");
  });
  const report = document.getElementById("report");
  report.href = item ? `/api/cases/${item.id}/report` : "#";
  const exportLink = document.getElementById("export");
  const exportParams = filterParams();
  if (state.view === "graph") exportParams.set("linked", "1");
  exportParams.set("sort", effectiveSort());
  exportLink.href = item ? `/api/cases/${item.id}/export.csv?${exportParams.toString()}` : "#";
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
  summary.textContent = `${state.total} in this filter`;
  if (state.view === "map") {
    const shown = state.vizData ? (state.vizData.points || []).length : 0;
    const total = state.vizData ? state.vizData.total : 0;
    summary.textContent = shown < total ? `${shown} of ${total} positions shown` : shown === 1 ? "1 position" : `${shown} positions`;
    host.innerHTML = "";
    return;
  }
  if (!state.rows.length && state.view !== "files") {
    host.innerHTML = '<p class="empty">No artefacts in this filter. Process the case if it is still new.</p>';
    return;
  }
  if (state.view === "gallery") {
    const cards = state.rows.map((row) => {
      const preview = kindOf(row) === "image" ? `<img loading="lazy" src="/api/artefacts/${row.id}/preview" alt="">` : `<span>${esc(row.artefact_type)}</span>`;
      return `<button type="button" class="card ${state.detail && state.detail.id === row.id ? "selected" : ""}" data-act="open" data-id="${row.id}">
        <div class="thumb">${preview}</div>
        <small>${esc(row.name || row.source_path || "")}</small>
      </button>`;
    }).join("");
    host.innerHTML = `<div class="gallery">${cards}</div>${moreHtml()}`;
    bindListScroll();
    return;
  }
  if (state.view === "files") {
    const parts = (state.tree && state.tree.partitions) || [];
    if (!parts.length) {
      host.innerHTML = '<p class="empty">No files/folder tree is stored in this case yet.</p>';
      return;
    }
    host.innerHTML = `<div class="file-tree">${parts.map((part) => {
      const key = dirKey(part.partition, "/");
      if (!state.openDirs.size) state.openDirs.add(key);
      const open = state.openDirs.has(key);
      return `<details data-dir="${esc(key)}" ${open ? "open" : ""}>
        <summary>${esc(part.partition)} <span class="count">${part.files || 0}</span></summary>
        ${open ? treeHtml(part.root, part.partition) : ""}
      </details>`;
    }).join("")}</div>`;
    bindTreeToggle();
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
          <small>${row.event ? `${esc(row.event)} · ` : ""}${esc(row.artefact_type)} · ${esc(row.source_path || "")}</small>
        </button>`).join("")}
      </section>`).join("")}</div>${moreHtml()}`;
    bindListScroll();
    return;
  }
  const selected = (row) => (state.detail && state.detail.id === row.id ? "selected" : "");
  const when = (row) => `<td class="mono">${esc(fmtTime(row.mtime))}${row.event ? `<small class="event-name">${esc(row.event)}</small>` : ""}</td>`;
  if (state.filter.type) {
    // One artefact type is listed: what its decoder found becomes the columns.
    const columns = typedColumns(state.rows);
    const rows = state.rows.map((row) => `<tr class="hit ${selected(row)}" data-act="open" data-id="${row.id}" tabindex="0">
      ${when(row)}
      <td>${esc(row.name || "")}</td>
      ${columns.map((key) => `<td>${esc(cellText((row.attributes || {})[key]))}</td>`).join("")}
      <td class="path">${esc(row.source_path || "")}</td>
    </tr>`).join("");
    host.innerHTML = `<table>
      <thead><tr><th>Time</th><th>Name</th>${columns.map((key) => `<th>${esc(labelOf(key))}</th>`).join("")}<th>Source</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>${moreHtml()}`;
    bindListScroll();
    return;
  }
  const rows = state.rows.map((row) => `<tr class="hit ${selected(row)}" data-act="open" data-id="${row.id}" tabindex="0">
    <td>${esc(row.main_category)} / ${esc(row.sub_category)}</td>
    <td>${esc(row.artefact_type)}</td>
    <td>${esc(row.name || "")}</td>
    <td class="path">${esc(row.source_path || "")}</td>
    <td>${esc(row.partition || "")}</td>
    <td>${esc(fmtSize(row.size))}</td>
    ${when(row)}
  </tr>`).join("");
  host.innerHTML = `<table>
    <thead><tr><th>Category</th><th>Type</th><th>Name</th><th>Source</th><th>Partition</th><th>Size</th><th>Time</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>${moreHtml()}`;
  bindListScroll();
}

async function renderDetail() {
  const host = document.getElementById("detail");
  const row = state.detail;
  // With an artefact open, the chart or graph above the list gives up part of its height.
  document.querySelector("main").classList.toggle("has-detail", Boolean(row));
  if (!row) {
    host.innerHTML = "";
    host.className = "detail";
    state.detailKey = "";
    return;
  }
  const view = state.detailView;
  const tags = row.tags || [];
  const tab = state.viewer.tab || "preview";
  // Rebuilding the panel would restart a playing video and drop what was typed, so it is done only on a change.
  const key = JSON.stringify([row.id, tab, state.viewer.hexOffset, tags, state.detailTall, state.tagNames]);
  if (key === state.detailKey) return;
  state.detailKey = key;
  state.detailToken += 1;
  const token = state.detailToken;
  const entry = Boolean(view && view.entry);
  const hasContent = Boolean(view ? view.content : row.content_path);
  const tabButton = (name, label) => `<button type="button" class="quiet ${tab === name ? "active" : ""}" data-act="viewer" data-tab="${name}" aria-pressed="${tab === name}">${label}</button>`;
  host.className = `detail ${state.detailTall ? "tall" : ""}`;
  host.innerHTML = `<div class="crumb">${esc(row.main_category)} / ${esc(row.sub_category)} / ${esc(row.artefact_type)}</div>
    <h3>${esc(row.name || row.source_path || "Artefact")}</h3>
    <div class="detail-actions">
      ${tabButton("preview", "Preview")}${tabButton("text", "Text")}${tabButton("hex", "Hex")}${tabButton("metadata", "Metadata")}
      <span class="gap"></span>
      ${entry ? `<button type="button" class="quiet" data-act="open-file" data-id="" data-partition="${esc(row.partition || "")}" data-path="${esc(row.source_path || "")}">Open source file</button>` : ""}
      ${hasContent ? `<a class="quiet-link" href="/api/artefacts/${row.id}/content" download>Download${entry ? " source file" : ""}</a>` : ""}
      <button type="button" class="quiet" data-act="detail-size">${state.detailTall ? "Smaller" : "Larger"}</button>
      <button type="button" class="quiet" data-act="detail-close">Close</button>
    </div>
    <div class="detail-actions">
      <select id="tag-name" aria-label="Tag">${state.tagNames.map((name) => `<option value="${esc(name)}">${esc(name)}</option>`).join("")}<option value="__new__">New tag…</option></select>
      <input id="tag-comment" type="text" placeholder="Comment" maxlength="200" aria-label="Comment for the tag">
      <button type="button" data-act="tag" data-id="${row.id}">Tag</button>
      <button type="button" class="quiet" data-act="bookmark" data-id="${row.id}">Bookmark</button>
      <button type="button" class="quiet" data-act="similar" data-id="${row.id}">Similar documents</button>
      <button type="button" class="quiet" data-act="similar-image" data-id="${row.id}">Similar pictures</button>
    </div>
    ${tags.length ? `<p class="hint">${tags.map((item) => `${esc(item.name)}${item.comment ? ": " + esc(item.comment) : ""} <button type="button" class="quiet" data-act="untag" data-id="${row.id}" data-tag="${esc(item.name)}">Remove</button>`).join(" · ")}</p>` : ""}
    <div id="pane" class="pane"><p class="hint">Loading…</p></div>`;
  const pane = document.createElement("div");
  pane.id = "pane";
  pane.className = "pane";
  try {
    state.viewer.query = document.getElementById("q").value.trim();
    await FV.renderViewer(pane, row, view, state.viewer);
  } catch (error) {
    pane.innerHTML = `<p class="hint">This item could not be shown: ${esc(error.message || String(error))}</p>`;
  }
  if (token !== state.detailToken) return;
  const old = host.querySelector("#pane");
  if (old) old.replaceWith(pane);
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
  renderChips();
  renderViz();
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
    state.vizData = null;
    const marks = await api(`/api/cases/${state.caseId}/bookmarks`);
    state.bookmarks = marks.bookmarks;
    return;
  }
  const params = filterParams();
  // Under the graph the list holds what the graph is drawn from: items with a sender and a recipient.
  if (state.view === "graph") params.set("linked", "1");
  params.set("offset", "0");
  params.set("limit", String(state.view === "gallery" ? 80 : state.limit));
  params.set("sort", effectiveSort());
  const countParams = new URLSearchParams();
  if (state.assembly.length) countParams.set("partitions", state.assembly.join(","));
  // The chart spans all times and the graph all parties, so a selection made in them does not shrink them.
  let vizQuery = "";
  if (state.view === "chart") vizQuery = `histogram?${filterParams({ time: true }).toString()}`;
  else if (state.view === "map") vizQuery = `map?${filterParams().toString()}`;
  else if (state.view === "graph") vizQuery = `graph?${filterParams({ party: true }).toString()}`;
  const countQuery = countParams.toString();
  const fileParams = new URLSearchParams();
  fileParams.set("path", state.filePath || "/");
  if (state.assembly.length) fileParams.set("partitions", state.assembly.join(","));
  const [counts, page, marks, tagged, summary, files, tree, viz] = await Promise.all([
    api(`/api/cases/${state.caseId}/counts${countQuery ? `?${countQuery}` : ""}`),
    api(`/api/cases/${state.caseId}/artefacts?${params.toString()}`),
    api(`/api/cases/${state.caseId}/bookmarks`),
    api(`/api/cases/${state.caseId}/tags`),
    api(`/api/cases/${state.caseId}/summary${countQuery ? `?${countQuery}` : ""}`),
    api(`/api/cases/${state.caseId}/files?${fileParams.toString()}`),
    api(`/api/cases/${state.caseId}/tree${countQuery ? `?${countQuery}` : ""}`),
    vizQuery ? api(`/api/cases/${state.caseId}/${vizQuery}`) : Promise.resolve(null),
  ]);
  state.vizData = viz;
  if (viz) {
    const size = viz.buckets ? [viz.total, viz.buckets.length, state.filter.from, state.filter.to]
      : viz.points ? [viz.total, viz.points.length]
        : [viz.parties, viz.edges.length, viz.edges.reduce((sum, edge) => sum + edge.n, 0)];
    state.vizWant = `${vizQuery}|${size.join(",")}`;
  }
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

async function showArtefact(row) {
  let view = null;
  try {
    const response = await fetch(`/api/artefacts/${row.id}/view`);
    if (response.ok) view = await response.json();
  } catch (error) {
    view = null;
  }
  if (!state.detail || state.detail.id !== row.id) {
    state.viewer.hexOffset = 0;
    state.viewer.tableFilter = "";
  }
  state.detail = row;
  state.detailView = view;
  render();
}

async function openArtefact(id) {
  await showArtefact(await api(`/api/artefacts/${id}`));
}

async function selectCase(id) {
  state.caseId = id;
  state.offset = 0;
  state.detail = null;
  state.filter = emptyFilter();
  state.filePath = "/";
  state.openDirs = new Set();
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
    health.textContent = status.gpu ? "ready for several clients, " + (status.gpu_name || "NVIDIA GPU") : "ready for several clients";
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

VIEWS.forEach((name) => {
  document.getElementById(`view-${name}`).addEventListener("click", async () => {
    state.view = name;
    state.offset = 0;
    try {
      await loadArtefacts();
      showError(null);
      render();
    } catch (error) {
      showError(error);
    }
  });
});

document.getElementById("sort").addEventListener("change", (event) => {
  state.sort = event.target.value;
  applyFilter().catch(showError);
});

let resizeTimer = 0;
window.addEventListener("resize", () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => {
    if (state.view !== "chart") return;
    state.vizKey = "";
    renderViz();
  }, 150);
});

document.body.addEventListener("keydown", (event) => {
  if (event.key !== "Enter") return;
  if (event.target.id === "hex-offset") {
    const jump = document.querySelector('[data-act="hex-jump"]');
    if (jump) jump.click();
    return;
  }
  const row = event.target.closest('tr[data-act="open"]');
  if (row) row.click();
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

["regex", "hide-duplicates", "hide-known", "carved-only", "size-min", "size-max", "attr-key", "attr-value", "group-by"].forEach((id) => {
  document.getElementById(id).addEventListener("change", () => {
    applyFilter().catch(showError);
  });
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
      state.viewer.tab = button.dataset.tab || "preview";
      render();
      return;
    }
    if (act === "hex-go" || act === "hex-jump") {
      let offset = Number(button.dataset.offset || 0);
      if (act === "hex-jump") {
        const text = (document.getElementById("hex-offset").value || "").trim().toLowerCase();
        offset = text.startsWith("0x") ? parseInt(text.slice(2), 16) : parseInt(text, 10);
        if (!Number.isFinite(offset) || offset < 0) throw new Error("The offset must be a number, decimal or 0x hexadecimal.");
      }
      state.viewer.hexOffset = Math.floor(offset / 16) * 16;
      render();
      showError(null);
      return;
    }
    if (act === "detail-size") {
      state.detailTall = !state.detailTall;
      render();
      return;
    }
    if (act === "detail-close") {
      state.detail = null;
      state.detailView = null;
      render();
      return;
    }
    if (act === "chip-clear") {
      if (button.dataset.chip === "time") {
        state.filter.from = null;
        state.filter.to = null;
      } else if (button.dataset.chip === "party") {
        state.filter.party = "";
        state.filter.peer = "";
      } else {
        state.filter.tag = "";
      }
      await applyFilter();
      return;
    }
    if (act === "show-on-map") {
      const attrs = (state.detail && state.detail.attributes) || {};
      // The map then shows every position in the case, with this one ringed.
      state.mapFocus = { lat: attrs.latitude, lon: attrs.longitude };
      state.filter.main = "";
      state.filter.sub = "";
      state.filter.type = "";
      state.detailTall = false;
      state.view = "map";
      await applyFilter();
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
    if (act === "similar") {
      const found = await api(`/api/artefacts/${button.dataset.id}/similar`);
      state.rows = found.artefacts || [];
      state.total = state.rows.length;
      state.offset = 0;
      state.view = "table";
      showError(null);
      render();
      return;
    }
    if (act === "similar-image") {
      const found = await api(`/api/artefacts/${button.dataset.id}/similar-image`);
      state.rows = found.artefacts || [];
      state.total = state.rows.length;
      state.offset = 0;
      state.view = "gallery";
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
        ...state.filter,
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
      await loadMore();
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
        await showArtefact(await api(`/api/cases/${state.caseId}/open-file?${params.toString()}`));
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

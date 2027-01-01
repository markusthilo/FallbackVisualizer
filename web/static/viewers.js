/* Viewers for one artefact. Which one is used follows the view kind the decoder wrote into view.json. */

const FVV = window.FV || (window.FV = {});

/* Attributes every file record carries. They are listed under Metadata, not in the decoded record. */
FVV.genericKeys = new Set([
  "source", "type", "mode", "permissions", "uid", "gid", "nlink", "inode", "atime", "ctime", "mtime", "crtime",
  "carved", "filesystem", "fstype", "link_target", "volume", "path", "name", "size", "md5", "sha1", "magic",
  "meta_path", "content_path", "entry",
]);

function vEsc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));
}

function vText(value) {
  if (value === null || value === undefined) return "";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function vLabel(key) {
  const text = String(key).replace(/_/g, " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/* What comes first in a decoded record. The rest follows in alphabetical order. */
FVV.fieldOrder = ["from", "to", "direction", "sender", "recipients", "subject", "body", "text", "title", "url", "name",
  "keyword", "currency", "latitude", "longitude"];

FVV.decodedFields = function decodedFields(row) {
  const attrs = row.attributes && typeof row.attributes === "object" ? row.attributes : {};
  const rank = (key) => {
    const at = FVV.fieldOrder.indexOf(key);
    return at < 0 ? FVV.fieldOrder.length : at;
  };
  return Object.keys(attrs)
    .filter((key) => !FVV.genericKeys.has(key) && attrs[key] !== null && attrs[key] !== "")
    .sort((a, b) => rank(a) - rank(b) || a.localeCompare(b))
    .map((key) => [key, attrs[key]]);
};

function recordHtml(row) {
  const fields = FVV.decodedFields(row);
  if (!fields.length) return "";
  return `<dl class="record">${fields.map(([key, value]) => `<dt>${vEsc(vLabel(key))}</dt><dd>${vEsc(vText(value))}</dd>`).join("")}</dl>`;
}

function placeHtml(row) {
  const attrs = row.attributes || {};
  if (typeof attrs.latitude !== "number" || typeof attrs.longitude !== "number") return "";
  return `<p class="place">Position ${attrs.latitude.toFixed(5)}, ${attrs.longitude.toFixed(5)}
    ${attrs.place_source ? `<small>from ${vEsc(attrs.place_source)}</small>` : ""}
    <button type="button" class="quiet" data-act="show-on-map" data-id="${row.id}">Show on map</button></p>`;
}

/* Text of a mail without the header lines the decoder puts in front of the body. */
function mailBody(text) {
  const lines = text.split("\n");
  if (!/^(From|To|Cc|Bcc|Subject|Date):/.test(lines[0] || "")) return text;
  let index = 0;
  while (index < lines.length && /^[A-Za-z][A-Za-z0-9_-]*:( |$)/.test(lines[index])) index += 1;
  while (index < lines.length && !lines[index].trim()) index += 1;
  return lines.slice(index).join("\n");
}

function tableHtml(table, filter) {
  const needle = (filter || "").toLowerCase();
  const rows = needle
    ? table.rows.filter((cells) => cells.some((cell) => vText(cell).toLowerCase().includes(needle)))
    : table.rows;
  const shown = rows.slice(0, 500);
  const note = `${rows.length} of ${table.total ?? table.rows.length} rows${table.truncated ? " (the decoder kept only the first rows)" : ""}${rows.length > shown.length ? `, first ${shown.length} shown` : ""}`;
  return `<p class="hint">${vEsc(note)}</p>
    <div class="grid-wrap"><table class="grid">
      <thead><tr>${table.columns.map((name) => `<th>${vEsc(name)}</th>`).join("")}</tr></thead>
      <tbody>${shown.map((cells) => `<tr>${cells.map((cell) => `<td>${vEsc(vText(cell))}</td>`).join("")}</tr>`).join("")}</tbody>
    </table></div>`;
}

function highlightHits(text, query) {
  const raw = vEsc(text);
  const needle = (query || "").trim();
  if (!needle) return raw;
  const escaped = needle.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  try {
    return raw.replace(new RegExp(escaped, "gi"), (match) => `<mark>${match}</mark>`);
  } catch (error) {
    return raw;
  }
}

function hitList(text, query) {
  const needle = (query || "").trim().toLowerCase();
  if (!needle || !text) return [];
  const hits = [];
  const lower = text.toLowerCase();
  let at = 0;
  while (hits.length < 50) {
    const found = lower.indexOf(needle, at);
    if (found < 0) break;
    const start = Math.max(0, found - 40);
    const end = Math.min(text.length, found + needle.length + 40);
    hits.push(text.slice(start, end).replace(/\s+/g, " "));
    at = found + needle.length;
  }
  return hits;
}

function hexRows(hex, offset) {
  const lines = [];
  for (let at = 0; at < hex.length; at += 32) {
    const chunk = hex.slice(at, at + 32);
    const bytes = [];
    let ascii = "";
    for (let i = 0; i < chunk.length; i += 2) {
      const pair = chunk.slice(i, i + 2);
      bytes.push(pair);
      const code = parseInt(pair, 16);
      ascii += code >= 32 && code < 127 ? String.fromCharCode(code) : ".";
    }
    const left = bytes.slice(0, 8).join(" ").padEnd(23, " ");
    const right = bytes.slice(8).join(" ").padEnd(23, " ");
    lines.push(`${(offset + at / 2).toString(16).padStart(10, "0")}  ${left}  ${right}  ${ascii}`);
  }
  return lines.join("\n");
}

FVV.hexPage = 4096;

/* The paged hex viewer. state keeps the offset between renders. */
async function hexViewer(host, row, view, state) {
  const offset = Math.max(0, state.hexOffset || 0);
  let page;
  try {
    const response = await fetch(`/api/artefacts/${row.id}/hexpage?offset=${offset}&length=${FVV.hexPage}`);
    if (!response.ok) throw new Error("no content");
    page = await response.json();
  } catch (error) {
    // A hit without a file behind it may still carry the dump its decoder wrote.
    const fallback = await fetch(`/api/artefacts/${row.id}/hex`).then((response) => (response.ok ? response.text() : "")).catch(() => "");
    host.innerHTML = fallback ? `<pre class="viewer hex">${vEsc(fallback)}</pre>` : '<p class="hint">No bytes to show for this item.</p>';
    return;
  }
  const last = Math.max(0, Math.floor((page.size - 1) / FVV.hexPage) * FVV.hexPage);
  const whose = view && view.entry ? "the file this record was decoded from" : "this file";
  host.innerHTML = `<div class="hex-tools">
      <button type="button" class="quiet" data-act="hex-go" data-offset="0" ${offset === 0 ? "disabled" : ""}>First</button>
      <button type="button" class="quiet" data-act="hex-go" data-offset="${Math.max(0, offset - FVV.hexPage)}" ${offset === 0 ? "disabled" : ""}>Previous</button>
      <button type="button" class="quiet" data-act="hex-go" data-offset="${offset + FVV.hexPage}" ${offset >= last ? "disabled" : ""}>Next</button>
      <button type="button" class="quiet" data-act="hex-go" data-offset="${last}" ${offset >= last ? "disabled" : ""}>Last</button>
      <input id="hex-offset" type="text" inputmode="numeric" value="0x${offset.toString(16)}" aria-label="Offset, decimal or 0x hexadecimal">
      <button type="button" class="quiet" data-act="hex-jump">Go to offset</button>
      <span class="hint">Bytes ${offset} to ${offset + page.length} of ${page.size} in ${whose}</span>
    </div>
    <pre class="viewer hex">${vEsc(page.length ? hexRows(page.hex, page.offset) : "The file is empty.")}</pre>`;
}

/*
 * Draw the chosen tab of one artefact into host.
 * row: the artefact. view: its view.json or null. state: {tab, hexOffset, tableFilter}.
 */
FVV.renderViewer = async function renderViewer(host, row, view, state) {
  const tab = state.tab || "preview";
  const kind = (view && view.kind) || "hex";
  const isFile = !view || !view.entry;        // an entry is one record inside a file; its content is that whole file
  const base = `/api/artefacts/${row.id}`;
  const hasContent = Boolean(view ? view.content : row.content_path);

  if (tab === "hex") {
    await hexViewer(host, row, view, state);
    return;
  }
  if (tab === "metadata") {
    const fields = [
      ["Partition", row.partition], ["Volume", row.volume], ["Path", row.source_path], ["Name", row.name],
      ["Size", row.size == null ? "" : `${row.size} bytes`], ["Time (UTC)", row.mtime == null ? "" : new Date(row.mtime * 1000).toISOString().replace(".000Z", "Z")],
      ["MD5", row.md5], ["SHA1", row.sha1], ["Work folder", row.work_path], ["Meta", row.meta_path], ["Content", row.content_path],
    ];
    const attrs = row.attributes && typeof row.attributes === "object" ? row.attributes : {};
    Object.keys(attrs).sort().forEach((key) => fields.push([key, vText(attrs[key])]));
    host.innerHTML = `<dl>${fields.map(([key, value]) => `<dt>${vEsc(key)}</dt><dd>${vEsc(value ?? "")}</dd>`).join("")}</dl>`;
    return;
  }

  let text = "";
  if (!view || view.text) {
    text = await fetch(`${base}/text`).then((response) => (response.ok ? response.text() : "")).catch(() => "");
  }
  if (tab === "text") {
    host.innerHTML = text ? `<pre class="viewer">${highlightHits(text, state.query)}</pre>` : '<p class="hint">The decoder extracted no text from this item.</p>';
    const hits = hitList(text, state.query);
    if (hits.length) {
      host.innerHTML += `<div class="hits"><p class="hint">${hits.length} search hits</p><ol>${hits.map((item, index) =>
        `<li><button type="button" class="quiet" data-hit="${index}">${vEsc(item)}</button></li>`).join("")}</ol></div>`;
    }
    return;
  }

  // Preview tab.
  let html = placeHtml(row);
  if (kind === "image") {
    const src = view && view.preview ? `${base}/preview` : `${base}/content?as=inline`;
    html += `<a href="${base}/content?as=inline" target="_blank" rel="noopener" title="Open the picture in full size"><img class="preview" src="${src}" alt="${vEsc(row.name || "picture")}"></a>${recordHtml(row)}`;
  } else if (kind === "audio" && isFile) {
    html += `<audio controls preload="metadata" src="${base}/content?as=inline"></audio>${recordHtml(row)}`;
  } else if (kind === "video" && isFile) {
    html += `<video controls preload="metadata" src="${base}/content?as=inline"></video>${recordHtml(row)}`;
  } else if (kind === "pdf" && isFile) {
    html += `<iframe class="doc" title="PDF document" src="${base}/content?as=inline"></iframe>${recordHtml(row)}`;
  } else if (kind === "html" && isFile) {
    html += `<p class="hint">The page is shown without scripts, forms and anything it would fetch from the network.</p>
      <iframe class="doc page" title="Web page from evidence" sandbox="" referrerpolicy="no-referrer" src="${base}/content?as=html"></iframe>
      ${recordHtml(row)}`;
  } else if (kind === "email") {
    const attrs = row.attributes || {};
    const head = [["From", attrs.sender || attrs.from], ["To", attrs.recipients || attrs.to], ["Cc", attrs.cc], ["Bcc", attrs.bcc], ["Date", attrs.date || attrs.sent]]
      .filter(([, value]) => value)
      .map(([key, value]) => `<dt>${key}</dt><dd>${vEsc(vText(value))}</dd>`).join("");
    html += `<article class="mail">
        <h4>${vEsc(attrs.subject || "(no subject)")}</h4>
        <dl>${head}</dl>
        <pre class="viewer mail-body">${vEsc(mailBody(text) || "(no readable body)")}</pre>
      </article>`;
  } else if (kind === "chat") {
    const attrs = row.attributes || {};
    const body = attrs.body || attrs.text || mailBody(text) || "";
    html += `<article class="chat">
        <header>
          <b>${vEsc(attrs.from || attrs.name || row.name || "message")}</b>
          ${attrs.to ? `<span>to ${vEsc(vText(attrs.to))}</span>` : ""}
          ${attrs.timestamp || attrs.sent ? `<small>${vEsc(vText(attrs.timestamp || attrs.sent))}</small>` : ""}
        </header>
        <pre class="viewer chat-body">${vEsc(body || "(no readable body)")}</pre>
      </article>${recordHtml(row)}`;
  } else if (kind === "table") {
    html += recordHtml(row);
  } else if (kind === "record") {
    html += recordHtml(row) || (text ? `<pre class="viewer">${vEsc(text)}</pre>` : "");
  } else if (kind === "text") {
    html += text ? `<pre class="viewer">${highlightHits(text, state.query)}</pre>` : recordHtml(row);
  } else {
    html += recordHtml(row);
  }

  let table = null;
  if (view && view.table) {
    table = await fetch(`${base}/table`).then((response) => (response.ok ? response.json() : null)).catch(() => null);
  }
  if (table && Array.isArray(table.columns) && Array.isArray(table.rows)) {
    html += `<div class="hex-tools"><input id="table-filter" type="search" placeholder="Filter these rows" value="${vEsc(state.tableFilter || "")}" autocomplete="off"></div>
      <div id="table-rows">${tableHtml(table, state.tableFilter)}</div>`;
  }
  if (!html.trim()) {
    html = hasContent
      ? '<p class="hint">No decoded view for this item. The Hex tab shows its bytes.</p>'
      : '<p class="hint">Nothing to preview for this item.</p>';
  }
  host.innerHTML = html;
  const filter = host.querySelector("#table-filter");
  if (filter && table) {
    filter.addEventListener("input", () => {
      state.tableFilter = filter.value;
      host.querySelector("#table-rows").innerHTML = tableHtml(table, filter.value);
    });
  }
};

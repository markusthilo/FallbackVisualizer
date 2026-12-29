/* Time chart, map and link graph. Each draws into a host element and reports what the user picks. */

const FV = window.FV || (window.FV = {});

FV.palette = ["#e0a15a", "#6fb3b8", "#8fbf8a", "#a58bd0", "#d98a9f", "#7a9fd6", "#c9c08a", "#e08b7a", "#93a79b", "#b8d0e0"];

FV.colorFor = (() => {
  const seen = new Map();
  return (name) => {
    if (!seen.has(name)) seen.set(name, FV.palette[seen.size % FV.palette.length]);
    return seen.get(name);
  };
})();

function fvEsc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));
}

function fvIso(seconds) {
  const date = new Date(Number(seconds) * 1000);
  return Number.isNaN(date.getTime()) ? "" : date.toISOString().replace(".000Z", "Z");
}

/* ---- time chart ---- */

/* The start of the span that follows the one starting at t. Months and years are not of fixed length. */
function nextSlot(t, unit) {
  const date = new Date(t * 1000);
  if (unit === "hour") return t + 3600;
  if (unit === "day") return t + 86400;
  if (unit === "week") return t + 7 * 86400;
  if (unit === "month") return Date.UTC(date.getUTCFullYear(), date.getUTCMonth() + 1, 1) / 1000;
  return Date.UTC(date.getUTCFullYear() + 1, 0, 1) / 1000;
}

function slotLabel(t, unit) {
  const iso = fvIso(t);
  if (unit === "hour") return `${iso.slice(0, 10)} ${iso.slice(11, 16)}`;
  if (unit === "day" || unit === "week") return iso.slice(0, 10);
  if (unit === "month") return iso.slice(0, 7);
  return iso.slice(0, 4);
}

/*
 * data: what /histogram returns. opts.range is the selected {from, to} or null.
 * opts.onRange(from, to) is called with the span the user picked, or (null, null) to clear.
 */
FV.chart = function chart(host, data, opts) {
  const buckets = data.buckets || [];
  if (!buckets.length) {
    host.innerHTML = '<p class="empty">No artefact in this filter carries a time.</p>';
    return;
  }
  const byStart = new Map(buckets.map((item) => [item.t, item]));
  const slots = [];
  let t = buckets[0].t;
  const last = buckets[buckets.length - 1].t;
  while (t <= last && slots.length < 2000) {
    slots.push(byStart.get(t) || { t, n: 0, by: {} });
    t = nextSlot(t, data.unit);
  }
  const width = Math.max(host.clientWidth - 24, 320);
  const height = 250;
  const pad = { left: 48, right: 12, top: 14, bottom: 34 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;
  const peak = Math.max(...slots.map((item) => item.n), 1);
  const step = plotW / slots.length;
  const barW = Math.max(1, Math.min(step - 1, 46));
  const range = opts.range;
  const cats = data.categories || [];

  let bars = "";
  slots.forEach((slot, index) => {
    const x = pad.left + index * step + (step - barW) / 2;
    const end = nextSlot(slot.t, data.unit);
    const picked = range && slot.t < range.to && end > range.from;
    let y = pad.top + plotH;
    let parts = "";
    cats.forEach((cat) => {
      const n = slot.by[cat] || 0;
      if (!n) return;
      const h = Math.max((n / peak) * plotH, 1);
      y -= h;
      parts += `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${h.toFixed(1)}" fill="${FV.colorFor(cat)}"></rect>`;
    });
    const detail = cats.filter((cat) => slot.by[cat]).map((cat) => `${cat}: ${slot.by[cat]}`).join("\n");
    bars += `<g class="bar ${picked ? "picked" : ""} ${range && !picked ? "dim" : ""}" data-from="${slot.t}" data-to="${end}" tabindex="0" role="button" aria-label="${fvEsc(slotLabel(slot.t, data.unit))}, ${slot.n} artefacts">
      <title>${fvEsc(slotLabel(slot.t, data.unit))}\n${slot.n} artefacts${detail ? "\n" + fvEsc(detail) : ""}</title>
      <rect class="hitbox" x="${(pad.left + index * step).toFixed(1)}" y="${pad.top}" width="${step.toFixed(1)}" height="${plotH}"></rect>
      ${parts}
    </g>`;
  });

  let axis = "";
  [0, 0.5, 1].forEach((frac) => {
    const y = pad.top + plotH - frac * plotH;
    axis += `<line class="grid" x1="${pad.left}" x2="${width - pad.right}" y1="${y}" y2="${y}"></line>
      <text class="tick" x="${pad.left - 6}" y="${y + 4}" text-anchor="end">${Math.round(frac * peak)}</text>`;
  });
  const labelEvery = Math.max(1, Math.ceil(slots.length / Math.max(1, Math.floor(plotW / 90))));
  slots.forEach((slot, index) => {
    if (index % labelEvery) return;
    axis += `<text class="tick" x="${(pad.left + index * step + step / 2).toFixed(1)}" y="${height - 12}" text-anchor="middle">${fvEsc(slotLabel(slot.t, data.unit))}</text>`;
  });

  const legend = cats.map((cat) => `<span class="key"><i style="background:${FV.colorFor(cat)}"></i>${fvEsc(cat)}</span>`).join("");
  const picked = range ? `<span class="picked-range">${fvEsc(fvIso(range.from))} to ${fvEsc(fvIso(range.to))}</span>
      <button type="button" class="quiet" data-chart="clear">Show all times</button>` : `<span class="hint">Click a bar to list that span. Shift-click a second bar to widen it.</span>`;
  host.innerHTML = `<div class="chart">
    <div class="chart-head"><b>${data.total} artefacts with a time, per ${fvEsc(data.unit)}</b>${picked}</div>
    <svg viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="Artefacts over time">${axis}${bars}</svg>
    <div class="legend">${legend}</div>
  </div>`;

  const pick = (bar, extend) => {
    let from = Number(bar.dataset.from);
    let to = Number(bar.dataset.to);
    if (extend && range) {
      from = Math.min(from, range.from);
      to = Math.max(to, range.to);
    } else if (range && range.from === from && range.to === to) {
      opts.onRange(null, null);
      return;
    }
    opts.onRange(from, to);
  };
  host.querySelectorAll(".bar").forEach((bar) => {
    bar.addEventListener("click", (event) => pick(bar, event.shiftKey));
    bar.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        pick(bar, event.shiftKey);
      }
    });
  });
  const clear = host.querySelector('[data-chart="clear"]');
  if (clear) clear.addEventListener("click", () => opts.onRange(null, null));
};

/* ---- map ---- */

let worldPromise = null;

/* Country outlines, read once. Rings come as a first point and steps; they are expanded to plain coordinates. */
function loadWorld() {
  if (!worldPromise) {
    worldPromise = fetch("/static/world.json").then((response) => response.json()).then((world) => {
      const scale = world.scale || 100;
      return world.countries.map((country) => {
        let minX = 180, maxX = -180, minY = 90, maxY = -90;
        // The name goes on the largest piece of land, not between a country and its far islands.
        let label = { area: -1, lon: 0, lat: 0, span: 0 };
        const rings = country.r.map((steps) => {
          const ring = new Float32Array(steps.length);
          let lon = 0, lat = 0;
          let west = 180, east = -180, south = 90, north = -90;
          for (let i = 0; i < steps.length; i += 2) {
            lon += steps[i];
            lat += steps[i + 1];
            ring[i] = lon / scale;
            ring[i + 1] = lat / scale;
            if (ring[i] < west) west = ring[i];
            if (ring[i] > east) east = ring[i];
            if (ring[i + 1] < south) south = ring[i + 1];
            if (ring[i + 1] > north) north = ring[i + 1];
          }
          const area = (east - west) * (north - south);
          if (area > label.area) label = { area, lon: (west + east) / 2, lat: (south + north) / 2, span: east - west };
          minX = Math.min(minX, west);
          maxX = Math.max(maxX, east);
          minY = Math.min(minY, south);
          maxY = Math.max(maxY, north);
          return ring;
        });
        return { name: country.n, rings, minX, maxX, minY, maxY, label };
      });
    });
  }
  return worldPromise;
}

/* Web Mercator on a unit square: x and y run from 0 to 1. */
function mercX(lon) {
  return (lon + 180) / 360;
}

function mercY(lat) {
  const clamped = Math.max(-85, Math.min(85, lat));
  const rad = (clamped * Math.PI) / 180;
  return 0.5 - Math.log(Math.tan(Math.PI / 4 + rad / 2)) / (2 * Math.PI);
}

/*
 * points: [{id, name, artefact_type, mtime, lat, lon}]. opts.onOpen(id) opens one artefact.
 * Returns an object with destroy().
 */
FV.map = function map(host, points, opts) {
  host.innerHTML = `<div class="map">
    <canvas tabindex="0" aria-label="Map of artefacts that carry a position. Drag to move, scroll to zoom."></canvas>
    <div class="map-tools">
      <button type="button" class="quiet" data-map="in" aria-label="Zoom in">+</button>
      <button type="button" class="quiet" data-map="out" aria-label="Zoom out">−</button>
      <button type="button" class="quiet" data-map="fit">Fit</button>
    </div>
    <div class="map-tip" hidden></div>
    <div class="map-list" hidden></div>
    <div class="map-note">${points.length === 1 ? "1 position" : `${points.length} positions`} · outlines: Natural Earth</div>
  </div>`;
  const canvas = host.querySelector("canvas");
  const tip = host.querySelector(".map-tip");
  const list = host.querySelector(".map-list");
  const ctx = canvas.getContext("2d");
  const view = { x: 0.5, y: 0.5, zoom: 1 }; // centre in unit-square coordinates; zoom 1 shows the world across the width
  let world = [];
  let clusters = [];
  let width = 0;
  let height = 0;
  let drag = null;
  let alive = true;
  let marker = null;
  let placed = false;
  const projected = points.map((point) => ({ point, x: mercX(point.lon), y: mercY(point.lat) }));

  const scale = () => width * view.zoom;
  const toScreen = (x, y) => [(x - view.x) * scale() + width / 2, (y - view.y) * scale() + height / 2];

  function clamp() {
    view.zoom = Math.max(0.8, Math.min(view.zoom, 4000));
    view.x = Math.max(0, Math.min(1, view.x));
    view.y = Math.max(0, Math.min(1, view.y));
  }

  function fit() {
    if (!projected.length) {
      view.x = 0.5;
      view.y = 0.42;
      view.zoom = 1;
      return;
    }
    const xs = projected.map((item) => item.x);
    const ys = projected.map((item) => item.y);
    const minX = Math.min(...xs), maxX = Math.max(...xs), minY = Math.min(...ys), maxY = Math.max(...ys);
    view.x = (minX + maxX) / 2;
    view.y = (minY + maxY) / 2;
    const spanX = Math.max(maxX - minX, 0.004);
    const spanY = Math.max(maxY - minY, 0.004);
    view.zoom = Math.min((0.8 * width) / (spanX * width), (0.8 * height) / (spanY * width), 400);
    clamp();
  }

  function cluster() {
    const cell = 34;
    const cells = new Map();
    projected.forEach((item) => {
      const [sx, sy] = toScreen(item.x, item.y);
      if (sx < -cell || sy < -cell || sx > width + cell || sy > height + cell) return;
      const key = `${Math.floor(sx / cell)}:${Math.floor(sy / cell)}`;
      let group = cells.get(key);
      if (!group) {
        group = { sx: 0, sy: 0, items: [] };
        cells.set(key, group);
      }
      group.sx += sx;
      group.sy += sy;
      group.items.push(item);
    });
    clusters = [...cells.values()].map((group) => ({
      x: group.sx / group.items.length,
      y: group.sy / group.items.length,
      items: group.items,
      r: Math.min(7 + Math.sqrt(group.items.length) * 2.2, 26),
    }));
  }

  function draw() {
    if (!alive || !width || !height) return;
    const ratio = window.devicePixelRatio || 1;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.fillStyle = "#0f1513";
    ctx.fillRect(0, 0, width, height);
    const s = scale();
    const left = view.x - width / 2 / s;
    const right = view.x + width / 2 / s;

    // Graticule every 30 degrees while far out, every 10 closer in.
    const every = view.zoom < 3 ? 30 : view.zoom < 12 ? 10 : 2;
    ctx.strokeStyle = "rgba(147, 167, 155, 0.10)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (let lon = -180; lon <= 180; lon += every) {
      const [sx] = toScreen(mercX(lon), 0);
      ctx.moveTo(sx, 0);
      ctx.lineTo(sx, height);
    }
    for (let lat = -80; lat <= 80; lat += every) {
      const [, sy] = toScreen(0, mercY(lat));
      ctx.moveTo(0, sy);
      ctx.lineTo(width, sy);
    }
    ctx.stroke();

    ctx.fillStyle = "#232b27";
    ctx.strokeStyle = "#3d5047";
    ctx.lineWidth = 0.8;
    const labels = [];
    world.forEach((country) => {
      if (mercX(country.maxX) < left || mercX(country.minX) > right) return;
      ctx.beginPath();
      country.rings.forEach((ring) => {
        for (let i = 0; i < ring.length; i += 2) {
          const sx = (mercX(ring[i]) - view.x) * s + width / 2;
          const sy = (mercY(ring[i + 1]) - view.y) * s + height / 2;
          if (i === 0) ctx.moveTo(sx, sy);
          else ctx.lineTo(sx, sy);
        }
        ctx.closePath();
      });
      ctx.fill("evenodd");
      ctx.stroke();
      const spanPx = (country.label.span / 360) * s;
      if (spanPx > 70 && spanPx < width * 1.5) {
        const [lx, ly] = toScreen(mercX(country.label.lon), mercY(country.label.lat));
        labels.push([country.name, lx, ly]);
      }
    });
    ctx.fillStyle = "rgba(147, 167, 155, 0.75)";
    ctx.font = '11px "Segoe UI", "Liberation Sans", sans-serif';
    ctx.textAlign = "center";
    labels.forEach(([name, lx, ly]) => ctx.fillText(name, lx, ly));

    cluster();
    clusters.forEach((group) => {
      ctx.beginPath();
      ctx.arc(group.x, group.y, group.r, 0, Math.PI * 2);
      ctx.fillStyle = "rgba(224, 161, 90, 0.85)";
      ctx.fill();
      ctx.lineWidth = 1.5;
      ctx.strokeStyle = "#2a2116";
      ctx.stroke();
      if (group.items.length > 1) {
        ctx.fillStyle = "#2a2116";
        ctx.font = 'bold 11px "Segoe UI", "Liberation Sans", sans-serif';
        ctx.textBaseline = "middle";
        ctx.fillText(String(group.items.length), group.x, group.y + 0.5);
        ctx.textBaseline = "alphabetic";
      }
    });
    if (marker) {
      const [mx, my] = toScreen(marker.x, marker.y);
      ctx.beginPath();
      ctx.arc(mx, my, 18, 0, Math.PI * 2);
      ctx.lineWidth = 2;
      ctx.strokeStyle = "#e7efe9";
      ctx.stroke();
    }
  }

  function resize() {
    const ratio = window.devicePixelRatio || 1;
    width = canvas.clientWidth;
    height = canvas.clientHeight;
    canvas.width = Math.round(width * ratio);
    canvas.height = Math.round(height * ratio);
    if (!width || !height) return;
    // The first time the canvas has a size, the view is chosen: the wanted position, or all points.
    if (!placed) {
      placed = true;
      fit();
      if (marker) {
        view.x = marker.x;
        view.y = marker.y;
        view.zoom = Math.max(Math.min(view.zoom, 400), 40);
        clamp();
      }
    }
    draw();
  }

  function hit(event) {
    const box = canvas.getBoundingClientRect();
    const px = event.clientX - box.left;
    const py = event.clientY - box.top;
    return clusters.find((group) => Math.hypot(group.x - px, group.y - py) <= group.r + 2) || null;
  }

  function zoomAt(px, py, factor) {
    const s = scale();
    const wx = view.x + (px - width / 2) / s;
    const wy = view.y + (py - height / 2) / s;
    view.zoom *= factor;
    clamp();
    const s2 = scale();
    view.x = wx - (px - width / 2) / s2;
    view.y = wy - (py - height / 2) / s2;
    clamp();
    draw();
  }

  function showList(items) {
    list.hidden = false;
    list.innerHTML = `<div class="map-list-head"><b>${items.length} artefacts here</b><button type="button" class="quiet" data-map="close-list">Close</button></div>
      ${items.slice(0, 200).map((item) => `<button type="button" class="quiet" data-map-open="${item.point.id}">
        <b>${fvEsc(item.point.name || item.point.artefact_type)}</b>
        <small>${fvEsc(item.point.artefact_type)} · ${fvEsc(fvIso(item.point.mtime))}</small></button>`).join("")}`;
  }

  canvas.addEventListener("pointerdown", (event) => {
    drag = { x: event.clientX, y: event.clientY, vx: view.x, vy: view.y, moved: false };
    canvas.setPointerCapture(event.pointerId);
  });
  canvas.addEventListener("pointermove", (event) => {
    if (drag) {
      const dx = event.clientX - drag.x;
      const dy = event.clientY - drag.y;
      if (Math.abs(dx) + Math.abs(dy) > 3) drag.moved = true;
      view.x = drag.vx - dx / scale();
      view.y = drag.vy - dy / scale();
      clamp();
      tip.hidden = true;
      draw();
      return;
    }
    const group = hit(event);
    canvas.style.cursor = group ? "pointer" : "grab";
    if (!group) {
      tip.hidden = true;
      return;
    }
    const first = group.items[0].point;
    tip.hidden = false;
    tip.innerHTML = group.items.length > 1
      ? `<b>${group.items.length} artefacts</b><small>Click to look closer</small>`
      : `<b>${fvEsc(first.name || first.artefact_type)}</b><small>${fvEsc(first.artefact_type)}</small>
         <small>${first.lat.toFixed(5)}, ${first.lon.toFixed(5)}</small><small>${fvEsc(fvIso(first.mtime))}</small>`;
    tip.style.left = `${Math.min(group.x + 14, width - 220)}px`;
    tip.style.top = `${Math.max(group.y - 10, 4)}px`;
  });
  canvas.addEventListener("pointerup", (event) => {
    const moved = drag && drag.moved;
    drag = null;
    if (moved) return;
    const group = hit(event);
    if (!group) {
      list.hidden = true;
      return;
    }
    if (group.items.length === 1) {
      opts.onOpen(group.items[0].point.id);
      return;
    }
    const xs = group.items.map((item) => item.x);
    const ys = group.items.map((item) => item.y);
    const span = Math.max(Math.max(...xs) - Math.min(...xs), Math.max(...ys) - Math.min(...ys));
    // Points that still share a spot when the map is zoomed far in are listed instead.
    if (span * scale() < 6 || view.zoom >= 3000) {
      showList(group.items);
      return;
    }
    const box = canvas.getBoundingClientRect();
    zoomAt(event.clientX - box.left, event.clientY - box.top, 3);
  });
  canvas.addEventListener("pointerleave", () => {
    tip.hidden = true;
  });
  canvas.addEventListener("wheel", (event) => {
    event.preventDefault();
    const box = canvas.getBoundingClientRect();
    zoomAt(event.clientX - box.left, event.clientY - box.top, event.deltaY < 0 ? 1.35 : 1 / 1.35);
  }, { passive: false });
  canvas.addEventListener("dblclick", (event) => {
    const box = canvas.getBoundingClientRect();
    zoomAt(event.clientX - box.left, event.clientY - box.top, 2);
  });
  canvas.addEventListener("keydown", (event) => {
    const stepSize = 60 / scale();
    if (event.key === "ArrowLeft") view.x -= stepSize;
    else if (event.key === "ArrowRight") view.x += stepSize;
    else if (event.key === "ArrowUp") view.y -= stepSize;
    else if (event.key === "ArrowDown") view.y += stepSize;
    else if (event.key === "+" || event.key === "=") view.zoom *= 1.5;
    else if (event.key === "-") view.zoom /= 1.5;
    else return;
    event.preventDefault();
    clamp();
    draw();
  });
  host.querySelector(".map").addEventListener("click", (event) => {
    const tool = event.target.closest("[data-map]");
    const open = event.target.closest("[data-map-open]");
    if (open) {
      opts.onOpen(Number(open.dataset.mapOpen));
      return;
    }
    if (!tool) return;
    if (tool.dataset.map === "in") zoomAt(width / 2, height / 2, 1.8);
    else if (tool.dataset.map === "out") zoomAt(width / 2, height / 2, 1 / 1.8);
    else if (tool.dataset.map === "close-list") list.hidden = true;
    else {
      fit();
      draw();
    }
  });

  const observer = new ResizeObserver(resize);
  observer.observe(canvas);
  resize();
  loadWorld().then((countries) => {
    world = countries;
    draw();
  }).catch(() => {
    host.querySelector(".map-note").textContent = "The country outlines could not be loaded. Positions are shown without them.";
  });

  return {
    destroy() {
      alive = false;
      observer.disconnect();
    },
    /* Centre on one position and ring it. */
    focus(lat, lon) {
      if (typeof lat !== "number" || typeof lon !== "number") return;
      marker = { x: mercX(lon), y: mercY(lat) };
      if (!placed) return;
      view.x = marker.x;
      view.y = marker.y;
      view.zoom = Math.max(view.zoom, 40);
      clamp();
      draw();
    },
  };
};

/* ---- link graph ---- */

/*
 * data: what /graph returns. opts.onParty(label) lists what one party took part in,
 * opts.onPair(a, b) what two parties exchanged. opts.picked names the current selection.
 * Returns an object with destroy().
 */
FV.graph = function graph(host, data, opts) {
  if (!data.nodes.length) {
    host.innerHTML = '<p class="empty">No messages, calls or mails with a sender and a recipient in this filter.</p>';
    return { destroy() {} };
  }
  host.innerHTML = `<div class="graph">
    <canvas tabindex="0" aria-label="Who communicated with whom. Click a party or a line to list what was exchanged."></canvas>
    <div class="map-tip" hidden></div>
    <div class="map-note">${data.shown} of ${data.parties} parties, ${data.edges.length} connections · the thicker the line, the more was exchanged</div>
  </div>`;
  const canvas = host.querySelector("canvas");
  const tip = host.querySelector(".map-tip");
  const ctx = canvas.getContext("2d");
  let width = 0;
  let height = 0;
  let alive = true;
  let heat = 1;
  let drag = null;
  let hover = null;
  const byId = new Map();
  const nodes = data.nodes.map((node, index) => {
    const angle = (index / data.nodes.length) * Math.PI * 2;
    const item = {
      id: node.id,
      label: node.label,
      n: node.n,
      r: Math.min(7 + Math.sqrt(node.n) * 2.4, 30),
      x: Math.cos(angle) * 160,
      y: Math.sin(angle) * 160,
      vx: 0,
      vy: 0,
      own: node.label === "(this device)",
    };
    byId.set(node.id, item);
    return item;
  });
  const edges = data.edges.map((edge) => ({ ...edge, source: byId.get(edge.a), target: byId.get(edge.b) })).filter((edge) => edge.source && edge.target);
  const peak = Math.max(...edges.map((edge) => edge.n), 1);

  function tick() {
    const repel = 5200;
    for (let i = 0; i < nodes.length; i += 1) {
      const a = nodes[i];
      for (let j = i + 1; j < nodes.length; j += 1) {
        const b = nodes[j];
        let dx = a.x - b.x;
        let dy = a.y - b.y;
        let dist = Math.hypot(dx, dy);
        if (dist < 1) {
          dx = Math.random() - 0.5;
          dy = Math.random() - 0.5;
          dist = 1;
        }
        const force = repel / (dist * dist);
        a.vx += (dx / dist) * force;
        a.vy += (dy / dist) * force;
        b.vx -= (dx / dist) * force;
        b.vy -= (dy / dist) * force;
      }
      a.vx -= a.x * 0.012;
      a.vy -= a.y * 0.012;
    }
    edges.forEach((edge) => {
      const dx = edge.target.x - edge.source.x;
      const dy = edge.target.y - edge.source.y;
      const dist = Math.hypot(dx, dy) || 1;
      const pull = (dist - 150) * 0.03;
      edge.source.vx += (dx / dist) * pull;
      edge.source.vy += (dy / dist) * pull;
      edge.target.vx -= (dx / dist) * pull;
      edge.target.vy -= (dy / dist) * pull;
    });
    nodes.forEach((node) => {
      if (drag && drag.node === node) return;
      node.vx *= 0.82;
      node.vy *= 0.82;
      node.x += Math.max(-30, Math.min(30, node.vx)) * heat;
      node.y += Math.max(-30, Math.min(30, node.vy)) * heat;
    });
    heat *= 0.985;
  }

  // The layout is stretched so that all parties and their names fill the canvas, which is wider than it is high.
  const fitView = { zx: 1, zy: 1, cx: 0, cy: 0 };
  function fitGraph() {
    let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    nodes.forEach((node) => {
      minX = Math.min(minX, node.x);
      maxX = Math.max(maxX, node.x);
      minY = Math.min(minY, node.y);
      maxY = Math.max(maxY, node.y);
    });
    const zy = Math.max(0.15, Math.min((height - 110) / Math.max(maxY - minY, 1), 2.2));
    const zx = Math.max(0.15, Math.min((width - 260) / Math.max(maxX - minX, 1), zy * 3));
    fitView.zx = zx;
    fitView.zy = zy;
    fitView.cx = (minX + maxX) / 2;
    fitView.cy = (minY + maxY) / 2;
  }
  const sx = (x) => (x - fitView.cx) * fitView.zx + width / 2;
  const sy = (y) => (y - fitView.cy) * fitView.zy + height / 2 - 10;

  function isPicked(edge) {
    const picked = opts.picked;
    if (!picked || !picked.party) return false;
    const a = picked.party.toLowerCase();
    if (!picked.peer) return edge.a === a || edge.b === a;
    const b = picked.peer.toLowerCase();
    return (edge.a === a && edge.b === b) || (edge.a === b && edge.b === a);
  }

  function draw() {
    const ratio = window.devicePixelRatio || 1;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.fillStyle = "#0f1513";
    ctx.fillRect(0, 0, width, height);
    ctx.textAlign = "center";
    if (!drag) fitGraph();
    edges.forEach((edge) => {
      const lit = edge === hover || isPicked(edge);
      ctx.beginPath();
      ctx.moveTo(sx(edge.source.x), sy(edge.source.y));
      ctx.lineTo(sx(edge.target.x), sy(edge.target.y));
      ctx.lineWidth = 1 + (Math.log(1 + edge.n) / Math.log(1 + peak)) * 7;
      ctx.strokeStyle = lit ? "#e0a15a" : "rgba(111, 179, 184, 0.45)";
      ctx.stroke();
      const mx = (sx(edge.source.x) + sx(edge.target.x)) / 2;
      const my = (sy(edge.source.y) + sy(edge.target.y)) / 2;
      ctx.font = '11px "Segoe UI", "Liberation Sans", sans-serif';
      ctx.fillStyle = "#0f1513";
      ctx.fillRect(mx - 10, my - 8, 20, 14);
      ctx.fillStyle = lit ? "#e0a15a" : "#93a79b";
      ctx.fillText(String(edge.n), mx, my + 3);
    });
    nodes.forEach((node) => {
      const lit = node === hover || (opts.picked && opts.picked.party && [opts.picked.party, opts.picked.peer].some((name) => name && name.toLowerCase() === node.id));
      ctx.beginPath();
      ctx.arc(sx(node.x), sy(node.y), node.r, 0, Math.PI * 2);
      ctx.fillStyle = node.own ? "#e0a15a" : "#6fb3b8";
      ctx.fill();
      ctx.lineWidth = lit ? 3 : 1.5;
      ctx.strokeStyle = lit ? "#e7efe9" : "#121614";
      ctx.stroke();
      ctx.font = '12px "Segoe UI", "Liberation Sans", sans-serif';
      ctx.fillStyle = "#e7efe9";
      const label = node.label.length > 30 ? `${node.label.slice(0, 29)}…` : node.label;
      // A dark edge keeps a name readable where it crosses a line or another name.
      ctx.lineWidth = 3;
      ctx.strokeStyle = "#0f1513";
      ctx.strokeText(label, sx(node.x), sy(node.y) + node.r + 14);
      ctx.fillText(label, sx(node.x), sy(node.y) + node.r + 14);
    });
  }

  function loop() {
    if (!alive) return;
    if (heat > 0.02 || drag) {
      tick();
      draw();
    }
    requestAnimationFrame(loop);
  }

  function resize() {
    const ratio = window.devicePixelRatio || 1;
    width = canvas.clientWidth;
    height = canvas.clientHeight;
    canvas.width = Math.round(width * ratio);
    canvas.height = Math.round(height * ratio);
    draw();
  }

  /* What lies under the pointer. mx, my are canvas pixels; px, py the same spot in layout coordinates. */
  function at(event) {
    const box = canvas.getBoundingClientRect();
    const mx = event.clientX - box.left;
    const my = event.clientY - box.top;
    const px = (mx - width / 2) / fitView.zx + fitView.cx;
    const py = (my - height / 2 + 10) / fitView.zy + fitView.cy;
    const node = nodes.find((item) => Math.hypot(sx(item.x) - mx, sy(item.y) - my) <= item.r + 3);
    if (node) return { node, px, py, mx, my };
    const edge = edges.find((item) => {
      const ax = sx(item.source.x), ay = sy(item.source.y), bx = sx(item.target.x), by = sy(item.target.y);
      const len = Math.hypot(bx - ax, by - ay) || 1;
      const along = ((mx - ax) * (bx - ax) + (my - ay) * (by - ay)) / (len * len);
      if (along < 0 || along > 1) return false;
      return Math.hypot(mx - (ax + along * (bx - ax)), my - (ay + along * (by - ay))) < 7;
    });
    return { edge, px, py, mx, my };
  }

  canvas.addEventListener("pointerdown", (event) => {
    const found = at(event);
    if (found.node) {
      drag = { node: found.node, moved: false, x: event.clientX, y: event.clientY };
      canvas.setPointerCapture(event.pointerId);
    }
  });
  canvas.addEventListener("pointermove", (event) => {
    const found = at(event);
    if (drag) {
      if (Math.abs(event.clientX - drag.x) + Math.abs(event.clientY - drag.y) > 3) drag.moved = true;
      drag.node.x = found.px;
      drag.node.y = found.py;
      drag.node.vx = 0;
      drag.node.vy = 0;
      heat = Math.max(heat, 0.3);
      return;
    }
    const next = found.node || found.edge || null;
    canvas.style.cursor = next ? "pointer" : "default";
    if (next !== hover) {
      hover = next;
      draw();
    }
    if (!next) {
      tip.hidden = true;
      return;
    }
    tip.hidden = false;
    if (found.node) {
      tip.innerHTML = `<b>${fvEsc(found.node.label)}</b><small>${found.node.n} messages, calls or mails</small><small>Click to list them</small>`;
    } else {
      const kinds = Object.keys(found.edge.types).map((kind) => `${kind}: ${found.edge.types[kind]}`).join(", ");
      tip.innerHTML = `<b>${fvEsc(found.edge.source.label)} ↔ ${fvEsc(found.edge.target.label)}</b><small>${fvEsc(kinds)}</small>
        <small>${fvEsc(fvIso(found.edge.first))} to ${fvEsc(fvIso(found.edge.last))}</small><small>Click to list them</small>`;
    }
    tip.style.left = `${Math.max(4, Math.min(found.mx + 14, width - 270))}px`;
    tip.style.top = `${Math.max(found.my - 10, 4)}px`;
  });
  canvas.addEventListener("pointerup", (event) => {
    const was = drag;
    drag = null;
    if (was && was.moved) return;
    const found = at(event);
    if (found.node) opts.onParty(found.node.label);
    else if (found.edge) opts.onPair(found.edge.source.label, found.edge.target.label);
  });
  canvas.addEventListener("pointerleave", () => {
    tip.hidden = true;
    if (hover) {
      hover = null;
      draw();
    }
  });

  const observer = new ResizeObserver(resize);
  observer.observe(canvas);
  resize();
  for (let i = 0; i < 120; i += 1) tick();
  loop();

  return {
    destroy() {
      alive = false;
      observer.disconnect();
    },
    repaint(picked) {
      opts.picked = picked;
      draw();
    },
  };
};

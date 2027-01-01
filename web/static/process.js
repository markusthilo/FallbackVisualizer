const state = {
  caseId: null,
  caseName: "",
  images: [],
  partitions: [],
  probes: {},
  process: {},
  pollTimer: 0,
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
  let data = {};
  if (type.includes("application/json")) {
    try {
      data = await response.json();
    } catch (error) {
      data = {};
    }
  }
  if (!response.ok) {
    const detail = data.detail ? `${data.error}: ${data.detail}` : data.error;
    throw new Error(detail || response.statusText);
  }
  return data;
}

function selectedPartitions() {
  return [...document.querySelectorAll("#image-list input[data-part]:checked")].map((input) => ({
    image: input.dataset.image,
    part: input.dataset.part,
  }));
}

function renderImages() {
  const host = document.getElementById("image-list");
  if (!state.images.length) {
    host.innerHTML = '<p class="hint">No EWF images or UFDR files in the mounted folders.</p>';
    return;
  }
  host.innerHTML = state.images.map((image) => {
    const probe = state.probes[image.path];
    const volumes = probe && probe.volumes ? probe.volumes : [];
    const parts = volumes.map((volume) => `
      <label class="check part">
        <input type="checkbox" data-part="${esc(volume.id)}" data-image="${esc(image.path)}" ${volume.mount ? "checked" : ""}>
        ${esc(volume.id)} ${esc(volume.content || volume.table || "")} ${esc(volume.size_human || "")}
      </label>`).join("");
    return `<label class="check">
        <input type="checkbox" data-image-path="${esc(image.path)}" checked>
        <b>${esc(image.name)}</b>
      </label>
      <small>${esc(image.folder)}</small>
      <button type="button" class="quiet" data-act="probe" data-path="${esc(image.path)}">Probe</button>
      ${parts}`;
  }).join("");
}

function renderStatus() {
  const status = state.process && state.process.status ? state.process.status : "";
  const message = (state.process && state.process.message) || "";
  document.getElementById("process-status").textContent = [status, message].filter(Boolean).join(" · ");
  document.getElementById("case-status").textContent = state.caseName ? `Case ${state.caseName}` : "Create the case before processing.";
  const ready = document.getElementById("ready-hint");
  ready.hidden = status !== "ready";
  const host = document.getElementById("partition-list");
  if (!state.partitions.length) {
    host.innerHTML = '<p class="hint">No partitions have been written yet.</p>';
    return;
  }
  host.innerHTML = state.partitions.map((item) => `
    <div class="case">
      <b>${esc(item.id)}</b>
      <small>${esc(item.path || "")}</small>
      <span class="pill ${esc(item.status || "")}">${esc(item.status || "ready")}</span>
      <small>${item.artefacts == null ? "" : `${item.artefacts} artefacts`}</small>
    </div>`).join("");
}

function render() {
  renderImages();
  renderStatus();
}

async function loadImages() {
  const data = await api("/api/images");
  state.images = data.images || [];
  state.partitions = data.partitions || [];
  state.process = data.process || {};
}

function processBody() {
  const images = [...document.querySelectorAll("#image-list input[data-image-path]:checked")].map((input) => input.dataset.imagePath);
  const partitions = {};
  selectedPartitions().forEach((item) => {
    if (!images.includes(item.image)) return;
    partitions[item.image] = partitions[item.image] || [];
    partitions[item.image].push(item.part);
  });
  return {
    images,
    partitions,
    carving: document.getElementById("carving").checked,
    restart: document.getElementById("restart").checked,
    jobs: Number(document.getElementById("jobs").value) || 4,
    profile: document.getElementById("profile").value || "forensic",
  };
}

function schedulePoll() {
  clearTimeout(state.pollTimer);
  const busy = state.process && state.process.status === "running";
  state.pollTimer = setTimeout(async () => {
    try {
      await loadImages();
      render();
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
    health.textContent = status.gpu ? "ready to process on " + (status.gpu_name || "NVIDIA GPU") : "ready to process";
    health.className = "health ok";
    const created = await api("/api/case");
    state.caseId = created.id;
    state.caseName = (created.meta && created.meta.name) || created.name || "";
    document.getElementById("case-name").value = state.caseName;
    document.getElementById("work-hint").textContent = status.work_root || "/work";
    await loadImages();
    const hint = document.getElementById("evidence-hint");
    const folders = [...new Set(state.images.map((item) => item.folder))];
    hint.textContent = `${state.images.length} image${state.images.length === 1 ? "" : "s"} in ${folders.length || 0} folder${folders.length === 1 ? "" : "s"}.`;
    render();
    schedulePoll();
  } catch (error) {
    health.textContent = "database unavailable";
    health.className = "health bad";
    showError(error);
  }
}

document.getElementById("case-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const created = await api("/api/case", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: document.getElementById("case-name").value }),
    });
    state.caseId = created.id;
    state.caseName = created.name;
    showError(null);
    render();
  } catch (error) {
    showError(error);
  }
});

document.getElementById("process-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!state.caseId) return;
  const button = document.getElementById("process-start");
  button.disabled = true;
  try {
    if (!state.caseName) {
      await api("/api/case", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: document.getElementById("case-name").value || "Case" }),
      });
    }
    await api(`/api/cases/${state.caseId}/process`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(processBody()),
    });
    state.process = { status: "running", message: "starting" };
    showError(null);
    render();
    schedulePoll();
  } catch (error) {
    showError(error);
  } finally {
    button.disabled = false;
  }
});

document.body.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-act]");
  if (!button) return;
  if (button.dataset.act !== "probe") return;
  try {
    const path = button.dataset.path;
    const probe = await api("/api/probe", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path }),
    });
    state.probes[path] = probe;
    showError(null);
    render();
  } catch (error) {
    showError(error);
  }
});

boot();

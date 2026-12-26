const state = {
  csrfToken: "",
  authenticated: false,
  latestSeq: 0,
  liveEvents: [],
  auditBlocks: [],
  filter: "all",
  activeTab: "overview",
  status: null,
  lastAuditPath: "",
  lastAuditOffline: true,
  lastAuditReport: null,
  lastDoctor: null,
  modalContext: null,
  pollTimer: null,
  toastTimer: null,
};

const BLOCK_VERDICTS = new Set([
  "flagged",
  "not_verified",
  "osv",
  "size_cap",
  "disallowed_url",
  "blocked",
]);

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "className") {
        node.className = v;
      } else if (k === "text") {
        node.textContent = String(v);
      } else if (k === "dataset" && typeof v === "object") {
        for (const [dk, dv] of Object.entries(v)) {
          node.dataset[dk] = String(dv);
        }
      } else if (k.startsWith("on") && typeof v === "function") {
        node.addEventListener(k.slice(2).toLowerCase(), v);
      } else if (v === true) {
        node.setAttribute(k, "");
      } else {
        node.setAttribute(k, String(v));
      }
    }
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (typeof child === "string" || typeof child === "number") {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

function clearNode(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function showBanner(id, message, tone = "info", autoClearMs = 0) {
  const node = document.getElementById(id);
  if (!node) return;
  if (!message) {
    node.hidden = true;
    node.textContent = "";
    return;
  }
  node.dataset.tone = tone;
  node.textContent = message;
  node.hidden = false;
  if (id === "toast-banner") {
    if (state.toastTimer) window.clearTimeout(state.toastTimer);
    if (autoClearMs > 0) {
      state.toastTimer = window.setTimeout(() => {
        node.hidden = true;
      }, autoClearMs);
    }
  }
}

function showToast(message, tone = "ok") {
  showBanner("toast-banner", message, tone, 4500);
}

const CSRF_STORAGE_KEY = "hedgerow_ui_csrf";

async function apiGet(path) {
  const headers = { Accept: "application/json" };
  if (state.csrfToken) {
    headers["X-CSRF-Token"] = state.csrfToken;
  }
  const res = await fetch(path, {
    method: "GET",
    credentials: "same-origin",
    headers,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Request failed (${res.status})`);
    err.status = res.status;
    throw err;
  }
  return data;
}

async function apiPost(path, body) {
  const headers = {
    Accept: "application/json",
    "Content-Type": "application/json",
  };
  if (state.csrfToken) {
    headers["X-CSRF-Token"] = state.csrfToken;
  }
  const res = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers,
    body: JSON.stringify(body || {}),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

async function apiUpload(file) {
  const safeName = String(file.name || "upload.bin").replace(/[^\x20-\x7e]/g, "_");
  const headers = {
    Accept: "application/json",
    "Content-Type": "application/octet-stream",
    "X-Hedgerow-Filename": safeName,
  };
  if (state.csrfToken) {
    headers["X-CSRF-Token"] = state.csrfToken;
  }
  const res = await fetch("/api/scan-upload", {
    method: "POST",
    credentials: "same-origin",
    headers,
    body: file,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Upload failed (${res.status})`);
  }
  return data;
}

function neutralizeCsvCell(value) {
  const str = String(value === null || value === undefined ? "" : value);
  const trimmedStart = str.replace(/^[\s\uFEFF\u00A0]+/, "");
  const needsQuote =
    /^[=+\-@\t\r\n]/.test(str) || /^[=+\-@]/.test(trimmedStart);
  const safe = needsQuote ? "'" + str : str;
  return `"${safe.replace(/"/g, '""')}"`;
}

function downloadBlob(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = el("a", { href: url, download: filename });
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function formatBytes(bytes) {
  const num = Number(bytes) || 0;
  if (num < 1024) return `${num} B`;
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
  if (num < 1024 * 1024 * 1024) return `${(num / (1024 * 1024)).toFixed(1)} MB`;
  return `${(num / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatDuration(seconds) {
  const s = Math.max(0, Math.round(Number(seconds) || 0));
  if (s >= 3600) {
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    return `${h}h ${m}m`;
  }
  const m = Math.max(1, Math.ceil(s / 60));
  return `${m}m`;
}

function formatTime(iso) {
  if (!iso) return "";
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return String(iso);
  return dt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function plainExplanation(ruleId, verdict) {
  const id = String(ruleId || "").toUpperCase();
  if (id.startsWith("MFV-PICKLE")) {
    return "This model file contains pickle instructions that can run code when loaded.";
  }
  if (id.startsWith("BKT-PTH")) {
    return "This package includes a .pth startup hook that runs code every time Python starts.";
  }
  if (id.startsWith("BKT-OSV") || verdict === "osv") {
    return "This package version matches a known malware advisory in the offline OSV snapshot.";
  }
  if (id.startsWith("BKT-SKIP") || verdict === "not_verified") {
    return "Hedgerow could not fully verify this artifact, so it blocked it instead of guessing.";
  }
  if (id.startsWith("BKT-REC")) {
    return "The package manifest hashes do not match the archive contents.";
  }
  if (id.startsWith("BKT-MCP")) {
    return "This MCP configuration exposes a risky or unverified server launch command.";
  }
  if (verdict === "size_cap") {
    return "This download exceeded the buffered scan size limit and was blocked.";
  }
  if (verdict === "disallowed_url") {
    return "The upstream returned a redirect to a disallowed host and was blocked.";
  }
  return "Hedgerow blocked this item because a security rule triggered.";
}

function parsePackageSpec(artifact) {
  const raw = String(artifact || "");
  const wheelMatch = raw.match(/^([A-Za-z0-9._-]+)-([0-9][A-Za-z0-9.+_-]*)-/);
  if (wheelMatch) {
    return { pkg: wheelMatch[1].replace(/_/g, "-"), version: wheelMatch[2] };
  }
  const tarMatch = raw.match(
    /^([A-Za-z0-9._-]+)-([0-9][A-Za-z0-9.+_-]*)\.(tar\.gz|tar\.bz2|tar\.xz|tgz|zip|nupkg|vsix)$/
  );
  if (tarMatch) {
    return { pkg: tarMatch[1], version: tarMatch[2] };
  }
  return { pkg: raw, version: "" };
}

function applyTheme(theme) {
  if (theme === "dark" || theme === "light") {
    document.documentElement.dataset.theme = theme;
  } else {
    delete document.documentElement.dataset.theme;
  }
}

function initTheme() {
  const btn = document.getElementById("theme-toggle-btn");
  btn.addEventListener("click", () => {
    const cur = document.documentElement.dataset.theme;
    if (cur === "dark") {
      applyTheme("light");
    } else if (cur === "light") {
      applyTheme("dark");
    } else {
      const prefersDark =
        window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
      applyTheme(prefersDark ? "light" : "dark");
    }
  });
}

function switchTab(tabId) {
  state.activeTab = tabId;
  for (const btn of document.querySelectorAll(".tab-btn")) {
    const active = btn.dataset.tab === tabId;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  }
  for (const panel of document.querySelectorAll(".tab-panel")) {
    const active = panel.id === `panel-${tabId}`;
    panel.classList.toggle("active", active);
    panel.hidden = !active;
  }
  if (tabId === "shells") {
    loadShells().catch((err) => showToast(err.message, "error"));
  } else if (tabId === "settings") {
    loadSettingsTab().catch((err) => showToast(err.message, "error"));
  }
}

function renderStatus(data) {
  state.status = data;
  const pill = document.getElementById("status-pill");
  const label = document.getElementById("status-label");
  const toggleBtn = document.getElementById("daemon-toggle-btn");
  const resumeBtn = document.getElementById("resume-btn");
  const pauseGroup = document.getElementById("pause-group");

  const daemon = data.daemon || {};
  const running = Boolean(daemon.running);
  const paused = Boolean(daemon.paused);

  if (running && paused) {
    pill.dataset.state = "paused";
    label.textContent = `Paused (${formatDuration(daemon.pause_remaining_seconds)})`;
    toggleBtn.textContent = "Stop";
    resumeBtn.hidden = false;
    pauseGroup.hidden = true;
  } else if (running) {
    pill.dataset.state = "protected";
    label.textContent = "Protected";
    toggleBtn.textContent = "Stop";
    resumeBtn.hidden = true;
    pauseGroup.hidden = false;
  } else {
    pill.dataset.state = "stopped";
    label.textContent = "Stopped";
    toggleBtn.textContent = "Start";
    resumeBtn.hidden = true;
    pauseGroup.hidden = true;
  }

  const health = daemon.health || {};
  const scanned = Number(health.clean_scans || 0);
  const cached = Number(health.clean_cache_hits || 0);
  const blocked =
    Number(health.blocked_flagged || 0) +
    Number(health.blocked_not_verified || 0) +
    Number(health.blocked_osv || 0) +
    Number(health.blocked_size_cap || 0) +
    Number(health.blocked_disallowed_url || 0);
  const held = Number(health.filtered_min_age || 0);

  document.getElementById("count-scanned").textContent = String(scanned);
  document.getElementById("count-cached").textContent = String(cached);
  document.getElementById("count-blocked").textContent = String(blocked);
  const heldTile = document.getElementById("tile-held");
  heldTile.hidden = held <= 0;
  document.getElementById("count-held").textContent = String(held);

  const banner = document.getElementById("attention-banner");
  const list = document.getElementById("attention-list");
  const actions = document.getElementById("attention-actions");
  clearNode(list);
  clearNode(actions);

  const issues = [];
  if (!running) {
    issues.push("Proxy daemon is stopped. Package installs are not currently routed through hedgerow.");
    actions.appendChild(
      el("button", { type: "button", className: "btn btn-primary", text: "Start Daemon", onClick: toggleDaemon })
    );
  }
  const osv = data.osv || {};
  if (!osv.ok) {
    issues.push(`Offline OSV malware snapshot status: ${osv.status || "missing"}.`);
    actions.appendChild(
      el("button", { type: "button", className: "btn btn-secondary", text: "Refresh OSV", onClick: refreshOsv })
    );
  }
  if (Array.isArray(data.bypass_env) && data.bypass_env.length > 0) {
    issues.push(`Bypass env vars detected: ${data.bypass_env.join(", ")}.`);
  }

  if (issues.length > 0) {
    for (const msg of issues) {
      list.appendChild(el("div", { text: msg }));
    }
    banner.hidden = false;
  } else {
    banner.hidden = true;
  }

  const osvDetail = document.getElementById("settings-osv-detail");
  if (osvDetail) {
    osvDetail.textContent = `Status: ${osv.status || "unknown"}`;
  }
}

function combinedActivity() {
  const seen = new Set();
  const seenLive = new Set();
  const rows = [];
  for (const ev of state.liveEvents) {
    const verdict = String(ev.verdict || "clean");
    const key = `live:${ev.seq}:${ev.artifact}:${verdict}`;
    if (seen.has(key)) continue;
    seen.add(key);
    seenLive.add(`${ev.sha256 || ""}|${ev.artifact || ""}|${verdict}`);
    rows.push({
      source: "live",
      ts: ev.ts || "",
      ecosystem: ev.ecosystem || "",
      artifact: ev.artifact || "",
      sha256: ev.sha256 || "",
      verdict,
      rules: Array.isArray(ev.rules) ? ev.rules : [],
    });
  }
  for (const blk of state.auditBlocks) {
    const verdict = String(blk.verdict || "flagged");
    const dedupKey = `${blk.sha256 || ""}|${blk.artifact || ""}|${verdict}`;
    if (seenLive.has(dedupKey)) continue;
    let rules = [];
    if (Array.isArray(blk.rules) && blk.rules.length > 0) {
      rules = blk.rules;
    } else if (Array.isArray(blk.rule_ids)) {
      rules = blk.rule_ids.map((rid) => ({ rule_id: rid, severity: "high", message: "" }));
    }
    rows.push({
      source: "audit",
      ts: blk.ts || "",
      ecosystem: blk.ecosystem || "",
      artifact: blk.artifact || "",
      sha256: blk.sha256 || "",
      verdict,
      rules,
    });
  }
  rows.sort((a, b) => String(b.ts).localeCompare(String(a.ts)));
  return rows;
}

function matchesFilter(row) {
  if (state.filter === "all") return true;
  if (state.filter === "cached") return row.verdict === "cached";
  if (state.filter === "blocked") return BLOCK_VERDICTS.has(row.verdict);
  if (state.filter === "held") return row.verdict === "held" || row.verdict === "filtered_min_age";
  return true;
}

function renderActivity() {
  const container = document.getElementById("activity-list");
  clearNode(container);
  const rows = combinedActivity().filter(matchesFilter);
  if (rows.length === 0) {
    container.appendChild(
      el("p", { className: "meta-text", text: "No matching activity yet." })
    );
    return;
  }
  for (const row of rows.slice(0, 120)) {
    const badgeClass = `badge badge-${row.verdict}`;
    const btn = el(
      "button",
      {
        type: "button",
        className: "activity-row",
        onClick: () => openInspector(row),
      },
      el("span", { className: badgeClass, text: row.verdict.replace(/_/g, " ") }),
      el("span", { className: "activity-artifact", text: row.artifact || "(unknown)" }),
      el("span", { className: "meta-text", text: row.ecosystem || row.source }),
      el("span", { className: "meta-text tabular", text: formatTime(row.ts) })
    );
    container.appendChild(btn);
  }
}

function openInspector(row) {
  const card = document.getElementById("inspector-card");
  const body = document.getElementById("inspector-body");
  clearNode(body);

  const firstRule = (row.rules && row.rules[0]) || {};
  const ruleId = firstRule.rule_id || "";
  const isBlocked = BLOCK_VERDICTS.has(row.verdict);
  body.appendChild(
    el("p", {
      className: "inspector-plain",
      text: isBlocked
        ? plainExplanation(ruleId, row.verdict)
        : `Artifact verdict: ${row.verdict}.`,
    })
  );

  const grid = el("div", { className: "kv-grid" });
  const addKv = (k, v) => {
    if (!v) return;
    grid.appendChild(el("div", { className: "kv-key", text: k }));
    grid.appendChild(el("div", { className: "kv-val", text: v }));
  };
  addKv("Artifact", row.artifact);
  addKv("Ecosystem", row.ecosystem);
  addKv("Rule ID", ruleId);
  addKv("Severity", firstRule.severity || "");
  addKv("Member", firstRule.member || firstRule.file_path || "");
  addKv("Detail", firstRule.message || "");
  if (row.sha256) {
    grid.appendChild(el("div", { className: "kv-key", text: "SHA-256" }));
    grid.appendChild(
      el(
        "div",
        { className: "inline-form" },
        el("span", { className: "kv-val", text: row.sha256 }),
        el("button", {
          type: "button",
          className: "btn btn-ghost",
          text: "Copy",
          onClick: () => copyText(row.sha256, "SHA-256 copied"),
        })
      )
    );
  }
  body.appendChild(grid);

  if (isBlocked && ruleId) {
    const actions = el(
      "div",
      { className: "button-row" },
      el("button", {
        type: "button",
        className: "btn btn-secondary",
        text: "Keep Blocked",
        onClick: () => {
          card.hidden = true;
        },
      }),
      el("button", {
        type: "button",
        className: "btn btn-primary",
        text: "Allow This Package",
        onClick: () => openAllowModal(row, firstRule),
      })
    );
    body.appendChild(actions);
  }

  card.hidden = false;
}

function openAllowModal(row, ruleObj) {
  const modal = document.getElementById("allow-modal");
  const modeSel = document.getElementById("allow-mode-select");
  const versionInput = document.getElementById("allow-version-input");
  const reasonInput = document.getElementById("allow-reason-input");
  const saveBtn = document.getElementById("allow-save-btn");
  const summary = document.getElementById("allow-modal-summary");

  const parsed = parsePackageSpec(row.artifact);
  const ruleId = ruleObj.rule_id || "";
  const isCoverageGap =
    row.verdict === "not_verified" || ruleId.startsWith("BKT-SKIP") || ruleId.startsWith("BKT-MCP");

  state.modalContext = {
    rule: ruleId,
    pkg: parsed.pkg || row.artifact,
    ecosystem: row.ecosystem || "",
    sha256: row.sha256 || "",
    isCoverageGap,
  };

  summary.textContent = isCoverageGap
    ? `${ruleId} on ${state.modalContext.pkg} is a coverage gap and must be hash-pinned (ack).`
    : `Create an allowlist entry for ${ruleId} on ${state.modalContext.pkg}.`;

  modeSel.value = isCoverageGap ? "ack" : "allow";
  modeSel.disabled = isCoverageGap;
  versionInput.value = parsed.version || "";
  reasonInput.value = "";
  updateAllowSaveState();
  modal.hidden = false;
  reasonInput.focus();
}

function updateAllowSaveState() {
  const ctx = state.modalContext;
  const mode = document.getElementById("allow-mode-select").value;
  const version = document.getElementById("allow-version-input").value.trim();
  const reason = document.getElementById("allow-reason-input").value.trim();
  const saveBtn = document.getElementById("allow-save-btn");
  if (!ctx || !reason) {
    saveBtn.disabled = true;
    return;
  }
  if (mode === "ack" && (!version || !ctx.sha256)) {
    saveBtn.disabled = true;
    return;
  }
  saveBtn.disabled = false;
}

async function submitAllowModal(evt) {
  evt.preventDefault();
  const ctx = state.modalContext;
  if (!ctx) return;
  const mode = document.getElementById("allow-mode-select").value;
  const version = document.getElementById("allow-version-input").value.trim();
  const reason = document.getElementById("allow-reason-input").value.trim();
  try {
    if (mode === "ack") {
      await apiPost("/api/allow/ack", {
        rule: ctx.rule,
        package: ctx.pkg,
        version,
        sha256: ctx.sha256,
        reason,
      });
    } else {
      await apiPost("/api/allow/add", {
        rule: ctx.rule,
        package: ctx.pkg,
        version: version || undefined,
        ecosystem: ctx.ecosystem || undefined,
        reason,
      });
    }
    document.getElementById("allow-modal").hidden = true;
    showToast("Allowlist updated.");
    if (state.activeTab === "settings") {
      await loadAllowlist();
    }
    await pollStatus();
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function copyText(text, okMsg) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(okMsg || "Copied.");
  } catch {
    showToast("Clipboard unavailable.", "error");
  }
}

async function pollStatus() {
  if (!state.authenticated) return;
  try {
    const data = await apiGet(`/api/status?since=${state.latestSeq}`);
    if (typeof data.latest_seq === "number" && data.latest_seq > state.latestSeq) {
      state.latestSeq = data.latest_seq;
    }
    if (Array.isArray(data.events) && data.events.length > 0) {
      state.liveEvents.push(...data.events);
      if (state.liveEvents.length > 500) {
        state.liveEvents = state.liveEvents.slice(-500);
      }
      renderActivity();
    }
    renderStatus(data);
    document.getElementById("feed-meta").textContent =
      document.visibilityState === "visible" ? "Live (2s)" : "Paused (tab hidden)";
  } catch (err) {
    showBanner("auth-banner", err.message, "error");
  }
}

async function loadAuditLog() {
  try {
    const data = await apiGet("/api/log?limit=100");
    const blocks = [];
    for (const ev of data.events || []) {
      const ts = ev.ts || "";
      if (ev.event === "block") {
        blocks.push({ ...ev, ts });
        continue;
      }
      for (const blk of ev.blocks || []) {
        blocks.push({ ...blk, ts });
      }
    }
    state.auditBlocks = blocks;
    renderActivity();
  } catch {
    // Non-fatal on startup
  }
}

function startPolling() {
  if (state.pollTimer) window.clearInterval(state.pollTimer);
  state.pollTimer = window.setInterval(() => {
    if (document.visibilityState === "visible" && state.authenticated) {
      pollStatus();
    }
  }, 2000);
}

async function toggleDaemon() {
  const running = Boolean(state.status && state.status.daemon && state.status.daemon.running);
  try {
    const res = await apiPost(running ? "/api/daemon/stop" : "/api/daemon/start", {});
    showToast(res.message || (running ? "Stopped." : "Started."));
    await pollStatus();
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function pauseDaemon() {
  const duration = document.getElementById("pause-select").value;
  try {
    const res = await apiPost("/api/daemon/pause", { duration });
    showToast(res.message || "Paused.");
    await pollStatus();
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function resumeDaemon() {
  try {
    const res = await apiPost("/api/daemon/resume", {});
    showToast(res.message || "Resumed.");
    await pollStatus();
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function refreshOsv() {
  showToast("Refreshing OSV snapshot...", "info");
  try {
    const res = await apiPost("/api/osv/refresh", {});
    showToast(`OSV refresh complete (${res.status || "ok"}).`);
    await pollStatus();
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function handleFileScan(file) {
  if (!file) return;
  const panel = document.getElementById("scan-result");
  clearNode(panel);
  panel.hidden = false;
  panel.appendChild(el("div", { className: "meta-text", text: `Scanning ${file.name}...` }));
  try {
    const res = await apiUpload(file);
    clearNode(panel);
    panel.appendChild(
      el(
        "div",
        { className: "card-header" },
        el(
          "div",
          { className: "button-row" },
          el("span", { className: `badge badge-${res.verdict}`, text: res.verdict.replace(/_/g, " ") }),
          el("strong", { className: "mono", text: res.filename }),
          el("span", { className: "meta-text", text: `${res.scanner} | ${formatBytes(res.size_bytes)}` })
        ),
        el("button", {
          type: "button",
          className: "btn btn-secondary",
          text: "Copy JSON",
          onClick: () => copyText(JSON.stringify(res, null, 2), "Scan JSON copied"),
        })
      )
    );
    panel.appendChild(el("div", { className: "mono meta-text", text: `SHA-256: ${res.sha256}` }));
    if (res.rules && res.rules.length > 0) {
      const table = el(
        "table",
        { className: "data-table" },
        el(
          "thead",
          null,
          el(
            "tr",
            null,
            el("th", { text: "Rule" }),
            el("th", { text: "Severity" }),
            el("th", { text: "Member" }),
            el("th", { text: "Message" })
          )
        )
      );
      const tbody = el("tbody");
      for (const r of res.rules) {
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { className: "mono col-nowrap", text: r.rule_id }),
            el("td", null, el("span", { className: "badge", text: r.severity })),
            el("td", { className: "mono", text: r.member || "" }),
            el("td", { text: r.message || "" })
          )
        );
      }
      table.appendChild(tbody);
      panel.appendChild(table);
    } else {
      panel.appendChild(el("p", { className: "meta-text", text: "No findings reported." }));
    }
  } catch (err) {
    clearNode(panel);
    panel.appendChild(el("div", { className: "badge badge-fail", text: err.message }));
  }
}

async function handleFolderAudit(evt) {
  evt.preventDefault();
  const input = document.getElementById("audit-path-input");
  const path = input.value.trim();
  if (!path) return;
  const panel = document.getElementById("audit-result");
  const sarifBtn = document.getElementById("audit-sarif-btn");
  clearNode(panel);
  panel.hidden = false;
  panel.appendChild(el("div", { className: "meta-text", text: `Auditing ${path}...` }));
  const onlineCheck = document.getElementById("audit-online-check");
  const offline = !(onlineCheck && onlineCheck.checked);
  try {
    const report = await apiPost("/api/audit", { path, format: "json", offline });
    state.lastAuditPath = path;
    state.lastAuditOffline = offline;
    state.lastAuditReport = report;
    sarifBtn.disabled = false;
    const findingsCount = (report.findings || []).length;
    const verdict = String(report.verdict || report.status || "clean");
    const targetLabel = report.root || report.target || path;
    clearNode(panel);
    panel.appendChild(
      el(
        "div",
        { className: "card-header" },
        el(
          "div",
          { className: "button-row" },
          el("span", { className: `badge badge-${verdict}`, text: verdict.replace(/_/g, " ") }),
          el("strong", { className: "mono", text: targetLabel })
        ),
        el("span", {
          className: "meta-text tabular",
          text: `${findingsCount} ${findingsCount === 1 ? "finding" : "findings"}`,
        })
      )
    );
    if (report.findings && report.findings.length > 0) {
      const table = el(
        "table",
        { className: "data-table" },
        el(
          "thead",
          null,
          el(
            "tr",
            null,
            el("th", { text: "Rule" }),
            el("th", { text: "Severity" }),
            el("th", { text: "Target" }),
            el("th", { text: "Message" })
          )
        )
      );
      const tbody = el("tbody");
      for (const f of report.findings) {
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { className: "mono col-nowrap", text: f.rule_id }),
            el("td", null, el("span", { className: "badge", text: f.coverage_gap ? "gap" : f.severity })),
            el("td", { className: "mono col-nowrap", text: f.target || "" }),
            el("td", { text: f.message || "" })
          )
        );
      }
      table.appendChild(tbody);
      panel.appendChild(table);
    } else {
      panel.appendChild(el("p", { className: "meta-text", text: "No findings reported." }));
    }
    if (report.skipped && report.skipped.length > 0) {
      const skippedText = report.skipped
        .map((s) => (s.reason ? `${s.target} (${s.reason})` : s.target))
        .join(", ");
      panel.appendChild(el("p", { className: "meta-text", text: `Skipped: ${skippedText}` }));
    }
  } catch (err) {
    sarifBtn.disabled = true;
    clearNode(panel);
    panel.appendChild(el("div", { className: "badge badge-fail", text: err.message }));
  }
}

async function handleHostAudit() {
  const panel = document.getElementById("audit-result");
  const sarifBtn = document.getElementById("audit-sarif-btn");
  const hostBtn = document.getElementById("audit-host-btn");
  if (hostBtn && hostBtn.disabled) return;
  clearNode(panel);
  panel.hidden = false;
  sarifBtn.disabled = true;
  if (hostBtn) hostBtn.disabled = true;
  panel.appendChild(el("div", { className: "meta-text", text: "Auditing this machine..." }));
  const onlineCheck = document.getElementById("audit-online-check");
  const offline = !(onlineCheck && onlineCheck.checked);
  try {
    const report = await apiPost("/api/audit-host", { offline });
    state.lastAuditReport = report;
    const findingsCount = (report.findings || []).length;
    const verdict = String(report.verdict || report.status || "clean");
    const counts = report.counts || {};
    clearNode(panel);
    panel.appendChild(
      el(
        "div",
        { className: "card-header" },
        el(
          "div",
          { className: "button-row" },
          el("span", { className: `badge badge-${verdict}`, text: verdict.replace(/_/g, " ") }),
          el("strong", { className: "mono", text: report.target || "This machine" })
        ),
        el("span", {
          className: "meta-text tabular",
          text: `${findingsCount} ${findingsCount === 1 ? "finding" : "findings"}`,
        })
      )
    );
    panel.appendChild(
      el("p", {
        className: "meta-text tabular",
        text: `MCP configs: ${counts.mcp_configs || 0}, MCP servers: ${counts.mcp_servers || 0}, Agent files: ${counts.agent_files || 0}, Extensions: ${counts.extensions || 0}, Ollama models: ${counts.ollama_models || 0}`,
      })
    );
    if (report.findings && report.findings.length > 0) {
      const table = el(
        "table",
        { className: "data-table" },
        el(
          "thead",
          null,
          el(
            "tr",
            null,
            el("th", { text: "Rule" }),
            el("th", { text: "Severity" }),
            el("th", { text: "Target" }),
            el("th", { text: "Message" })
          )
        )
      );
      const tbody = el("tbody");
      for (const f of report.findings) {
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { className: "mono col-nowrap", text: f.rule_id }),
            el("td", null, el("span", { className: "badge", text: f.coverage_gap ? "gap" : f.severity })),
            el("td", { className: "mono col-nowrap", text: f.target || "" }),
            el("td", { text: f.message || "" })
          )
        );
      }
      table.appendChild(tbody);
      panel.appendChild(table);
    } else {
      panel.appendChild(el("p", { className: "meta-text", text: "No findings reported." }));
    }
    if (report.skipped && report.skipped.length > 0) {
      const skippedText = report.skipped
        .map((s) => (s.reason ? `${s.target} (${s.reason})` : s.target))
        .join(", ");
      panel.appendChild(el("p", { className: "meta-text", text: `Skipped: ${skippedText}` }));
    }
  } catch (err) {
    clearNode(panel);
    panel.appendChild(el("div", { className: "badge badge-fail", text: err.message }));
  } finally {
    if (hostBtn) hostBtn.disabled = false;
  }
}

async function exportSarif() {
  if (!state.lastAuditPath) return;
  try {
    const sarif = await apiPost("/api/audit", {
      path: state.lastAuditPath,
      format: "sarif",
      offline: state.lastAuditOffline,
    });
    downloadBlob("hedgerow-audit.sarif", JSON.stringify(sarif, null, 2), "application/json");
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function loadShells() {
  const data = await apiGet("/api/shells");
  const bypassCard = document.getElementById("bypass-card");
  const bypassList = document.getElementById("bypass-list");
  clearNode(bypassList);
  if (Array.isArray(data.bypass_env) && data.bypass_env.length > 0) {
    for (const v of data.bypass_env) {
      bypassList.appendChild(el("div", { className: "mono", text: `${v} is set` }));
    }
    bypassCard.hidden = false;
  } else {
    bypassCard.hidden = true;
  }

  const grid = document.getElementById("shells-grid");
  clearNode(grid);
  for (const target of data.targets || []) {
    const connected = target.status === "connected";
    const statusBadgeClass =
      connected ? "badge badge-ok" : target.status === "unavailable" ? "badge" : "badge badge-warn";
    const card = el(
      "div",
      { className: "card" },
      el(
        "div",
        { className: "card-header" },
        el("h3", { className: "card-title", text: target.name || target.id }),
        el("span", { className: statusBadgeClass, text: String(target.status || "").replace(/_/g, " ") })
      ),
      el("div", { className: "mono meta-text", text: target.path || "" }),
      el("p", { className: "meta-text", text: target.detail || "" }),
      el(
        "div",
        { className: "button-row" },
        el("button", {
          type: "button",
          className: "btn btn-secondary",
          text: "Preview Diff",
          disabled: target.status === "unavailable",
          onClick: () => previewShell(target.id, connected),
        }),
        el("button", {
          type: "button",
          className: connected ? "btn btn-danger" : "btn btn-primary",
          text: connected ? "Disconnect" : "Connect",
          disabled: target.status === "unavailable",
          onClick: () => applyShell(target.id, connected),
        })
      )
    );
    grid.appendChild(card);
  }
}

async function previewShell(shell, uninstall) {
  try {
    const res = await apiPost("/api/shells/preview", { shell, uninstall });
    const card = document.getElementById("diff-card");
    document.getElementById("diff-title").textContent = `Preview Diff: ${shell}`;
    document.getElementById("diff-content").textContent = res.diff || "(no changes)";
    card.hidden = false;
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function applyShell(shell, uninstall) {
  try {
    const res = await apiPost("/api/shells/apply", { shell, uninstall });
    showToast(res.message || "Updated.");
    await loadShells();
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function loadSettingsTab() {
  await Promise.all([loadConfig(), loadCache(), loadAllowlist(), loadDoctor()]);
}

async function loadConfig() {
  const cfg = await apiGet("/api/config");
  const p = cfg.proxy || {};
  const g = cfg.guard || {};
  document.getElementById("cfg-min-age").value = p.min_age || "";
  document.getElementById("cfg-osv").checked = Boolean(p.osv);
  document.getElementById("cfg-guard-mode").value = g.mode || "block";
  document.getElementById("cfg-fail-on").value = g.fail_on || "high";
  document.getElementById("cfg-vet-remote").checked = Boolean(g.vet_remote_code);
  document.getElementById("cfg-strict").checked = Boolean(g.strict);
  document.getElementById("cfg-remote-repos").value = Array.isArray(g.remote_code)
    ? g.remote_code.join(", ")
    : "";
}

async function saveConfigKey(key, value) {
  try {
    await apiPost("/api/config", { key, value });
    showToast(`Saved ${key}.`);
    await pollStatus();
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function loadCache() {
  const data = await apiGet("/api/cache");
  const label = document.getElementById("cache-detail");
  if (!data.enabled) {
    label.textContent = "Cache disabled";
    return;
  }
  label.textContent = `${data.files || 0} files, ${formatBytes(data.bytes || 0)}`;
}

async function clearCache() {
  try {
    const res = await apiPost("/api/cache/clear", {});
    showToast(`Cleared ${res.removed_files || 0} files (${formatBytes(res.freed_bytes || 0)}).`);
    await loadCache();
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function loadAllowlist() {
  const doc = await apiGet("/api/allow");
  document.getElementById("allowlist-path-label").textContent = doc.path || "";
  const wrap = document.getElementById("allowlist-table-wrap");
  clearNode(wrap);
  const rows = [];
  for (const e of doc.allow || []) {
    rows.push({ kind: "allow", ...e });
  }
  for (const e of doc.acknowledge_unverified || []) {
    rows.push({ kind: "ack", ...e });
  }
  if (rows.length === 0) {
    wrap.appendChild(el("p", { className: "meta-text", text: "No allowlist entries." }));
    return;
  }
  const table = el(
    "table",
    { className: "data-table" },
    el(
      "thead",
      null,
      el(
        "tr",
        null,
        el("th", { text: "Type" }),
        el("th", { text: "Rule" }),
        el("th", { text: "Package" }),
        el("th", { text: "Version / SHA" }),
        el("th", { text: "Reason" }),
        el("th", { text: "" })
      )
    )
  );
  const tbody = el("tbody");
  for (const e of rows) {
    const ref = e.sha256 ? `${e.version || ""} ${e.sha256.slice(0, 12)}` : e.version || "";
    tbody.appendChild(
      el(
        "tr",
        null,
        el("td", null, el("span", { className: "badge", text: e.kind === "ack" ? "Hash-pinned Ack" : "Allow" })),
        el("td", { className: "mono", text: e.rule || "" }),
        el("td", { className: "mono", text: e.package || "" }),
        el("td", { className: "mono", text: ref }),
        el("td", { text: e.reason || "" }),
        el(
          "td",
          null,
          el("button", {
            type: "button",
            className: "btn btn-danger",
            text: "Revoke",
            onClick: async () => {
              try {
                await apiPost("/api/allow/remove", {
                  rule: e.rule,
                  package: e.package,
                  version: e.version || undefined,
                  sha256: e.sha256 || undefined,
                });
                showToast("Entry revoked.");
                await loadAllowlist();
              } catch (err) {
                showToast(err.message, "error");
              }
            },
          })
        )
      )
    );
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
}

async function loadDoctor() {
  const data = await apiGet("/api/doctor");
  state.lastDoctor = data;
  const grid = document.getElementById("doctor-grid");
  clearNode(grid);
  for (const chk of data.checks || []) {
    const cls =
      chk.status === "ok" ? "badge badge-ok" : chk.status === "fail" ? "badge badge-fail" : "badge badge-warn";
    grid.appendChild(
      el(
        "div",
        { className: "card" },
        el(
          "div",
          { className: "card-header" },
          el("strong", { text: chk.name }),
          el("span", { className: cls, text: chk.status })
        ),
        el("div", { className: "meta-text", text: chk.detail || "" })
      )
    );
  }
}

function copyDiagnostics() {
  const payload = {
    status: state.status
      ? {
          version: state.status.version,
          buckthorn: state.status.buckthorn,
          hayward: state.status.hayward,
          daemon: {
            running: Boolean(state.status.daemon && state.status.daemon.running),
            paused: Boolean(state.status.daemon && state.status.daemon.paused),
          },
          osv: state.status.osv ? { status: state.status.osv.status } : null,
          bypass_env: state.status.bypass_env || [],
        }
      : null,
    doctor: state.lastDoctor,
  };
  copyText(JSON.stringify(payload, null, 2), "Sanitized diagnostics copied");
}

function exportActivityJson() {
  downloadBlob(
    "hedgerow-activity.json",
    JSON.stringify(combinedActivity(), null, 2),
    "application/json"
  );
}

function exportActivityCsv() {
  const header = ["ts", "source", "ecosystem", "verdict", "artifact", "rule_ids", "sha256"];
  const lines = [header.map(neutralizeCsvCell).join(",")];
  for (const row of combinedActivity()) {
    const ruleIds = (row.rules || []).map((r) => r.rule_id || "").filter(Boolean).join(";");
    lines.push(
      [row.ts, row.source, row.ecosystem, row.verdict, row.artifact, ruleIds, row.sha256]
        .map(neutralizeCsvCell)
        .join(",")
    );
  }
  downloadBlob("hedgerow-activity.csv", lines.join("\n") + "\n", "text/csv;charset=utf-8");
}

function bindEvents() {
  for (const btn of document.querySelectorAll(".tab-btn")) {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  }
  for (const tile of document.querySelectorAll(".counter-tile")) {
    tile.addEventListener("click", () => {
      state.filter = tile.dataset.filter || "all";
      for (const other of document.querySelectorAll(".counter-tile")) {
        other.setAttribute("aria-pressed", other === tile ? "true" : "false");
      }
      renderActivity();
    });
  }

  document.getElementById("daemon-toggle-btn").addEventListener("click", toggleDaemon);
  document.getElementById("pause-btn").addEventListener("click", pauseDaemon);
  document.getElementById("resume-btn").addEventListener("click", resumeDaemon);
  document.getElementById("osv-refresh-btn").addEventListener("click", refreshOsv);
  document.getElementById("settings-osv-refresh-btn").addEventListener("click", refreshOsv);
  document.getElementById("inspector-close-btn").addEventListener("click", () => {
    document.getElementById("inspector-card").hidden = true;
  });

  const dropzone = document.getElementById("dropzone");
  const fileInput = document.getElementById("scan-file-input");
  document.getElementById("scan-pick-btn").addEventListener("click", (evt) => {
    evt.stopPropagation();
    fileInput.click();
  });
  dropzone.addEventListener("click", () => fileInput.click());
  dropzone.addEventListener("keydown", (evt) => {
    if (evt.key === "Enter" || evt.key === " ") {
      evt.preventDefault();
      fileInput.click();
    }
  });
  fileInput.addEventListener("change", () => {
    if (fileInput.files && fileInput.files[0]) {
      handleFileScan(fileInput.files[0]);
      fileInput.value = "";
    }
  });
  dropzone.addEventListener("dragover", (evt) => {
    evt.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (evt) => {
    evt.preventDefault();
    dropzone.classList.remove("dragover");
    if (evt.dataTransfer && evt.dataTransfer.files && evt.dataTransfer.files[0]) {
      handleFileScan(evt.dataTransfer.files[0]);
    }
  });

  document.getElementById("audit-form").addEventListener("submit", handleFolderAudit);
  document.getElementById("audit-host-btn").addEventListener("click", handleHostAudit);
  document.getElementById("audit-sarif-btn").addEventListener("click", exportSarif);
  document.getElementById("diff-close-btn").addEventListener("click", () => {
    document.getElementById("diff-card").hidden = true;
  });

  document.getElementById("cfg-min-age").addEventListener("change", (evt) => {
    saveConfigKey("proxy.min_age", evt.target.value);
  });
  document.getElementById("cfg-osv").addEventListener("change", (evt) => {
    saveConfigKey("proxy.osv", evt.target.checked);
  });
  document.getElementById("cfg-guard-mode").addEventListener("change", (evt) => {
    saveConfigKey("guard.mode", evt.target.value);
  });
  document.getElementById("cfg-fail-on").addEventListener("change", (evt) => {
    saveConfigKey("guard.fail_on", evt.target.value);
  });
  document.getElementById("cfg-vet-remote").addEventListener("change", (evt) => {
    saveConfigKey("guard.vet_remote_code", evt.target.checked);
  });
  document.getElementById("cfg-strict").addEventListener("change", (evt) => {
    saveConfigKey("guard.strict", evt.target.checked);
  });
  document.getElementById("cfg-remote-save-btn").addEventListener("click", () => {
    saveConfigKey("guard.remote_code", document.getElementById("cfg-remote-repos").value);
  });
  document.getElementById("cache-clear-btn").addEventListener("click", clearCache);
  document.getElementById("doctor-run-btn").addEventListener("click", () => {
    loadDoctor().catch((err) => showToast(err.message, "error"));
  });
  document.getElementById("doctor-copy-btn").addEventListener("click", copyDiagnostics);
  document.getElementById("export-json-btn").addEventListener("click", exportActivityJson);
  document.getElementById("export-csv-btn").addEventListener("click", exportActivityCsv);

  document.getElementById("allow-modal-close-btn").addEventListener("click", () => {
    document.getElementById("allow-modal").hidden = true;
  });
  document.getElementById("allow-mode-select").addEventListener("change", updateAllowSaveState);
  document.getElementById("allow-version-input").addEventListener("input", updateAllowSaveState);
  document.getElementById("allow-reason-input").addEventListener("input", updateAllowSaveState);
  document.getElementById("allow-modal-form").addEventListener("submit", submitAllowModal);
  document.getElementById("unlock-form").addEventListener("submit", async (evt) => {
    evt.preventDefault();
    const input = document.getElementById("unlock-token-input");
    const token = extractTokenFromInput(input.value);
    if (!token) {
      showLockedState("Paste the one-time URL or token printed by hedgerow ui.");
      return;
    }
    const ok = await completeAuth(token);
    if (ok) {
      input.value = "";
    }
  });

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible" && state.authenticated) {
      pollStatus();
    } else {
      document.getElementById("feed-meta").textContent = "Paused (tab hidden)";
    }
  });
}

function extractTokenFromInput(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return "";
  const match = trimmed.match(/[#?&]token=([^&#\s]+)/) || trimmed.match(/^token=([^&#\s]+)/);
  if (match && match[1]) {
    try {
      return decodeURIComponent(match[1]);
    } catch {
      return "";
    }
  }
  return trimmed;
}

function showLockedState(message) {
  state.csrfToken = "";
  state.authenticated = false;
  showBanner("auth-banner", message, "error");
  const card = document.getElementById("unlock-card");
  if (card) card.hidden = false;
  document.getElementById("status-label").textContent = "Locked";
  const input = document.getElementById("unlock-token-input");
  if (input) input.focus();
}

async function completeAuth(token) {
  try {
    const data = await apiPost("/api/auth/session", { token });
    state.csrfToken = data.csrf_token || "";
    state.authenticated = Boolean(state.csrfToken);
    if (!state.authenticated) {
      showLockedState("Invalid or expired bootstrap token. Reopen the one-time URL printed by hedgerow ui.");
      return false;
    }
    try {
      window.localStorage.setItem(CSRF_STORAGE_KEY, state.csrfToken);
    } catch {
      // Storage unavailable
    }
    showBanner("auth-banner", "", "info");
    const card = document.getElementById("unlock-card");
    if (card) card.hidden = true;
    await Promise.all([pollStatus(), loadAuditLog()]);
    startPolling();
    return true;
  } catch (err) {
    showLockedState(
      `${err.message} for ${window.location.host}. Copy the link from the terminal running hedgerow ui on this port.`
    );
    return false;
  }
}

async function bootstrap() {
  initTheme();
  bindEvents();

  const rawHash = window.location.hash || "";
  const match = rawHash.match(/^#?(?:.*&)?token=([^&]+)/);
  if (rawHash) {
    window.history.replaceState(null, "", window.location.pathname || "/");
  }

  if (match && match[1]) {
    let token = "";
    try {
      token = decodeURIComponent(match[1]);
    } catch {
      showLockedState("Invalid bootstrap token. Open the one-time URL printed by hedgerow ui.");
      return;
    }
    await completeAuth(token);
    return;
  }

  let storedCsrf = "";
  try {
    storedCsrf = window.localStorage.getItem(CSRF_STORAGE_KEY) || "";
  } catch {
    storedCsrf = "";
  }
  if (storedCsrf) {
    state.csrfToken = storedCsrf;
    state.authenticated = true;
    try {
      await apiGet("/api/status?since=0");
      await Promise.all([pollStatus(), loadAuditLog()]);
      startPolling();
      return;
    } catch (err) {
      try {
        window.localStorage.removeItem(CSRF_STORAGE_KEY);
      } catch {
        // Storage unavailable
      }
      showLockedState(
        `${err.message} for ${window.location.host}. Copy the link from the terminal running hedgerow ui on this port.`
      );
      return;
    }
  }

  showLockedState("Missing bootstrap token. Open the one-time URL printed by hedgerow ui.");
}

bootstrap();

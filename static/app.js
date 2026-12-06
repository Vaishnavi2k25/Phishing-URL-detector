const $ = (id) => document.getElementById(id);
let current = null; // the scan on screen
let filter = "";    // history risk level filter
const TEXT = {
  low: ["No Strong Warning Signs", "Still check who sent the link before trusting it.", "✓"],
  medium: ["Suspicious Link!", "Verify with the sender through another channel.", "?"],
  high: ["Likely Phishing Link Detected!", "Do not open it or enter personal information.", "!"],
  critical: ["Critical Phishing Warning!", "Do not open it. Report it to your security team.", "!"],
};

// textContent only: scanned URLs are untrusted and must never become HTML.
function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

// Browser storage can be blocked, so every access is guarded.
function load(key) { try { return localStorage.getItem(key); } catch { return null; } }
function save(key, value) { try { localStorage.setItem(key, value); } catch { /* ignore */ } }

function showResult(data) {
  const [headline, advice, icon] = TEXT[data.level];
  $("result").className = "card alert " + data.level;
  $("result").hidden = false;
  $("headline").textContent = headline;
  $("advice").textContent = advice;
  $("icon").textContent = icon;
  $("score").textContent = data.score;
  $("analysed").textContent = data.url;
  $("verdict").textContent = data.verdict;
  $("reason").textContent = data.findings.slice(0, 2).map((f) => f.title).join(" and ") || "No rules triggered";
  $("domain").textContent = data.domain || "none";
  $("ml").textContent = data.ml
    ? `Model phishing score: ${data.ml.phishing_score}%` +
      (data.ml.demo ? " (demo model, made-up training data)" : "")
    : "Not available for this scan";
  current = data;
  $("indicators").replaceChildren(...data.indicators.map((i) =>
    el("li", `${{ pass: "\u2713", warn: "\u26a0", unknown: "?" }[i.status]} ${i.name}`, "ind-" + i.status)));
  $("pdf").href = `/api/report/${data.id}.pdf`;
  $("network").hidden = true;
  $("check").disabled = !data.host;
  $("findings").replaceChildren(
    ...data.findings.map((f) => el("li", `${f.title} (+${f.points}): ${f.detail}`)));
}

function showStats(stats) {
  for (const key of ["total", "low", "medium", "high", "critical"]) {
    $("s-" + key).textContent = stats[key];
    $("t-" + key).textContent = stats[key];
  }
  $("alert-count").textContent = stats.high + stats.critical;
}

function setScanning(on, url = "") {
  $("scanning").hidden = !on;
  $("scanning-url").textContent = url;
  $("scan-btn").disabled = on;
  $("scan-label").textContent = on ? "Scanning" : "Scan URL";
}

function currentView() {
  const name = location.hash.slice(1);
  return ["analytics", "batch", "history", "about", "settings"].includes(name) ? name : "dashboard";
}

async function api(url, options) {
  const res = await fetch(url, options);
  const data = res.status === 204 ? null : await res.json();
  if (!res.ok) throw new Error(data.error || "Request failed.");
  return data;
}
const post = (url, body) => api(url, {
  method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
});

function historyRow(s, i) {
  const tr = el("tr");
  const address = el("td", s.url);
  address.title = s.url;
  const result = el("td");
  result.append(el("span", s.verdict, "tag " + s.level));
  const actions = el("td");
  const view = el("button", "View", "ghost");
  const pdf = el("a", "PDF", "ghost");
  const remove = el("button", "Delete", "ghost");
  pdf.href = `/api/report/${s.id}.pdf`;
  pdf.download = "";
  view.type = remove.type = "button";
  view.addEventListener("click", () => {
    const detail = tr.nextElementSibling;
    if (detail && detail.className === "detail") return detail.remove();
    const row = el("tr", undefined, "detail");
    const cell = el("td", s.details.map((f) => f.title + (f.detail ? ": " + f.detail : "")).join(" | ")
      || "No rules were triggered.");
    cell.colSpan = 6;
    row.append(cell);
    tr.after(row);
  });
  remove.addEventListener("click", async () => {
    if (!confirm("Delete this record?")) return;
    try { await api(`/api/history/${s.id}`, { method: "DELETE" }); } catch (e) { alert(e.message); }
    refresh();
  });
  actions.append(view, pdf, remove);
  tr.append(el("td", i + 1), address, result, el("td", s.score + " / 100"),
            el("td", new Date(s.created_at).toLocaleString()), actions);
  return tr;
}

let latest = 0;
async function refresh() {
  const request = ++latest;
  try {
    const full = currentView() === "history";
    const params = new URLSearchParams({
      limit: full ? 100 : 5, q: full ? $("search").value : "", level: full ? filter : "",
    });
    const [history, stats, data, all] = await Promise.all([
      api("/api/history?" + params), api("/api/stats"),
      api("/api/analytics?days=" + $("range").value), api("/api/history?limit=100"),
    ]);
    if (request !== latest) return; // a newer refresh has started
    showStats(stats);
    charts.render(stats, data, all.filter((s) => s.level === "high" || s.level === "critical").slice(0, 5));
    const rows = history.map(historyRow);
    if (!rows.length) {
      const td = el("td", "No matching scans.");
      td.colSpan = 6;
      const tr = el("tr");
      tr.append(td);
      rows.push(tr);
    }
    $("history-body").replaceChildren(...rows);
  } catch {
    $("error").textContent = "Could not load data. Is the server running?";
  }
}

function route() {
  const view = currentView();
  document.querySelectorAll("[data-panel]").forEach((p) => {
    p.hidden = !p.dataset.panel.split(" ").includes(view);
  });
  document.querySelectorAll("[data-view]").forEach((a) =>
    a.classList.toggle("active", a.dataset.view === view));
  $("view-all").hidden = view === "history";
  document.querySelector(".history .tabs").hidden = view !== "history";
  scrollTo(0, 0);
  refresh();
}

async function scan(url) {
  if ($("scan-btn").disabled) return; // a scan is already running
  $("error").textContent = "";
  $("result").hidden = true;
  setScanning(true, url);
  // Keep the animation visible briefly so it does not just flicker.
  const pause = new Promise((done) => setTimeout(done, $("motion").checked ? 700 : 0));
  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    const data = await res.json();
    await pause;
    setScanning(false);
    if (!res.ok) throw new Error(data.error);
    showResult(data);
    await refresh();
  } catch (err) {
    $("error").textContent = err.message || "Scan failed.";
  } finally {
    setScanning(false);
  }
}

$("scan-form").addEventListener("submit", (e) => {
  e.preventDefault();
  scan($("url").value);
});
document.querySelectorAll("[data-url]").forEach((b) =>
  b.addEventListener("click", () => {
    $("url").value = b.dataset.url;
    scan(b.dataset.url);
  }));
$("clear").addEventListener("click", async () => {
  if (!confirm("Delete all scan history?")) return;
  await fetch("/api/history", { method: "DELETE" });
  refresh();
});
$("theme").addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = next;
  save("theme", next);
  window.background.redraw();
});
$("motion").addEventListener("change", () => {
  save("motion", $("motion").checked ? "on" : "off");
  document.documentElement.dataset.motion = $("motion").checked ? "on" : "off";
  window.background.animate($("motion").checked);
});

$("motion").checked = load("motion")
  ? load("motion") === "on"
  : !matchMedia("(prefers-reduced-motion: reduce)").matches;
document.documentElement.dataset.motion = $("motion").checked ? "on" : "off";
window.background.redraw();
window.background.animate($("motion").checked);
function setFilter(level) {
  filter = level;
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.filter === level));
}
document.querySelectorAll("[data-filter]").forEach((b) =>
  b.addEventListener("click", () => {
    setFilter(b.dataset.filter);
    if (currentView() === "history") refresh(); else location.hash = "history";
  }));
setFilter("");
$("alerts").addEventListener("click", () => setFilter(""));
$("search").addEventListener("input", () => {
  if (currentView() === "history") refresh(); else location.hash = "history";
});
$("refresh").addEventListener("click", refresh);
$("range").addEventListener("change", refresh);

$("check").addEventListener("click", async () => {
  const scanned = current;
  $("check").disabled = true;
  $("network").hidden = false;
  $("network").replaceChildren(el("dd", "Checking\u2026"));
  try {
    const r = await post("/api/check", { url: scanned.url });
    if (scanned !== current) return;
    const line = (name, part, text) =>
      [el("dt", name), el("dd", part.status === "ok" ? text : `${part.status}: ${part.reason}`)];
    $("network").replaceChildren(
      ...line("DNS", r.dns, (r.dns.addresses || []).join(", ")),
      ...line("SSL certificate", r.ssl, `Issuer ${r.ssl.issuer}, expires ${r.ssl.expires} (${r.ssl.days_left} days left)`),
      ...line("Domain age", r.age, `Registered ${r.age.registered} (${r.age.age_days} days ago)`),
      el("dt", "Threat intelligence"), el("dd", "Not configured in this version"));
  } catch (e) {
    if (scanned === current) $("network").replaceChildren(el("dd", e.message));
  } finally {
    $("check").disabled = false;
  }
});

$("batch-btn").addEventListener("click", async () => {
  const file = $("file").files[0];
  $("batch-msg").textContent = "";
  $("batch-body").replaceChildren();
  if (!file) return void ($("batch-msg").textContent = "Choose a CSV file first.");
  if (file.size > 200000) return void ($("batch-msg").textContent = "The file is too large (200 KB maximum).");
  $("batch-btn").disabled = true;
  try {
    const results = await post("/api/batch", { csv: await file.text() });
    $("batch-body").replaceChildren(...results.map((r) => {
      const tr = el("tr");
      const result = el("td");
      result.append(r.error ? el("span", r.error) : el("span", r.verdict, "tag " + r.level));
      tr.append(el("td", r.url), el("td", r.error ? "-" : r.score), result);
      return tr;
    }));
    refresh();
  } catch (e) {
    $("batch-msg").textContent = e.message;
  } finally {
    $("batch-btn").disabled = false;
  }
});

$("matrix").checked = load("matrix") === "on";
window.background.matrix($("matrix").checked);
$("matrix").addEventListener("change", () => {
  save("matrix", $("matrix").checked ? "on" : "off");
  window.background.matrix($("matrix").checked);
});
addEventListener("hashchange", route);
route();

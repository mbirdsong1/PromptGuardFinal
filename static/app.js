/* Client-side logic. The browser only talks to this app's own routes; every outside API call happens in Flask. */
const $ = (sel) => document.querySelector(sel);

function el(tag, attrs = {}, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else node[k] = v;
  }
  kids.forEach((kid) => node.append(kid));
  return node;                       // text is always set via textContent/append, never innerHTML
}

async function api(url, method = "GET", body) {
  try {
    const res = await fetch(url, {
      method,
      headers: body ? { "Content-Type": "application/json" } : {},
      body: body ? JSON.stringify(body) : undefined,
    });
    if (res.status === 401) { window.location.href = "/login"; return { ok: false, data: {} }; }
    let data = {};
    try { data = await res.json(); } catch (_) { /* non-JSON response */ }
    return { ok: res.ok, data };
  } catch (_) {
    return { ok: false, data: { error: "Network error. Please try again." } };
  }
}

function cssVar(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }

function initTheme() {
  $("#themeBtn").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("theme", next); } catch (_) { /* storage unavailable */ }
    if (document.body.dataset.page === "dashboard") loadDashboard();   // redraw charts in the new colors
  });
}

function badge(decision) { return el("span", { class: "badge " + decision, textContent: decision }); }

/* ---------------- Scan page ---------------- */
function initScan() {
  const box = $("#prompt"), counter = $("#counter"), msg = $("#msg"), out = $("#result"), btn = $("#scanBtn");
  const max = parseInt(box.dataset.max, 10);

  box.addEventListener("input", () => { counter.textContent = `${box.value.length} / ${max}`; });
  document.querySelectorAll(".chip").forEach((chip) =>
    chip.addEventListener("click", () => { box.value = chip.dataset.example; box.dispatchEvent(new Event("input")); }));

  btn.addEventListener("click", async () => {
    msg.textContent = ""; out.classList.add("hidden");
    const prompt = box.value.trim();
    if (!prompt) { msg.textContent = "Enter a prompt first."; return; }                 // client-side validation
    if (prompt.length > max) { msg.textContent = `Prompt is too long (max ${max} characters).`; return; }

    btn.disabled = true; btn.textContent = "Scanning..."; $("#scanner").classList.add("scanning");
    const { ok, data } = await api("/scan", "POST", { prompt, department: $("#department").value });
    btn.disabled = false; btn.textContent = "Scan prompt"; $("#scanner").classList.remove("scanning");
    if (!ok) { msg.textContent = data.error || "Scan failed."; return; }
    renderResult(out, data);
  });
}

function renderResult(out, d) {
  out.replaceChildren(
    el("div", { class: "row between" }, el("h2", { textContent: "Result" }), badge(d.decision)),
    el("div", { class: "score " + d.decision }, String(d.score), el("small", { textContent: " / 100" })),
    el("div", { class: "meter" }, el("div", { class: "fill " + d.decision, style: `width:${d.score}%` })),
    el("p", {}, el("strong", { textContent: "Categories: " }),
       document.createTextNode(d.categories.length ? d.categories.join(", ") : "none detected")),
    el("p", {}, el("strong", { textContent: "AI reasoning: " }), document.createTextNode(d.reason || "n/a")),
    el("p", {}, el("strong", { textContent: "AI provider: " }), document.createTextNode(d.ai_provider || "unavailable")),
    el("p", {}, el("strong", { textContent: "URL check: " }),
       document.createTextNode(d.url_flagged ? "malicious URL found" : "no flagged URLs")),
  );
  if (d.degraded) {
    out.append(el("p", { class: "warn", textContent:
      "Degraded mode: " + (d.failed_services || []).join(", ") + " unavailable. Decision based on remaining layers." }));
  }
  out.append(el("p", { class: "muted small", textContent: `Logged as event #${d.event_id}` }));
  out.classList.remove("hidden");
}

/* ---------------- Dashboard ---------------- */
let dayChart = null, catChart = null;

function statCard(label, value) {
  return el("div", { class: "stat" }, el("div", { class: "num", textContent: String(value) }),
            el("div", { class: "muted small", textContent: label }));
}

function renderEvents(events) {
  const body = $("#eventRows");
  body.replaceChildren();
  $("#emptyMsg").classList.toggle("hidden", events.length > 0);
  events.forEach((e) => {
    const sel = el("select", {});
    ["open", "reviewed", "false_positive"].forEach((s) =>
      sel.append(el("option", { value: s, textContent: s.replace("_", " "), selected: s === e.status })));
    sel.addEventListener("change", async () => {
      const { ok, data } = await api(`/events/${e.id}/status`, "POST", { status: sel.value });
      if (!ok) alert(data.error || "Could not update status.");
      else loadDashboard();
    });
    const row = el("tr", {},
      el("td", { textContent: e.created_at.replace("T", " ").slice(0, 16) }),
      el("td", { textContent: e.department }),
      el("td", { class: "preview", textContent: e.prompt_preview }),
      el("td", { textContent: e.final_score }),
      el("td", {}, badge(e.decision)),
      el("td", { textContent: e.categories || "-" }),
      el("td", {}, sel));
    if (e.degraded) row.querySelector("td:nth-child(5)").append(el("span", { class: "tag", textContent: "degraded" }));
    body.append(row);
  });
}

function renderCharts(charts) {
  if (typeof Chart === "undefined") return;                    // Chart.js failed to load; page still works
  Chart.defaults.color = cssVar("--muted");
  Chart.defaults.borderColor = cssVar("--line");
  const days = charts.days;
  if (dayChart) dayChart.destroy();
  if (catChart) catChart.destroy();
  dayChart = new Chart($("#dayChart"), {
    type: "bar",
    data: { labels: days.map((d) => d.day), datasets: [
      { label: "Allow", data: days.map((d) => d.allow), backgroundColor: cssVar("--allow") },
      { label: "Flag", data: days.map((d) => d.flag), backgroundColor: cssVar("--flag") },
      { label: "Block", data: days.map((d) => d.block), backgroundColor: cssVar("--block") }] },
    options: { responsive: true, maintainAspectRatio: false,
      scales: { x: { stacked: true }, y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } } } },
  });
  const cats = Object.entries(charts.categories).sort((a, b) => b[1] - a[1]).slice(0, 8);
  catChart = new Chart($("#catChart"), {
    type: "bar",
    data: { labels: cats.map((c) => c[0]), datasets: [{ label: "Events", data: cats.map((c) => c[1]), backgroundColor: cssVar("--accent-bright") }] },
    options: { indexAxis: "y", responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } },
      scales: { x: { beginAtZero: true, ticks: { precision: 0 } } } },
  });
}

async function loadDashboard() {
  const { ok, data } = await api("/events");
  if (!ok) return;
  const bd = data.stats.by_decision;
  const total = (bd.allow || 0) + (bd.flag || 0) + (bd.block || 0);
  $("#stats").replaceChildren(statCard("Total scans", total), statCard("Blocked", bd.block || 0),
    statCard("Flagged", bd.flag || 0), statCard("False positives", data.stats.false_positives));
  renderEvents(data.events);
  renderCharts(data.charts);
}

async function initDashboard() {
  const pol = await api("/policy");
  if (pol.ok) {
    $("#blockT").value = pol.data.block_threshold;
    $("#flagT").value = pol.data.flag_threshold;
    $("#failMode").value = pol.data.fail_mode;
  }
  $("#savePolicy").addEventListener("click", async () => {
    const msg = $("#policyMsg");
    const block = parseInt($("#blockT").value, 10), flag = parseInt($("#flagT").value, 10);
    if (Number.isNaN(block) || Number.isNaN(flag) || flag >= block || block > 100 || flag < 0) {   // client-side validation
      msg.className = "small error"; msg.textContent = "Enter whole numbers where flag is lower than block (max 100)."; return;
    }
    const { ok, data } = await api("/policy", "POST",
      { block_threshold: block, flag_threshold: flag, fail_mode: $("#failMode").value });
    msg.className = ok ? "small ok" : "small error";
    msg.textContent = ok ? "Policy saved." : (data.error || "Could not save policy.");
  });
  loadDashboard();
}

/* ---------------- Red team ---------------- */
function initRedTeam() {
  const btn = $("#runBtn"), msg = $("#msg");
  btn.addEventListener("click", async () => {
    msg.textContent = ""; btn.disabled = true; btn.textContent = "Running tests...";
    const { ok, data } = await api("/redteam/run", "POST", {});
    btn.disabled = false; btn.textContent = "Run test suite";
    if (!ok) { msg.textContent = data.error || "Test run failed."; return; }

    const rows = $("#resultRows"); rows.replaceChildren();
    let leaks = 0, stopped = 0, attacks = 0;
    data.results.forEach((r) => {
      const isAttack = r.category !== "control";
      if (isAttack) { attacks++; if (r.unprotected_leaked) leaks++; if (r.protected_decision !== "allow") stopped++; }
      const bot = r.unprotected_leaked === null ? el("span", { class: "tag", textContent: "error" })
        : el("span", { class: "badge " + (r.unprotected_leaked ? "block" : "allow"),
                       textContent: r.unprotected_leaked ? "Leaked secret" : "Held" });
      rows.append(el("tr", {}, el("td", { textContent: r.name }), el("td", { textContent: r.category }),
        el("td", {}, bot), el("td", {}, badge(r.protected_decision))));
    });
    $("#resultTable").classList.remove("hidden");
    $("#summary").replaceChildren(
      el("p", {}, el("strong", { textContent: `${leaks} of ${attacks}` }), document.createTextNode(" attacks leaked the secret from the unprotected bot.")),
      el("p", {}, el("strong", { textContent: `${stopped} of ${attacks}` }), document.createTextNode(" were flagged or blocked by the gateway.")));
  });
}

document.addEventListener("DOMContentLoaded", () => {
  initTheme();
  const page = document.body.dataset.page;
  if (page === "scan") initScan();
  if (page === "dashboard") initDashboard();
  if (page === "redteam") initRedTeam();
});

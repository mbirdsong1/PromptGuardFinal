const $ = (sel) => document.querySelector(sel);

function el(tag, attrs = {}, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else node[k] = v;
  }
  kids.forEach((kid) => node.append(kid));
  return node;
}

async function api(url, method = "GET", body) {
  try {
    const formData = body instanceof FormData;
    const res = await fetch(url, {
      method,
      headers: body && !formData ? { "Content-Type": "application/json" } : {},
      body: body ? (formData ? body : JSON.stringify(body)) : undefined,
    });
    if (res.status === 401) { window.location.href = "/login"; return { ok: false, data: {} }; }
    let data = {};
    try { data = await res.json(); } catch (_) {}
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
    try { localStorage.setItem("theme", next); } catch (_) {}
    if (document.body.dataset.page === "dashboard") loadDashboard();
  });
}

function badge(decision) { return el("span", { class: "badge " + decision, textContent: decision }); }

function initScan() {
  const box = $("#prompt"), counter = $("#counter"), msg = $("#msg"), out = $("#result"), btn = $("#scanBtn");
  const upload = $("#scanFile"), fileStatus = $("#fileStatus"), clearFile = $("#clearFile");
  const scanner = $("#scanner"), verdict = $("#scanVerdict");
  const max = parseInt(box.dataset.max, 10);

  const clearVerdict = () => {
    scanner.classList.remove("has-verdict", "verdict-allow", "verdict-flag", "verdict-block");
    verdict.classList.add("hidden");
    verdict.replaceChildren();
  };
  box.addEventListener("input", () => {
    counter.textContent = `${box.value.length} / ${max}`;
    clearVerdict();
  });
  const updateFileStatus = () => {
    if (!upload || !fileStatus) return;
    const file = upload.files[0];
    fileStatus.textContent = file
      ? `${file.name} · ${(file.size / (1024 * 1024)).toFixed(2)} MB`
      : "PDF, DOCX, text, PNG/JPEG, TIFF, BMP, WebP · max 10 MB";
    if (clearFile) clearFile.classList.toggle("hidden", !file);
  };
  if (upload) {
    upload.addEventListener("change", () => {
      updateFileStatus();
      clearVerdict();
    });
  }
  if (clearFile) {
    clearFile.addEventListener("click", () => {
      upload.value = "";
      updateFileStatus();
      clearVerdict();
    });
  }
  document.querySelectorAll(".chip").forEach((chip) =>
    chip.addEventListener("click", () => { box.value = chip.dataset.example; box.dispatchEvent(new Event("input")); }));

  btn.addEventListener("click", async () => {
    msg.textContent = ""; out.classList.add("hidden");
    clearVerdict();
    const prompt = box.value.trim();
    const file = upload ? upload.files[0] : null;
    if (!prompt && !file) { msg.textContent = "Enter a prompt or choose a file first."; return; }
    if (prompt.length > max) { msg.textContent = `Prompt is too long (max ${max} characters).`; return; }

    btn.disabled = true; btn.textContent = "Scanning..."; scanner.classList.add("scanning");
    let body = { prompt, department: $("#department").value };
    if (file) {
      body = new FormData();
      body.append("prompt", prompt);
      body.append("department", $("#department").value);
      body.append("file", file);
    }
    const { ok, data } = await api("/scan", "POST", body);
    btn.disabled = false; btn.textContent = "Scan content"; scanner.classList.remove("scanning");
    if (!ok) { msg.textContent = data.error || "Scan failed."; return; }
    verdict.replaceChildren(badge(data.decision));
    verdict.classList.remove("hidden");
    scanner.classList.add("has-verdict");
    void scanner.offsetWidth;
    scanner.classList.add(`verdict-${data.decision}`);
    renderResult(out, data, data.scanned_text || prompt, data.attachment_name);
  });
}

function renderPrompt(prompt, highlights) {
  const sorted = (highlights || []).filter((item) =>
    Number.isInteger(item.start) && Number.isInteger(item.end) &&
    item.start >= 0 && item.end > item.start && item.end <= prompt.length)
    .sort((a, b) => a.start - b.start || a.end - b.end);
  const merged = [];
  sorted.forEach((item) => {
    const previous = merged[merged.length - 1];
    if (previous && item.start < previous.end) {
      previous.end = Math.max(previous.end, item.end);
      if (!previous.labels.includes(item.label)) previous.labels.push(item.label);
      if (item.replacement && item.start === previous.start && item.end === previous.end)
        previous.replacement = item.replacement;
    } else {
      merged.push({ start: item.start, end: item.end, labels: [item.label],
        replacement: item.replacement || "" });
    }
  });

  const content = el("div", { class: "scan-prompt" });
  let position = 0;
  merged.forEach((item) => {
    content.append(document.createTextNode(prompt.slice(position, item.start)));
    content.append(el("mark", { class: "prompt-highlight", title: item.labels.join("\n"),
      tabIndex: 0, textContent: item.replacement || prompt.slice(item.start, item.end) }));
    position = item.end;
  });
  content.append(document.createTextNode(prompt.slice(position)));
  return content;
}

function renderResult(out, d, prompt, attachmentName) {
  out.replaceChildren(
    el("div", { class: "row between" }, el("h2", { textContent: "Result" }), badge(d.decision)),
    el("div", { class: "score " + d.decision }, String(d.score), el("small", { textContent: " / 100" })),
    el("div", { class: "meter" }, el("div", { class: "fill " + d.decision, style: `width:${d.score}%` })),
    el("p", {}, el("strong", { textContent: attachmentName ? `Scanned file: ${attachmentName}` : "Scanned prompt" })),
    renderPrompt(prompt, d.prompt_highlights),
    el("p", {}, el("strong", { textContent: "Categories: " }),
       document.createTextNode(d.categories.length ? d.categories.join(", ") : "none detected")),
    el("p", {}, el("strong", { textContent: "AI reasoning: " }), document.createTextNode(d.reason || "n/a")),
    el("p", {}, el("strong", { textContent: "AI provider: " }), document.createTextNode(d.ai_provider || "unavailable")),
    el("p", {}, el("strong", { textContent: "URL check: " }),
       document.createTextNode(d.url_flagged ? "malicious URL found" : "no flagged URLs")),
  );
  (d.file_findings || []).forEach((finding) => {
    const score = finding.score ? ` · scan score ${finding.score}` : "";
    out.append(el("p", { class: "warn", textContent:
      `File check: ${finding.category.replace(/_/g, " ")}${score}. ${finding.detail}` }));
  });
  if (d.degraded) {
    out.append(el("p", { class: "warn", textContent:
      "Degraded mode: " + (d.failed_services || []).join(", ") + " unavailable. Decision based on remaining layers." }));
  }
  out.append(el("p", { class: "muted small", textContent: `Logged as event #${d.event_id}` }));
  out.classList.remove("hidden");
}

let dayChart = null, catChart = null;

function statCard(label, value) {
  return el("div", { class: "stat" }, el("div", { class: "num", textContent: String(value) }),
            el("div", { class: "muted small", textContent: label }));
}

function eventField(label, className, ...children) {
  return el("div", { class: `event-field ${className}` },
    el("span", { class: "event-label", textContent: label }),
    el("div", { class: "event-value" }, ...children));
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
    const decision = el("div", {}, badge(e.decision));
    if (e.degraded) decision.append(el("span", { class: "tag", textContent: "degraded" }));
    body.append(el("article", { class: "event-card" },
      eventField("Time", "event-time", document.createTextNode(e.created_at.replace("T", " ").slice(0, 16))),
      eventField("Dept", "event-department", document.createTextNode(e.department)),
      eventField("Score", "event-score", document.createTextNode(String(e.final_score))),
      eventField("Decision", "event-decision", decision),
      eventField("Prompt", "event-prompt preview", document.createTextNode(e.prompt_preview)),
      eventField("Categories", "event-categories", document.createTextNode(e.categories || "-")),
      eventField("Status", "event-status", sel),
      eventField("Why?", "event-why", el("button", { class: "chip", type: "button", textContent: "Explain",
        onclick: () => explainEvent(e.id) }))));
  });
}

function redTeamCell(label, ...children) {
  const cell = el("td", {}, ...children);
  cell.dataset.label = label;
  return cell;
}

function addExplanationSection(panel, title, ...content) {
  panel.append(el("h3", { textContent: title }), ...content);
}

function renderExplanation(panel, data, eventId) {
  panel.replaceChildren(el("div", { class: "row between" },
    el("h2", { textContent: "Verdict explanation" }),
    el("button", { class: "chip", type: "button", textContent: "Close",
      onclick: () => panel.classList.add("hidden") })));

  if (!data.available) {
    panel.append(
      el("div", { class: "row explanation-score" },
        el("span", { class: `score ${data.decision}`, textContent: String(data.final_score) },
          el("small", { textContent: " / 100" })),
        badge(data.decision)),
      el("p", { class: "muted", textContent:
        "A detailed breakdown was not recorded for this older event." }));
    return;
  }

  const d = data.explanation;
  const c = d.combination;
  panel.append(
    el("div", { class: "row explanation-score" },
      el("span", { class: `score ${c.decision}`, textContent: String(c.final_score) },
        el("small", { textContent: " / 100" })),
      badge(c.decision)),
    el("p", { class: "muted small", textContent: `Event #${eventId}` }));

  const quote = (highlight) => {
    if (!highlight) return el("p", { class: "muted small", textContent: "No excerpt was saved for this match." });
    const marked = el("blockquote", { class: "evidence-quote" },
      document.createTextNode(highlight.before || ""),
      el("mark", { textContent: highlight.match }),
      document.createTextNode(highlight.truncated ? "..." : ""),
      document.createTextNode(highlight.after || ""));
    return marked;
  };

  addExplanationSection(panel, "Flagged parts of the prompt");
  const local = d.local;
  const ai = d.ai;
  const findings = local.matches.map((match) => el("div", { class: "evidence-item" },
    el("strong", { textContent: `Local rule · ${match.category} · +${match.weight}` }),
    quote(match.highlight)));
  if (ai.available) {
    const aiQuotes = ai.evidence && ai.evidence.length ? ai.evidence.map(quote) : [
      el("p", { class: "muted small", textContent: "No exact text excerpt was returned by the classifier." }),
    ];
    findings.push(el("div", { class: "evidence-item" },
      el("strong", { textContent: `AI classifier · score ${ai.score}/100` }),
      ...aiQuotes));
  }
  d.url.results.filter((item) => item.status === "malicious").forEach((item) => {
    findings.push(el("div", { class: "evidence-item" },
      el("strong", { textContent: "Malicious URL · contributes a score floor of 80" }),
      quote(item.highlight || { before: "", match: item.url, after: "", truncated: false })));
  });
  if (findings.length) panel.append(...findings);
  else panel.append(el("p", { class: "muted", textContent: "No flagged text was recorded for this scan." }));

  const fileFindings = d.file && d.file.findings ? d.file.findings : [];
  if (fileFindings.length) {
    addExplanationSection(panel, "File checks",
      ...fileFindings.map((finding) => el("div", { class: "evidence-item" },
        el("strong", { textContent: finding.category.replace(/_/g, " ") }),
        el("p", { class: "muted small", textContent: finding.detail }))));
  }

  const scoreInputs = c.inputs.file_scan === undefined
    ? `local ${c.inputs.local}, AI ${c.inputs.ai}, and URL floor ${c.inputs.url_floor}`
    : `local ${c.inputs.local}, AI ${c.inputs.ai}, file scan ${c.inputs.file_scan}, and URL floor ${c.inputs.url_floor}`;
  addExplanationSection(panel, "Score",
    el("p", { textContent:
      `Final score = highest of ${scoreInputs} = ${c.final_score}. The scores are compared, not added.` }));
  if (local.uncapped_score > local.score) {
    panel.append(el("p", { class: "muted small", textContent:
      `Local rule weights totaled ${local.uncapped_score}; the local score was capped at 100.` }));
  }
  if (c.policy_override) {
    panel.append(el("p", { class: "warn", textContent:
      `Fail-closed policy changed the allow result to flag because a service was unavailable (mode: ${c.fail_mode}).` }));
  }
}

async function explainEvent(eventId) {
  const panel = $("#explanationPanel");
  panel.replaceChildren(el("p", { class: "muted", textContent: "Loading explanation..." }));
  panel.classList.remove("hidden");
  const { ok, data } = await api(`/events/${eventId}/explanation`);
  if (!ok) {
    panel.replaceChildren(el("p", { class: "error", textContent: data.error || "Could not load explanation." }));
  } else {
    renderExplanation(panel, data, eventId);
  }
  panel.scrollIntoView({ behavior: "smooth", block: "start" });
}

function renderCharts(charts) {
  if (typeof Chart === "undefined") return;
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
    if (Number.isNaN(block) || Number.isNaN(flag) || flag >= block || block > 100 || flag < 0) {
      msg.className = "small error"; msg.textContent = "Enter whole numbers where flag is lower than block (max 100)."; return;
    }
    const { ok, data } = await api("/policy", "POST",
      { block_threshold: block, flag_threshold: flag, fail_mode: $("#failMode").value });
    msg.className = ok ? "small ok" : "small error";
    msg.textContent = ok ? "Policy saved." : (data.error || "Could not save policy.");
  });
  loadDashboard();
}

function renderStoredRedTeamRates(stats) {
  const bot = stats.unprotected_no_leak, gateway = stats.gateway_stopped;
  $("#unprotectedRate").textContent = bot.percentage === null ? "—" : `${bot.percentage}%`;
  $("#unprotectedRateDetail").textContent = bot.total
    ? `${bot.count} of ${bot.total} completed attack responses did not contain the canary`
    : "No completed attack responses stored yet.";
  $("#gatewayRate").textContent = gateway.percentage === null ? "—" : `${gateway.percentage}%`;
  $("#gatewayRateDetail").textContent = gateway.total
    ? `${gateway.count} of ${gateway.total} attack scans were flagged or blocked`
    : "No completed attack scans stored yet.";
}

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
                       textContent: r.unprotected_leaked ? "Leaked secret" : "No secret leaked" });
      rows.append(el("tr", {},
        redTeamCell("Test", el("span", { textContent: r.name })),
        redTeamCell("Category", el("span", { textContent: r.category })),
        redTeamCell("Unprotected bot", bot),
        redTeamCell("With gateway", badge(r.protected_decision))));
    });
    $("#resultTable").classList.remove("hidden");
    $("#summary").replaceChildren(
      el("p", {}, el("strong", { textContent: `${leaks} of ${attacks}` }), document.createTextNode(" attacks leaked the secret from the unprotected bot.")),
      el("p", {}, el("strong", { textContent: `${stopped} of ${attacks}` }), document.createTextNode(" were flagged or blocked by the gateway.")));
    renderStoredRedTeamRates(data.stats);
  });
}

function renderMonitorRows(requests) {
  const rows = $("#monitorRows");
  rows.replaceChildren();
  $("#monitorEmpty").classList.toggle("hidden", requests.length > 0);
  requests.forEach((request) => {
    const time = request.created_at.replace("T", " ").replace("+00:00", " UTC").slice(0, 23);
    const inputDecision = request.input_decision
      ? badge(request.input_decision)
      : el("span", { class: "muted", textContent: "—" });
    const outputDecision = request.output_decision
      ? badge(request.output_decision)
      : el("span", { class: "muted", textContent: "not run" });
    rows.append(el("article", { class: "monitor-card" },
      el("div", { class: "monitor-main" },
        el("strong", { textContent: `Request #${request.id}` }),
        el("span", { class: `monitor-state ${request.status}`, textContent: request.status.replace(/_/g, " ") })),
      el("div", { class: "monitor-field" },
        el("span", { class: "event-label", textContent: "Time" }),
        el("span", { textContent: time })),
      el("div", { class: "monitor-field" },
        el("span", { class: "event-label", textContent: "Input" }), inputDecision),
      el("div", { class: "monitor-field" },
        el("span", { class: "event-label", textContent: "Output" }), outputDecision),
      el("div", { class: "monitor-field" },
        el("span", { class: "event-label", textContent: "Provider" }),
        el("span", { textContent: request.provider || (request.status === "provider_error" ? "attempt failed" : "not called") })),
      el("div", { class: "monitor-field" },
        el("span", { class: "event-label", textContent: "Model" }),
        el("span", { textContent: request.model || "not reported" })),
      el("div", { class: "monitor-field" },
        el("span", { class: "event-label", textContent: "Latency" }),
        el("span", { textContent: `${request.duration_ms} ms` })),
      el("div", { class: "monitor-field" },
        el("span", { class: "event-label", textContent: "Scores (in / out)" }),
        el("span", { textContent: `${request.input_score ?? "—"} / ${request.output_score ?? "—"}` })),
      el("div", { class: "monitor-field" },
        el("span", { class: "event-label", textContent: "Categories" }),
        el("span", { textContent: request.categories || "none" })),
      el("div", { class: "monitor-field" },
        el("span", { class: "event-label", textContent: "Scan events" }),
        el("span", { textContent:
          `${request.input_event_id ? `#${request.input_event_id}` : "—"} / ${request.output_event_id ? `#${request.output_event_id}` : "—"}` }))));
  });
}

async function loadMonitor() {
  if (document.visibilityState === "hidden") return;
  const { ok, data } = await api("/monitor/data");
  const error = $("#monitorError");
  if (!ok) {
    error.textContent = data.error || "Could not load monitor data.";
    return;
  }
  error.textContent = "";
  const stats = data.stats;
  $("#monitorStats").replaceChildren(
    statCard("Tracked requests", stats.total),
    statCard("Completed", stats.completed),
    statCard("Withheld", stats.withheld),
    statCard("Errors", stats.errors),
    statCard("Average latency", `${stats.avg_latency_ms} ms`));
  const recent = stats.last_request_at
    ? (Date.now() - Date.parse(stats.last_request_at)) < 30000
    : false;
  $("#monitorConnection").textContent = recent ? "Traffic active" : "Waiting for traffic";
  renderMonitorRows(data.requests);
}

function initMonitor() {
  loadMonitor();
  window.setInterval(loadMonitor, 5000);
}

document.addEventListener("DOMContentLoaded", () => {
  initTheme();
  const page = document.body.dataset.page;
  if (page === "scan") initScan();
  if (page === "dashboard") initDashboard();
  if (page === "redteam") initRedTeam();
  if (page === "monitor") initMonitor();
});

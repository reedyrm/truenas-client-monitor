"use strict";

const ICONS = { ok: "✓", warn: "!", fail: "✕", off: "–" };
const WORDS = { ok: "OK", warn: "Warning", fail: "Failed", off: "Off" };

async function load() {
  const res = await fetch("/api/diagnostics");
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

function renderCheck(c) {
  const row = el("div", { class: `check ${c.status}`, role: "listitem" },
    el("span", { class: "icon", title: WORDS[c.status], text: ICONS[c.status] || "?" }),
    el("span", { class: "name" }, el("span", { class: "sr-only", text: `${WORDS[c.status]}: ` }), c.name),
    el("span", { class: "detail", text: c.detail }));
  if (c.hint) row.append(el("span", { class: "hint", text: `How to fix: ${c.hint}` }));
  if (c.data && Object.keys(c.data).length) {
    row.append(el("details", {}, el("summary", { text: "Show raw data" }),
      el("pre", { class: "raw", text: JSON.stringify(c.data, null, 2) })));
  }
  return row;
}

function render(report) {
  document.getElementById("host").textContent = [report.hostname, report.version && `version ${report.version}`].filter(Boolean).join(" · ");
  const counts = { ok: 0, warn: 0, fail: 0, off: 0 };
  for (const c of report.checks) counts[c.status] = (counts[c.status] || 0) + 1;
  document.getElementById("summary").textContent =
    `${counts.ok} OK, ${counts.warn} warning${counts.warn === 1 ? "" : "s"}, ${counts.fail} failed` +
    (counts.off ? `, ${counts.off} turned off` : "") + ` · checked ${new Date(report.generated_at * 1000).toLocaleTimeString()}`;
  const checks = document.getElementById("checks");
  checks.setAttribute("role", "list");
  checks.replaceChildren(...report.checks.map(renderCheck));

  dataTable(document.getElementById("settings"),
    [{ label: "Setting", value: (r) => r[0] }, { label: "Value", value: (r) => String(r[1] ?? "—") }],
    Object.entries(report.settings));

  const log = document.getElementById("log");
  if (!report.recent_log.length) {
    log.replaceChildren(el("p", { class: "muted", text: "Nothing logged since the app started." }));
  } else {
    dataTable(log, [
      { label: "Time", value: (r) => Fmt.dateTime(r.at) },
      { label: "Level", value: (r) => r.level },
      { label: "Source", value: (r) => r.source },
      { label: "Message", value: (r) => r.message },
    ], report.recent_log);
  }
}

async function refresh() {
  try {
    render(await load());
  } catch (err) {
    document.getElementById("summary").textContent = `Couldn't run the checks: ${err.message}`;
  }
}

async function copyReport() {
  const status = document.getElementById("copied");
  try {
    const res = await fetch("/api/diagnostics?redact=true");
    if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
    const text = "```json\n" + JSON.stringify(await res.json(), null, 2) + "\n```\n";
    await navigator.clipboard.writeText(text);
    status.textContent = "Copied. Review it before posting.";
  } catch (err) {
    status.textContent = `Couldn't copy (${err.message}). Open /api/diagnostics?redact=true instead.`;
  }
}

function init() {
  const savedTheme = localStorage.getItem("theme");
  if (savedTheme) document.documentElement.dataset.theme = savedTheme;
  document.getElementById("refresh").addEventListener("click", refresh);
  document.getElementById("copy").addEventListener("click", copyReport);
  refresh();
}

init();

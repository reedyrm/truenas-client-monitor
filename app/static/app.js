"use strict";

const SERIES_SLOTS = ["--series-1", "--series-2", "--series-3", "--series-4", "--series-5", "--series-6"];
const REFRESH_MS = 15000;

const ui = {
  direction: "inbound",
  hours: 24,
  sort: { key: "to_peer", dir: "descending" },
  tableView: { ts: false, svc: false, ds: false },
  data: {},
  openPeer: null,
  colors: new ColorKeeper(SERIES_SLOTS),
};

const TEXT = {
  inbound: {
    toPeer: "Pulled from NAS", fromPeer: "Sent to NAS", peers: "Active clients", peersTitle: "Clients",
    tsTitle: "Traffic by client", who: "Client", network: "Maker or network",
  },
  outbound: {
    toPeer: "Uploaded by NAS", fromPeer: "Downloaded by NAS", peers: "Remote hosts", peersTitle: "Remote hosts the NAS talked to",
    tsTitle: "Traffic by remote host", who: "Remote host", network: "Company and country",
  },
};

const KIND_LABEL = { smb: "SMB", nfs: "NFS", iscsi: "iSCSI" };

async function api(path, options) {
  const res = await fetch(path, options);
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

function query(extra = {}) {
  const params = new URLSearchParams({ hours: ui.hours, direction: ui.direction, ...extra });
  return params.toString();
}

function peerName(p) {
  return p.alias || p.hostname || p.ip;
}

function networkText(p) {
  const parts = [];
  if (p.org) parts.push(p.org);
  else if (p.vendor) parts.push(p.vendor);
  if (p.country_name) parts.push(p.country_name);
  return parts.join(" · ");
}

function internetText(p) {
  const where = [p.country_name, p.org].filter(Boolean).join(" · ");
  return where ? `the internet (${where})` : "the internet";
}

function clientLabel(c) {
  return c.label || c.ip;
}

async function refresh() {
  try {
    const inbound = ui.direction === "inbound";
    const [status, summary, peers, services, ts, datasets, exposure] = await Promise.all([
      api("/api/status"),
      api(`/api/summary?${query()}`),
      api(`/api/peers?${query()}`),
      api(`/api/services?${query()}`),
      api(`/api/timeseries?${query()}`),
      inbound ? api(`/api/datasets?hours=${ui.hours}`) : Promise.resolve([]),
      inbound ? api(`/api/exposure?hours=${ui.hours}`) : Promise.resolve({ internet_clients: 0, services: [] }),
    ]);
    ui.data = { status, summary, peers, services, ts, datasets, exposure };
    render();
    document.getElementById("updated").textContent = `Updated ${new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })}`;
    const typing = document.activeElement && document.activeElement.tagName === "INPUT";
    if (ui.openPeer && !typing) renderDrawer(ui.openPeer, false);
  } catch (err) {
    document.getElementById("updated").textContent = `Update failed: ${err.message}`;
  }
}

function render() {
  renderStatus();
  renderBanners();
  renderTiles();
  renderTimeseries();
  renderServices();
  renderExposure();
  renderDatasets();
  renderPeers();
}

function renderStatus() {
  const s = ui.data.status;
  document.getElementById("host").textContent = s.hostname || "";
  document.getElementById("version").textContent = s.version ? `Version ${s.version}` : "";
  const pills = [];
  if (s.demo) {
    pills.push(pill("warn", "!", "Demo data"));
  } else {
    const fresh = s.last_poll && Date.now() / 1000 - s.last_poll < 120;
    const modeText = s.collector === "conntrack" ? "Full coverage (conntrack)" : s.collector === "ss" ? "TCP only (ss)" : "Starting";
    pills.push(pill(s.collector_error ? "bad" : fresh ? (s.collector === "conntrack" ? "good" : "warn") : "warn",
      s.collector_error ? "✕" : fresh ? "✓" : "!", s.collector_error ? "Collector error" : modeText));
    const api = { connected: ["good", "✓", "TrueNAS API connected"], error: ["bad", "✕", "TrueNAS API error"],
      connecting: ["warn", "!", "TrueNAS API connecting"], "not configured": ["warn", "!", "No API key"] }[s.api_status]
      || ["warn", "!", s.api_status];
    pills.push(pill(...api));
  }
  document.getElementById("status").replaceChildren(...pills);
}

function pill(kind, icon, label) {
  return el("span", { class: `pill ${kind}` }, el("span", { class: "icon", "aria-hidden": "true", text: icon }), label);
}

function renderBanners() {
  const s = ui.data.status;
  const banners = [];
  if (s.demo) {
    banners.push(banner("demo", "You're looking at demo data",
      "Every number on this page is simulated. Set DEMO=false (the default) to monitor your TrueNAS."));
  }
  if (!s.demo && s.collector === "ss") {
    banners.push(banner("", "Only TCP traffic to the NAS itself is being counted",
      [ "App traffic and UDP are missing because connection accounting is off. In TrueNAS go to System → Advanced Settings → Sysctl, add ",
        el("code", { text: "net.netfilter.nf_conntrack_acct" }), " with value ", el("code", { text: "1" }), ", and this switches to full coverage automatically." ]));
  }
  if (!s.demo && s.api_status === "not configured") {
    banners.push(banner("", "Share, user and app names are off",
      "Add a TrueNAS API key (TRUENAS_API_KEY) so traffic is labelled with SMB shares, NFS exports, iSCSI targets and installed apps."));
  } else if (!s.demo && s.api_status === "error") {
    banners.push(banner("", "Can't reach the TrueNAS API", [s.api_error || "", " ", diagLink()]));
  }
  if (!s.demo && s.collector_error) {
    banners.push(banner("", "The traffic collector hit an error", [s.collector_error, " ", diagLink()]));
  }
  document.getElementById("banners").replaceChildren(...banners);
}

function diagLink() {
  return el("a", { href: "/diagnostics", text: "Open Diagnostics" });
}

function banner(kind, title, body) {
  return el("div", { class: `banner ${kind}`, role: "note" }, el("div", {}, el("strong", { text: title }), el("span", {}, body)));
}

function rangeLabel() {
  return { 1: "last hour", 24: "last 24 hours", 168: "last 7 days", 720: "last 30 days" }[ui.hours];
}

function renderTiles() {
  const t = TEXT[ui.direction];
  const s = ui.data.summary;
  const tile = (label, value, note) => el("div", { class: "tile" },
    el("div", { class: "label", text: label }), el("div", { class: "value", text: value, title: value }), el("div", { class: "note", text: note }));
  document.getElementById("tiles").replaceChildren(
    tile(t.toPeer, Fmt.bytes(s.to_peer), rangeLabel()),
    tile(t.fromPeer, Fmt.bytes(s.from_peer), rangeLabel()),
    tile(t.peers, String(s.peers), rangeLabel()),
    tile("Busiest purpose", s.top_service ? s.top_service.service : "—",
      s.top_service ? `${Fmt.bytes(s.top_service.total)} total` : "nothing yet"),
  );
}

function renderTimeseries() {
  const t = TEXT[ui.direction];
  const ts = ui.data.ts;
  document.getElementById("ts-title").textContent = t.tsTitle;
  const colors = ui.colors.assign(ts.series.filter((s) => s.key !== "__other__").map((s) => s.key));
  const series = ts.series.map((s) => ({
    ...s, color: cssVar(s.key === "__other__" ? "--series-other" : colors[s.key]),
  }));
  const legend = document.getElementById("ts-legend");
  const chart = document.getElementById("ts-chart");
  const visible = series.filter((s) => s.values.some((v) => v > 0));
  legend.replaceChildren(...(visible.length > 1 ? visible.map((s) =>
    el("span", {}, el("span", { class: "key", style: { background: s.color } }), s.label)) : []));
  if (ui.tableView.ts) {
    legend.replaceChildren();
    const rows = ts.buckets.map((b, i) => ({ b, i })).filter(({ i }) => series.some((s) => s.values[i] > 0)).reverse();
    return dataTable(chart, [
      { label: "Time", value: (r) => Fmt.dateTime(r.b) },
      ...series.map((s) => ({ label: s.label, num: true, value: (r) => Fmt.rate(s.values[r.i]) })),
    ], rows);
  }
  lineChart(chart, { buckets: ts.buckets, series }, {
    spanHours: ui.hours,
    ariaLabel: `${t.tsTitle}, ${rangeLabel()}. Use left and right arrow keys to read values.`,
  });
}

function renderServices() {
  const t = TEXT[ui.direction];
  const rows = ui.data.services.map((s) => ({
    label: s.service,
    value: s.to_peer + s.from_peer,
    breakdown: [[t.toPeer, Fmt.bytes(s.to_peer)], [t.fromPeer, Fmt.bytes(s.from_peer)]],
    to_peer: s.to_peer, from_peer: s.from_peer,
  }));
  const chart = document.getElementById("svc-chart");
  if (ui.tableView.svc) {
    return dataTable(chart, [
      { label: "Purpose", value: (r) => r.label },
      { label: t.toPeer, num: true, value: (r) => Fmt.bytes(r.to_peer) },
      { label: t.fromPeer, num: true, value: (r) => Fmt.bytes(r.from_peer) },
    ], rows);
  }
  barChart(chart, rows, { ariaLabel: "Data per purpose" });
}

function renderExposure() {
  const card = document.getElementById("exposure-card");
  const x = ui.data.exposure;
  card.hidden = ui.direction !== "inbound" || !x.internet_clients;
  if (card.hidden) return;
  const n = x.internet_clients;
  document.getElementById("exposure-sub").textContent =
    `${n} client${n === 1 ? "" : "s"} connected from the internet in the ${rangeLabel()}. ` +
    "That's expected for services you forward through your router, such as Plex. Anything else is worth checking.";
  const from = (s) => [s.countries.slice(0, 3).join(", "), s.companies.slice(0, 2).join(", ")].filter(Boolean).join(" · ") || "—";
  dataTable(document.getElementById("exposure-table"), [
    { label: "Service", value: (s) => s.service },
    { label: "Port", num: true, value: (s) => `${s.proto.toUpperCase()} ${s.port}` },
    { label: "Clients", num: true, value: (s) => String(s.clients) },
    { label: "Data", num: true, value: (s) => Fmt.bytes(s.to_peer + s.from_peer) },
    { label: "From", value: from },
    { label: "Last seen", num: true, value: (s) => Fmt.ago(s.last_seen) },
  ], x.services);
}

function renderDatasets() {
  const card = document.getElementById("datasets-card");
  card.hidden = ui.direction !== "inbound";
  if (card.hidden) return;
  const chart = document.getElementById("ds-chart");
  const rows = ui.data.datasets.map((d) => {
    const breakdown = [["Read", Fmt.bytes(d.nread)], ["Written", Fmt.bytes(d.nwritten)]];
    for (const c of d.clients) breakdown.push([`≈ ${clientLabel(c)}`, Fmt.bytes(c.nread + c.nwritten)]);
    const un = d.unattributed.nread + d.unattributed.nwritten;
    if (un > 0) breakdown.push(["Apps, local jobs or unknown", Fmt.bytes(un)]);
    return { label: d.dataset, value: d.nread + d.nwritten, breakdown, d };
  });
  const empty = ui.data.status.demo || ui.data.status.zfs_available !== false
    ? "No dataset activity recorded in this range yet."
    : "ZFS dataset counters aren't visible to the app. See Diagnostics.";
  if (ui.tableView.ds) {
    if (!rows.length) return emptyState(chart, empty);
    return dataTable(chart, [
      { label: "Dataset", value: (r) => r.label },
      { label: "Read", num: true, value: (r) => Fmt.bytes(r.d.nread) },
      { label: "Written", num: true, value: (r) => Fmt.bytes(r.d.nwritten) },
      { label: "Main clients (estimated)", value: (r) => r.d.clients.map(clientLabel).join(", ") || "—" },
    ], rows);
  }
  barChart(chart, rows, { ariaLabel: "Data per dataset", restNoun: "Datasets", emptyText: empty, color: cssVar("--series-3") });
}

function purposeChips(p) {
  const chips = [];
  for (const c of p.context.slice(0, 4)) {
    const text = `${KIND_LABEL[c.kind] || c.kind}: ${c.detail}${c.user ? ` · ${c.user}` : ""}`;
    chips.push(el("span", { class: "chip ctx", title: text, text }));
  }
  for (const s of p.services.slice(0, 3)) chips.push(el("span", { class: "chip", text: s.service }));
  if (p.services.length > 3) chips.push(el("span", { class: "chip muted", text: `+${p.services.length - 3} more` }));
  return el("div", { class: "chips" }, chips);
}

function renderPeers() {
  const t = TEXT[ui.direction];
  document.getElementById("peers-title").textContent = t.peersTitle;
  const columns = [
    { key: "name", label: t.who },
    { key: "to_peer", label: t.toPeer, num: true },
    { key: "from_peer", label: t.fromPeer, num: true },
    { key: "network", label: t.network },
    { key: "purpose", label: "Purpose", sortable: false },
    { key: "last_seen", label: "Last seen", num: true },
  ];
  document.getElementById("peers-head").replaceChildren(...columns.map((c) => {
    const sorted = ui.sort.key === c.key;
    const th = el("th", { scope: "col", class: c.num ? "num" : null, "aria-sort": sorted ? ui.sort.dir : null });
    if (c.sortable === false) th.textContent = c.label;
    else th.append(el("button", { type: "button", text: c.label, onclick: () => {
      ui.sort = { key: c.key, dir: sorted && ui.sort.dir === "descending" ? "ascending" : "descending" };
      renderPeers();
    } }));
    return th;
  }));

  const sign = ui.sort.dir === "ascending" ? 1 : -1;
  const value = (p) => (ui.sort.key === "name" ? peerName(p).toLowerCase()
    : ui.sort.key === "network" ? networkText(p).toLowerCase() : p[ui.sort.key] || 0);
  const peers = [...ui.data.peers].sort((a, b) => (value(a) > value(b) ? sign : value(a) < value(b) ? -sign : 0));
  const body = document.querySelector("#peers tbody");
  if (!peers.length) {
    body.replaceChildren(el("tr", {}, el("td", { colspan: columns.length, class: "empty", text: "No traffic recorded in this range yet." })));
    return;
  }
  body.replaceChildren(...peers.map((p) => {
    const open = () => openDrawer(p.ip);
    return el("tr", { tabindex: 0, onclick: open, onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } } },
      el("td", { class: "who" }, el("div", { class: "name" }, peerName(p),
          p.internet ? el("span", { class: "chip internet", title: "Connects from the internet", text: "Internet" }) : null),
        el("div", { class: "ip", text: [p.ip, p.mac].filter(Boolean).join(" · ") })),
      el("td", { class: "num", text: Fmt.bytes(p.to_peer) }),
      el("td", { class: "num", text: Fmt.bytes(p.from_peer) }),
      el("td", { class: "network", text: networkText(p) || "—" }),
      el("td", {}, purposeChips(p)),
      el("td", { class: "num muted", text: Fmt.ago(p.last_seen) }),
    );
  }));
}

function openDrawer(ip) {
  ui.openPeer = ip;
  history.replaceState(null, "", `#peer=${encodeURIComponent(ip)}`);
  renderDrawer(ip, true);
}

function closeDrawer() {
  const drawer = document.getElementById("drawer");
  drawer.hidden = true;
  ui.openPeer = null;
  if (location.hash) history.replaceState(null, "", location.pathname + location.search);
}

async function renderDrawer(ip, focus) {
  const drawer = document.getElementById("drawer");
  const t = TEXT[ui.direction];
  const p = ui.data.peers.find((x) => x.ip === ip) || { ip, to_peer: 0, from_peer: 0, services: [], context: [] };
  let ts, services, datasets;
  try {
    [ts, services, datasets] = await Promise.all([
      api(`/api/timeseries?${query({ peer: ip })}`),
      api(`/api/services?${query({ peer: ip })}`),
      ui.direction === "inbound" ? api(`/api/datasets?hours=${ui.hours}&peer=${encodeURIComponent(ip)}`) : Promise.resolve(null),
    ]);
  } catch (err) {
    drawer.replaceChildren(el("p", { text: `Couldn't load details: ${err.message}` }));
    drawer.hidden = false;
    return;
  }
  if (ui.openPeer !== ip) return;

  const input = el("input", { type: "text", value: p.alias || "", maxlength: 80, placeholder: p.hostname || "e.g. Living room TV", "aria-label": "Device name" });
  const save = async (e) => {
    e.preventDefault();
    await api(`/api/peers/${encodeURIComponent(ip)}/alias`, {
      method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ alias: input.value }),
    });
    refresh();
  };
  const chart = el("div", { class: "chart" });
  const svcChart = el("div", { class: "chart" });
  const colorTo = cssVar("--series-1");
  const colorFrom = cssVar("--series-2");
  const legend = el("div", { class: "legend" },
    el("span", {}, el("span", { class: "key", style: { background: colorTo } }), t.toPeer),
    el("span", {}, el("span", { class: "key", style: { background: colorFrom } }), t.fromPeer));

  const fact = (label, value) => (value ? [el("dt", { text: label }), el("dd", { text: value })] : []);
  const facts = el("dl", { class: "facts" },
    fact("IP address", p.ip),
    fact("MAC address", p.mac || "unknown (not on the local network or not seen yet)"),
    fact("Maker", p.mac ? (p.vendor || "not in the IEEE registry") : null),
    fact("Company", p.org ? `${p.org}${p.asn ? ` (AS${p.asn})` : ""}` : null),
    fact("Country", p.country_name ? `${p.country_name} (${p.country})` : null),
    fact("Connects from", ui.direction !== "inbound" ? null : p.internet ? internetText(p) : "your network"),
    fact("Reverse DNS", p.hostname || (ui.data.status.reverse_dns === false ? "off (REVERSE_DNS=false)" : "none")),
    fact("Last seen", p.last_seen ? Fmt.dateTime(p.last_seen) : "—"));
  const dsChart = el("div", { class: "chart" });

  const contextList = p.context.length
    ? el("table", {}, el("thead", {}, el("tr", {}, el("th", { text: "Type" }), el("th", { text: "Share / target" }), el("th", { text: "User" }), el("th", { class: "num", text: "Last seen" }))),
      el("tbody", {}, p.context.map((c) => el("tr", { style: { cursor: "default" } },
        el("td", { text: KIND_LABEL[c.kind] || c.kind }), el("td", { text: c.detail }), el("td", { text: c.user || "—" }),
        el("td", { class: "num muted", text: Fmt.ago(c.last_seen) })))))
    : el("p", { class: "muted", text: ui.data.status.api_status === "connected"
      ? "No SMB, NFS or iSCSI sessions seen for this device in this range."
      : "Connect the TrueNAS API to see which shares and users this device uses." });

  drawer.replaceChildren(
    el("div", { class: "drawer-head" },
      el("div", {}, el("h2", { id: "drawer-title", text: peerName(p) }), el("div", { class: "muted", text: rangeLabel() })),
      el("button", { type: "button", class: "ghost", onclick: closeDrawer, text: "Close" })),
    el("form", { class: "alias-form", onsubmit: save }, input, el("button", { type: "submit", class: "ghost", text: "Rename" })),
    el("div", { class: "tiles" },
      el("div", { class: "tile" }, el("div", { class: "label", text: t.toPeer }), el("div", { class: "value", text: Fmt.bytes(p.to_peer) })),
      el("div", { class: "tile" }, el("div", { class: "label", text: t.fromPeer }), el("div", { class: "value", text: Fmt.bytes(p.from_peer) }))),
    el("section", {}, el("h3", { text: "Over time" }), legend, chart),
    el("section", {}, el("h3", { text: "What it's used for" }), svcChart),
    el("section", {}, el("h3", { text: "Shares and sessions" }), contextList),
    datasets ? el("section", {}, el("h3", { text: "Datasets it read and wrote (estimated)" }), dsChart) : null,
    el("section", {}, el("h3", { text: "Device" }), facts),
  );
  drawer.hidden = false;
  if (focus) drawer.querySelector("button").focus();

  const labels = { to_peer: t.toPeer, from_peer: t.fromPeer };
  const colors = { to_peer: colorTo, from_peer: colorFrom };
  lineChart(chart, { buckets: ts.buckets, series: ts.series.map((s) => ({ ...s, label: labels[s.key], color: colors[s.key] })) },
    { height: 200, spanHours: ui.hours, ariaLabel: `Traffic for ${peerName(p)}` });
  barChart(svcChart, services.map((s) => ({
    label: s.service, value: s.to_peer + s.from_peer,
    breakdown: [[t.toPeer, Fmt.bytes(s.to_peer)], [t.fromPeer, Fmt.bytes(s.from_peer)]],
  })), { maxRows: 6 });
  if (datasets) {
    barChart(dsChart, datasets.map((d) => ({
      label: d.dataset, value: d.nread + d.nwritten,
      breakdown: [["Read", Fmt.bytes(d.nread)], ["Written", Fmt.bytes(d.nwritten)]],
    })), { maxRows: 6, restNoun: "Datasets", color: cssVar("--series-3"),
      emptyText: "No dataset activity linked to this device. It's linked through its SMB or NFS sessions." });
  }
}

function bindSegment(id, apply) {
  const group = document.getElementById(id);
  group.addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-value]");
    if (!btn) return;
    group.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === btn)));
    apply(btn.dataset.value);
    refresh();
  });
}

function init() {
  const savedTheme = localStorage.getItem("theme");
  if (savedTheme) document.documentElement.dataset.theme = savedTheme;
  document.getElementById("theme").addEventListener("click", () => {
    const dark = document.documentElement.dataset.theme
      ? document.documentElement.dataset.theme === "dark"
      : matchMedia("(prefers-color-scheme: dark)").matches;
    document.documentElement.dataset.theme = dark ? "light" : "dark";
    localStorage.setItem("theme", document.documentElement.dataset.theme);
    if (ui.data.status) render();
    if (ui.openPeer) renderDrawer(ui.openPeer, false);
  });
  bindSegment("direction", (v) => { ui.direction = v; ui.sort = { key: "to_peer", dir: "descending" }; closeDrawer(); });
  bindSegment("range", (v) => { ui.hours = Number(v); });
  document.querySelectorAll("[data-table-toggle]").forEach((btn) => btn.addEventListener("click", () => {
    const key = btn.dataset.tableToggle;
    ui.tableView[key] = !ui.tableView[key];
    btn.textContent = ui.tableView[key] ? "Chart" : "Table";
    if (key === "ts") renderTimeseries(); else if (key === "ds") renderDatasets(); else renderServices();
  }));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && ui.openPeer) closeDrawer(); });
  let resizeTimer;
  window.addEventListener("resize", () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(() => ui.data.status && render(), 150); });
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => ui.data.status && render());
  const linked = location.hash.match(/^#peer=(.+)$/);
  if (linked) ui.openPeer = decodeURIComponent(linked[1]);
  refresh();
  setInterval(() => { if (!document.hidden) refresh(); }, REFRESH_MS);
}

init();

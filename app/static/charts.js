"use strict";

const SVG_NS = "http://www.w3.org/2000/svg";

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  setAttrs(node, attrs);
  appendAll(node, children);
  return node;
}

function svg(tag, attrs, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  setAttrs(node, attrs);
  appendAll(node, children);
  return node;
}

function setAttrs(node, attrs) {
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "text") node.textContent = v;
    else if (k === "style" && typeof v === "object") Object.assign(node.style, v);
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
}

function appendAll(node, children) {
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
}

function cssVar(name) {
  return getComputedStyle(document.body).getPropertyValue(name).trim();
}

const Fmt = {
  bytes(n) {
    const units = ["B", "kB", "MB", "GB", "TB", "PB"];
    let v = Math.max(0, Number(n) || 0);
    let i = 0;
    while (v >= 1000 && i < units.length - 1) { v /= 1000; i++; }
    const digits = i === 0 || v >= 100 ? 0 : 1;
    return `${v.toFixed(digits)} ${units[i]}`;
  },
  rate(n) { return `${Fmt.bytes(n)}/s`; },
  time(ts, spanHours) {
    const d = new Date(ts * 1000);
    if (spanHours <= 24) return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    return d.toLocaleDateString([], { month: "short", day: "numeric" });
  },
  dateTime(ts) {
    return new Date(ts * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  },
  ago(ts) {
    if (!ts) return "never";
    const s = Math.max(0, Date.now() / 1000 - ts);
    if (s < 90) return "just now";
    if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    return `${Math.round(s / 86400)} d ago`;
  },
};

function niceStep(raw) {
  const exp = Math.pow(10, Math.floor(Math.log10(raw)));
  const f = raw / exp;
  const nf = f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10;
  return nf * exp;
}

function niceTicks(max, count = 4) {
  if (!(max > 0)) return [0, 1];
  const step = niceStep(max / count);
  const ticks = [];
  for (let v = 0; v < max + step * 0.999; v += step) ticks.push(v);
  return ticks;
}

class ColorKeeper {
  constructor(slots) { this.slots = slots; this.assigned = new Map(); }
  assign(keys) {
    const inUse = new Set();
    const result = {};
    for (const key of keys) {
      const slot = this.assigned.get(key);
      if (slot !== undefined && !inUse.has(slot)) { result[key] = slot; inUse.add(slot); }
    }
    for (const key of keys) {
      if (result[key] !== undefined) continue;
      const free = this.slots.find((s) => !inUse.has(s));
      result[key] = free;
      inUse.add(free);
      this.assigned.set(key, free);
    }
    return result;
  }
}

function makeTooltip(container) {
  let tip = container.querySelector(".tooltip");
  if (!tip) {
    tip = el("div", { class: "tooltip", role: "status", hidden: "" });
    container.append(tip);
  }
  return {
    show(title, rows, x, y) {
      tip.replaceChildren(
        el("div", { class: "t-title", text: title }),
        ...rows.map((r) => el("div", { class: "t-row" },
          el("span", { class: "name" }, r.color ? el("span", { class: r.mark || "key", style: { background: r.color } }) : null, r.name),
          el("span", { class: "val", text: r.value }))),
      );
      tip.hidden = false;
      const cw = container.clientWidth;
      const tw = tip.offsetWidth;
      const left = x + 14 + tw > cw ? Math.max(0, x - tw - 14) : x + 14;
      tip.style.left = `${left}px`;
      tip.style.top = `${Math.max(0, y - 10)}px`;
    },
    hide() { tip.hidden = true; },
  };
}

function emptyState(container, message) {
  container.replaceChildren(el("div", { class: "empty", text: message }));
}

function lineChart(container, data, opts = {}) {
  const series = (data.series || []).filter((s) => s.values.some((v) => v > 0));
  if (!series.length) return emptyState(container, opts.emptyText || "No traffic recorded in this range yet.");

  const n = data.buckets.length;
  const width = Math.max(320, container.clientWidth || 600);
  const height = opts.height || 260;
  const m = { top: 10, right: 16, bottom: 26, left: 72 };
  const innerW = width - m.left - m.right;
  const innerH = height - m.top - m.bottom;
  const format = opts.format || Fmt.rate;

  const ticks = niceTicks(Math.max(...series.flatMap((s) => s.values)));
  const yMax = ticks[ticks.length - 1];
  const x = (i) => m.left + (n <= 1 ? innerW / 2 : (i * innerW) / (n - 1));
  const y = (v) => m.top + innerH - (v / yMax) * innerH;
  const surface = cssVar("--surface-1");

  const root = svg("svg", {
    viewBox: `0 0 ${width} ${height}`, height, tabindex: 0, role: "img",
    "aria-label": opts.ariaLabel || "Line chart. Use left and right arrow keys to read values.",
  });

  for (const t of ticks) {
    root.append(svg("line", {
      x1: m.left, x2: width - m.right, y1: y(t), y2: y(t),
      stroke: t === 0 ? cssVar("--axis") : cssVar("--grid"), "stroke-width": 1, "shape-rendering": "crispEdges",
    }));
    root.append(svg("text", {
      x: m.left - 8, y: y(t), "text-anchor": "end", "dominant-baseline": "middle",
      fill: cssVar("--text-secondary"), "font-size": 11, style: { fontVariantNumeric: "tabular-nums" }, text: format(t),
    }));
  }

  const labelCount = Math.min(n, Math.max(2, Math.floor(innerW / 110)));
  for (let k = 0; k < labelCount; k++) {
    const i = Math.round((k * (n - 1)) / Math.max(1, labelCount - 1));
    root.append(svg("text", {
      x: x(i), y: height - 6, "text-anchor": k === 0 ? "start" : k === labelCount - 1 ? "end" : "middle",
      fill: cssVar("--text-secondary"), "font-size": 11, text: Fmt.time(data.buckets[i], opts.spanHours || 24),
    }));
  }

  for (const s of series) {
    const d = s.values.map((v, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join("");
    root.append(svg("path", { d, fill: "none", stroke: s.color, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }));
    root.append(svg("circle", { cx: x(n - 1), cy: y(s.values[n - 1]), r: 4, fill: s.color, stroke: surface, "stroke-width": 2 }));
  }

  const cross = svg("line", { y1: m.top, y2: m.top + innerH, stroke: cssVar("--axis"), "stroke-width": 1, visibility: "hidden" });
  const dots = series.map((s) => svg("circle", { r: 4.5, fill: s.color, stroke: surface, "stroke-width": 2, visibility: "hidden" }));
  root.append(cross, ...dots);

  const tooltip = makeTooltip(container);
  let current = -1;
  const show = (i) => {
    current = Math.max(0, Math.min(n - 1, i));
    const cx = x(current);
    cross.setAttribute("x1", cx);
    cross.setAttribute("x2", cx);
    cross.setAttribute("visibility", "visible");
    series.forEach((s, k) => {
      dots[k].setAttribute("cx", cx);
      dots[k].setAttribute("cy", y(s.values[current]));
      dots[k].setAttribute("visibility", "visible");
    });
    const rows = series
      .map((s) => ({ name: s.label, color: s.color, raw: s.values[current] }))
      .sort((a, b) => b.raw - a.raw)
      .map((r) => ({ ...r, value: format(r.raw) }));
    const scale = container.clientWidth / width;
    tooltip.show(Fmt.dateTime(data.buckets[current]), rows, cx * scale, m.top);
  };
  const hide = () => {
    cross.setAttribute("visibility", "hidden");
    dots.forEach((d) => d.setAttribute("visibility", "hidden"));
    tooltip.hide();
  };

  const hit = svg("rect", { x: m.left, y: 0, width: innerW, height, fill: "transparent" });
  hit.addEventListener("pointermove", (e) => {
    const rect = root.getBoundingClientRect();
    const px = ((e.clientX - rect.left) / rect.width) * width;
    show(Math.round(((px - m.left) / innerW) * (n - 1)));
  });
  hit.addEventListener("pointerleave", hide);
  root.append(hit);
  root.addEventListener("keydown", (e) => {
    if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
      e.preventDefault();
      show((current < 0 ? n - 1 : current) + (e.key === "ArrowLeft" ? -1 : 1));
    } else if (e.key === "Escape") hide();
  });
  root.addEventListener("blur", hide);

  container.replaceChildren(root, ...container.querySelectorAll(".tooltip"));
}

function barChart(container, rows, opts = {}) {
  const maxRows = opts.maxRows || 8;
  let data = rows.filter((r) => r.value > 0);
  if (!data.length) return emptyState(container, opts.emptyText || "No traffic recorded in this range yet.");
  if (data.length > maxRows) {
    const rest = data.slice(maxRows - 1);
    data = data.slice(0, maxRows - 1);
    data.push({
      label: "Everything else",
      value: rest.reduce((a, r) => a + r.value, 0),
      breakdown: [[opts.restNoun || "Services", `${rest.length}`]],
    });
  }

  const format = opts.format || Fmt.bytes;
  const width = Math.max(300, container.clientWidth || 400);
  const rowH = 32;
  const bar = 16;
  const labelW = Math.min(180, Math.round(width * 0.4));
  const valueW = 72;
  const innerW = width - labelW - valueW - 8;
  const height = data.length * rowH + 4;
  const max = Math.max(...data.map((r) => r.value));
  const color = opts.color || cssVar("--series-1");

  const root = svg("svg", { viewBox: `0 0 ${width} ${height}`, height, role: "img", "aria-label": opts.ariaLabel || "Bar chart" });
  const tooltip = makeTooltip(container);

  data.forEach((r, i) => {
    const top = i * rowH;
    const cy = top + rowH / 2;
    const w = Math.max(2, (r.value / max) * innerW);
    const x0 = labelW;
    const rad = Math.min(4, w / 2);
    const y0 = cy - bar / 2;
    const d = `M${x0},${y0}H${x0 + w - rad}Q${x0 + w},${y0} ${x0 + w},${y0 + rad}V${y0 + bar - rad}Q${x0 + w},${y0 + bar} ${x0 + w - rad},${y0 + bar}H${x0}Z`;
    const label = r.label.length > 26 ? `${r.label.slice(0, 25)}…` : r.label;
    const g = svg("g", { tabindex: 0, role: "listitem", "aria-label": `${r.label}: ${format(r.value)}` },
      svg("text", { x: labelW - 10, y: cy, "text-anchor": "end", "dominant-baseline": "middle", fill: cssVar("--text-primary"), "font-size": 12, text: label }),
      svg("path", { d, fill: color }),
      svg("text", { x: x0 + w + 6, y: cy, "dominant-baseline": "middle", fill: cssVar("--text-secondary"), "font-size": 12, style: { fontVariantNumeric: "tabular-nums" }, text: format(r.value) }),
      svg("rect", { x: 0, y: top, width, height: rowH, fill: "transparent" }),
    );
    const show = () => {
      const scale = container.clientWidth / width;
      const lines = [{ name: "Total", value: format(r.value), color, mark: "swatch" }];
      for (const [name, value] of r.breakdown || []) lines.push({ name, value });
      tooltip.show(r.label, lines, (x0 + w) * scale, top);
    };
    g.addEventListener("pointerenter", show);
    g.addEventListener("pointerleave", tooltip.hide);
    g.addEventListener("focus", show);
    g.addEventListener("blur", tooltip.hide);
    root.append(g);
  });

  container.replaceChildren(root, ...container.querySelectorAll(".tooltip"));
}

function dataTable(container, columns, rows) {
  const table = el("table", {},
    el("thead", {}, el("tr", {}, columns.map((c) => el("th", { class: c.num ? "num" : null, scope: "col", text: c.label })))),
    el("tbody", {}, rows.map((r) => el("tr", { style: { cursor: "default" } },
      columns.map((c) => el("td", { class: c.num ? "num" : null, text: c.value(r) }))))),
  );
  container.replaceChildren(el("div", { class: "table-wrap" }, table));
}

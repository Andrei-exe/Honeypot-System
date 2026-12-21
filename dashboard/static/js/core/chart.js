/**
 * core/chart.js — tiny, dependency-free chart toolkit for the dashboard.
 *
 * Every widget is DPR-aware, redraws on resize (ResizeObserver, rAF-throttled),
 * only repaints when its data actually changed (shallow compare), honours
 * prefers-reduced-motion, and never puts caller text into innerHTML except
 * where the API says "html" (then the CALLER must build it with escapeHtml).
 * Labels passed as plain strings are always escaped / set as textContent here.
 *
 * Colours follow the mockup: grayscale + one accent (#ff4d1f).
 * The matching CSS lives in static/css/components.css (".lc", ".tip", ".scrub",
 * ".bars/.bar", ".heat", ".sankey", "canvas.spark").
 *
 * ---------------------------------------------------------------------------
 * EXPORTS
 * ---------------------------------------------------------------------------
 * COLORS                         palette constants for canvas code
 * fmt(n)                         1234.4 -> "1,234"
 * reducedMotion()                true when the user prefers reduced motion
 * shallowEqual(a, b)             compares arrays / plain objects one level deep (arrays nested 1 more level)
 *
 * setupCanvas(canvas, [w, h]) -> { ctx, w, h, dpr }
 *     Sizes the backing store to CSS size x devicePixelRatio (only reallocates
 *     when the size changed), resets the transform and clears. w/h default to
 *     the canvas' CSS box. Returns w = 0 when the canvas is hidden.
 *       const { ctx, w, h } = setupCanvas(cv); ctx.fillRect(0, 0, w, h);
 *
 * observeResize(el, cb) -> unsubscribe()
 *     ResizeObserver, coalesced into one rAF; cb({ width, height }) runs only
 *     when the size really changed (and not for 0x0).
 *       const off = observeResize(box, () => draw()); ... off();
 *
 * monotonePath(ctx, pts, { move = true } = {})
 *     Adds a monotone cubic (Fritsch–Carlson) through every [x, y] point to the
 *     current path: no overshoot, so zero stays on the baseline. Works for 0/1/2 points.
 *       ctx.beginPath(); monotonePath(ctx, pts); ctx.stroke();
 *
 * animate(duration, onFrame, { easing = easeOutCubic } = {}) -> cancel()
 *     Calls onFrame(easedProgress 0..1, rawProgress) every frame. With reduced
 *     motion (or duration <= 0) it calls onFrame(1, 1) once, synchronously.
 *       const stop = animate(600, (p) => { el.style.opacity = p; });
 *
 * createTooltip(container) -> { el, show(x, y, html, { below }), hide(), destroy() }
 *     Blurred tooltip positioned at (x, y) in container coordinates, above the
 *     point (or below when there is no room / below: true), clamped inside the
 *     container. `html` is inserted as HTML: build it with escapeHtml().
 *       const tip = createTooltip(card);
 *       tip.show(120, 40, `<div class="t">${escapeHtml(label)}</div>`);
 *
 * bindScrub(el, { count, padL = 0, padR = 0, onIndex, onLeave, sticky = false }) -> unbind()
 *     Mouse hover and touch drag over el -> nearest index. count/padL/padR may
 *     be numbers or getter functions. Sets touch-action: pan-y so vertical page
 *     scrolling still works on phones. After a touch, onLeave fires 1.6 s later
 *     unless sticky.
 *       bindScrub(box, { count: () => n, padL: 34, onIndex: (i) => hover(i), onLeave: () => hover(-1) });
 *
 * lineChart(container, opts) -> { update(data), setHover(i), redraw(), destroy(), el }
 *     Multi-series monotone line chart: dotted grid with y labels, area fill
 *     under the first series, glow, reveal animation on the FIRST non-empty draw,
 *     smooth morph on later updates of equal length, crosshair + glowing dots +
 *     tooltip on hover / touch drag, optional scrubber pills row.
 *     data: { labels: string[], series: { [key]: number[] } }
 *     opts:
 *       series: [{ key, label, color, fill?, glow?, width? }]
 *               default [{ key: "all", label: "All", fill: true }, { key: "hi", label: "High + critical", color: accent }]
 *       height = 250, heightSm = 200 (<= 820px)   CSS px of the plot box
 *       scrubber = false | true | { max: 24 }     pill row under the chart
 *       pillLabel(i, label) -> string             default: the label
 *       formatY(v) -> string                      axis labels (default fmt)
 *       formatX(i, label) -> string               tooltip title (default label)
 *       formatValue(v, s) -> string               tooltip row (default `${fmt(v)} ${s.label}`)
 *       tooltipHtml(i, data) -> html | null       full override (caller escapes!)
 *       yTicks = 4, minMax = 1, minStep = 1 (use e.g. 0.01 for fractional data), emptyText = "No data yet"
 *       onHover(i | -1)
 *     const lc = lineChart(box, { scrubber: true, series: [...] });
 *     lc.update({ labels: ["00", "01"], series: { all: [4, 9], hi: [1, 2] } });
 *
 * sparkline(canvas, values, color = "#e8e8e8", { fill = true, width = 1.6 } = {})
 *     Small monotone line + fade fill, sized from the canvas CSS box (default 86x34).
 *       sparkline(card.querySelector("canvas"), [3, 5, 2, 8], COLORS.up);
 *
 * capsuleBars(container, items, opts) -> { update(items), select(i), destroy(), el }
 *     Striped capsule tracks with animated fills (+ optional accent "crit" fill),
 *     hover / click select, value label.
 *     items: [{ label, value, crit?, title? }]
 *     opts: { selected = -1, onSelect(i, item), formatValue(v), max, showCrit = false }
 *       const cb = capsuleBars(el, days.map((d) => ({ label: d.name, value: d.total, crit: d.crit })), { selected: 6 });
 *
 * heatmap(container, matrix, opts) -> { update(matrix), destroy(), el }
 *     Grid of rounded cells, grayscale by value, the hottest cells in accent.
 *     matrix: number[rows][cols]
 *     opts: { rowLabels, colLabels, hot = 3 (top-N cells in accent; 0 = none),
 *             tooltipHtml(r, c, v) -> html (caller escapes), onSelect(r, c, v),
 *             footer = true (first/last row label + less/more scale), gap = 4 }
 *       heatmap(el, days7x24, { rowLabels: ["Mon", ...], colLabels: hours });
 *
 * sankey(svgEl, { left, right, flows }, opts) -> { update(data), highlight(side, i), destroy() }
 *     Two-column sankey. left/right: [{ label, value? }], flows: [{ from, to, value }]
 *     (from/to = index or label). Ribbons light up in accent on hover / tap.
 *     Node boxes have a minimum height so labels never clip, node width fits
 *     the longest label (truncated with "…" if the chart is too narrow).
 *     opts: { height = 220, minNode = 18, gap = 8, nodeWidth, defaultHighlight: { side: "left"|"right", index },
 *             showValues = true, formatValue(v), onSelect(side, i) }
 *       sankey(svg, { left: [{ label: "SSH" }], right: [{ label: "Login" }], flows: [{ from: 0, to: 0, value: 12 }] });
 *
 * countUp(el, to, { duration = 900, format = fmt, key } = {})
 *     Animates the number in el from its last value to `to` (tabular nums).
 *     Pages re-render with innerHTML, so pass a stable `key` (or give el an id /
 *     data-count-key): the last value is remembered per key, so a re-created
 *     element continues from the previous number instead of from 0, and does
 *     nothing visible when the value did not change.
 *       countUp(el, 1284, { key: "ov-attacks" });
 */

import { escapeHtml } from "./escape.js";

export const COLORS = Object.freeze({
  accent: "#ff4d1f",
  accentDeep: "#b92d0d",
  accentGlow: "rgba(255,77,31,.55)",
  line: "#e8e8e8",
  lineGlow: "rgba(255,255,255,.25)",
  grid: "rgba(255,255,255,.07)",
  label: "#5c5c5c",
  muted: "#8b8b8b",
  text: "#f3f3f3",
  up: "#3ddc84",
  down: "#ff5a4e",
  gray: ["#f0f0f0", "#c4c4c4", "#9a9a9a", "#6e6e6e", "#4a4a4a", "#2c2c2c"],
});

const MONO = '10px "Geist Mono", ui-monospace, Menlo, Consolas, monospace';
const NUM_FMT = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });

export function fmt(n) {
  const v = Number(n);
  return Number.isFinite(v) ? NUM_FMT.format(Math.round(v)) : "0";
}

const rmQuery = typeof window !== "undefined" && window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;

export function reducedMotion() {
  return Boolean(rmQuery && rmQuery.matches);
}

export function easeOutCubic(t) {
  return 1 - Math.pow(1 - t, 3);
}

function clamp(v, lo, hi) {
  return Math.max(lo, Math.min(hi, v));
}

function num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
}

function val(x) {
  return typeof x === "function" ? x() : x;
}

/** One-level-deep compare; arrays inside objects/arrays are compared element by element. */
export function shallowEqual(a, b) {
  if (a === b) return true;
  if (!a || !b || typeof a !== "object" || typeof b !== "object") return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  const ka = Object.keys(a);
  const kb = Object.keys(b);
  if (ka.length !== kb.length) return false;
  for (const k of ka) {
    const x = a[k];
    const y = b[k];
    if (x === y) continue;
    if (Array.isArray(x) && Array.isArray(y)) {
      if (x.length !== y.length) return false;
      for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return false;
      continue;
    }
    if (x && y && typeof x === "object" && typeof y === "object") {
      const kx = Object.keys(x);
      if (kx.length !== Object.keys(y).length) return false;
      for (const j of kx) {
        const p = x[j];
        const q = y[j];
        if (p === q) continue;
        if (Array.isArray(p) && Array.isArray(q) && p.length === q.length && p.every((e, i) => e === q[i])) continue;
        return false;
      }
      continue;
    }
    return false;
  }
  return true;
}

/* ===================================================================== */
/* Canvas basics                                                          */
/* ===================================================================== */

export function setupCanvas(canvas, w, h) {
  const dpr = Math.min(3, window.devicePixelRatio || 1);
  const cw = Math.max(0, Math.round(w ?? canvas.clientWidth));
  const ch = Math.max(0, Math.round(h ?? canvas.clientHeight));
  const bw = Math.round(cw * dpr);
  const bh = Math.round(ch * dpr);
  if (canvas.width !== bw) canvas.width = bw;
  if (canvas.height !== bh) canvas.height = bh;
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, cw, ch);
  return { ctx, w: cw, h: ch, dpr };
}

export function observeResize(el, cb) {
  if (!el || typeof ResizeObserver === "undefined") return () => {};
  let raf = 0;
  let lastW = -1;
  let lastH = -1;
  let pending = null;
  const ro = new ResizeObserver((entries) => {
    const e = entries[entries.length - 1];
    if (!e) return;
    pending = e.contentRect;
    if (raf) return;
    raf = requestAnimationFrame(() => {
      raf = 0;
      const r = pending;
      if (!r) return;
      const w = Math.round(r.width);
      const h = Math.round(r.height);
      if ((w === lastW && h === lastH) || (w === 0 && h === 0)) return;
      lastW = w;
      lastH = h;
      try {
        cb({ width: w, height: h });
      } catch (err) {
        console.error("[chart] resize callback", err);
      }
    });
  });
  ro.observe(el);
  return () => {
    ro.disconnect();
    if (raf) cancelAnimationFrame(raf);
    raf = 0;
  };
}

export function monotonePath(ctx, pts, { move = true } = {}) {
  const n = pts ? pts.length : 0;
  if (!n) return;
  if (move) ctx.moveTo(pts[0][0], pts[0][1]);
  else ctx.lineTo(pts[0][0], pts[0][1]);
  if (n === 1) return;
  if (n === 2) {
    ctx.lineTo(pts[1][0], pts[1][1]);
    return;
  }
  const m = new Array(n - 1);
  const t = new Array(n);
  for (let i = 0; i < n - 1; i++) {
    const dx = pts[i + 1][0] - pts[i][0];
    m[i] = dx === 0 ? 0 : (pts[i + 1][1] - pts[i][1]) / dx;
  }
  t[0] = m[0];
  t[n - 1] = m[n - 2];
  for (let i = 1; i < n - 1; i++) t[i] = m[i - 1] * m[i] <= 0 ? 0 : (m[i - 1] + m[i]) / 2;
  // Fritsch–Carlson: keep the tangents small enough that the curve never overshoots
  for (let i = 0; i < n - 1; i++) {
    if (m[i] === 0) {
      t[i] = 0;
      t[i + 1] = 0;
      continue;
    }
    const a = t[i] / m[i];
    const b = t[i + 1] / m[i];
    const s = a * a + b * b;
    if (s > 9) {
      const k = 3 / Math.sqrt(s);
      t[i] = k * a * m[i];
      t[i + 1] = k * b * m[i];
    }
  }
  for (let i = 0; i < n - 1; i++) {
    const [x0, y0] = pts[i];
    const [x1, y1] = pts[i + 1];
    const h = (x1 - x0) / 3;
    ctx.bezierCurveTo(x0 + h, y0 + t[i] * h, x1 - h, y1 - t[i + 1] * h, x1, y1);
  }
}

export function animate(duration, onFrame, { easing = easeOutCubic } = {}) {
  if (!(duration > 0) || reducedMotion()) {
    onFrame(1, 1);
    return () => {};
  }
  let raf = 0;
  let stopped = false;
  const t0 = performance.now();
  const step = (now) => {
    if (stopped) return;
    const p = clamp((now - t0) / duration, 0, 1);
    onFrame(easing(p), p);
    if (p < 1) raf = requestAnimationFrame(step);
  };
  raf = requestAnimationFrame(step);
  return () => {
    stopped = true;
    cancelAnimationFrame(raf);
  };
}

/* ===================================================================== */
/* Tooltip                                                                */
/* ===================================================================== */

export function createTooltip(container) {
  if (getComputedStyle(container).position === "static") container.style.position = "relative";
  const el = document.createElement("div");
  el.className = "tip";
  el.setAttribute("role", "tooltip");
  container.appendChild(el);
  let lastHtml = null;

  function show(x, y, html, { below = false, offset = 12 } = {}) {
    if (html !== lastHtml) {
      el.innerHTML = html;
      lastHtml = html;
    }
    const cw = container.clientWidth;
    const ch = container.clientHeight;
    const tw = el.offsetWidth;
    const th = el.offsetHeight;
    let left = clamp(x - tw / 2, 2, Math.max(2, cw - tw - 2));
    let top = below || y - th - offset < -48 ? y + offset : y - th - offset;
    top = clamp(top, -th + 8, Math.max(0, ch - 8));
    el.style.transform = `translate3d(${Math.round(left)}px, ${Math.round(top)}px, 0)`;
    el.classList.add("on");
  }

  function hide() {
    el.classList.remove("on");
  }

  function destroy() {
    el.remove();
  }

  return { el, show, hide, destroy };
}

/* ===================================================================== */
/* Scrub: hover / touch drag -> nearest index                             */
/* ===================================================================== */

export function bindScrub(el, { count, padL = 0, padR = 0, onIndex, onLeave, sticky = false } = {}) {
  if (!el) return () => {};
  el.style.touchAction = "pan-y";
  let cur = -1;
  let leaveTimer = 0;

  function pick(clientX) {
    const n = Math.max(0, Math.floor(num(val(count))));
    if (!n) return;
    const r = el.getBoundingClientRect();
    const l = num(val(padL));
    const inner = Math.max(1, r.width - l - num(val(padR)));
    const i = n === 1 ? 0 : clamp(Math.round(((clientX - r.left - l) / inner) * (n - 1)), 0, n - 1);
    if (i !== cur) {
      cur = i;
      if (onIndex) onIndex(i);
    }
  }

  function leave() {
    if (cur === -1) return;
    cur = -1;
    if (onLeave) onLeave();
  }

  const onMove = (e) => {
    if (e.pointerType === "touch" && !e.isPrimary) return;
    window.clearTimeout(leaveTimer);
    pick(e.clientX);
  };
  const onDown = (e) => {
    window.clearTimeout(leaveTimer);
    pick(e.clientX);
  };
  const onUp = (e) => {
    if (e.pointerType !== "mouse" && !sticky) {
      window.clearTimeout(leaveTimer);
      leaveTimer = window.setTimeout(leave, 1600);
    }
  };
  const onOut = (e) => {
    if (e.pointerType === "mouse") leave();
  };

  el.addEventListener("pointermove", onMove);
  el.addEventListener("pointerdown", onDown);
  el.addEventListener("pointerup", onUp);
  el.addEventListener("pointercancel", onUp);
  el.addEventListener("pointerleave", onOut);
  return () => {
    window.clearTimeout(leaveTimer);
    el.removeEventListener("pointermove", onMove);
    el.removeEventListener("pointerdown", onDown);
    el.removeEventListener("pointerup", onUp);
    el.removeEventListener("pointercancel", onUp);
    el.removeEventListener("pointerleave", onOut);
  };
}

/* ===================================================================== */
/* Line chart                                                             */
/* ===================================================================== */

function niceStep(raw) {
  if (!(raw > 0)) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(raw)));
  const f = raw / p;
  const n = [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].find((x) => f <= x) || 10;
  return n * p;
}

/** Rounded axis maximum a little above the data, with whole-number ticks by default. */
function niceMax(max, ticks, minMax, minStep = 1) {
  const m = Math.max(num(minMax) || 0, max * 1.08, minStep * ticks * 0.5);
  let step = Math.max(minStep, niceStep(m / ticks));
  // whole-number data: a step of 2.5 would print rounded ticks "0 3 5 8 10"
  if (minStep >= 1) step = Math.ceil(step);
  return step * ticks;
}

function hexToRgba(color, alpha) {
  const m = /^#([0-9a-f]{6})$/i.exec(String(color || ""));
  if (!m) return color;
  const n = parseInt(m[1], 16);
  return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${alpha})`;
}

let fontsReady = null;
function whenFontsReady(cb) {
  if (!document.fonts || !document.fonts.ready) return;
  if (!fontsReady) fontsReady = document.fonts.ready;
  fontsReady.then(cb).catch(() => {});
}

export function lineChart(container, opts = {}) {
  const o = {
    series: [
      { key: "all", label: "All", color: COLORS.line, fill: true },
      { key: "hi", label: "High + critical", color: COLORS.accent },
    ],
    height: 250,
    heightSm: 200,
    scrubber: false,
    yTicks: 4,
    minMax: 1,
    minStep: 1,
    emptyText: "No data yet",
    formatY: fmt,
    formatX: (i, label) => (label === undefined || label === null ? `#${i + 1}` : String(label)),
    formatValue: (v, s) => `${fmt(v)} ${s.label || s.key}`,
    ...opts,
  };

  container.classList.add("lc-host");
  const box = document.createElement("div");
  box.className = "lc-box";
  const cssLen = (v) => (typeof v === "number" ? `${v}px` : String(v));
  if (o.height !== null && o.height !== undefined) box.style.setProperty("--lc-h", cssLen(o.height));
  if (o.heightSm !== null && o.heightSm !== undefined) box.style.setProperty("--lc-h-sm", cssLen(o.heightSm));
  const canvas = document.createElement("canvas");
  canvas.setAttribute("role", "img");
  canvas.setAttribute("aria-label", String(o.ariaLabel || `Line chart: ${o.series.map((s) => s.label).join(", ")}`));
  box.appendChild(canvas);
  const empty = document.createElement("div");
  empty.className = "lc-empty";
  empty.hidden = true;
  box.appendChild(empty);
  container.appendChild(box);
  const tip = createTooltip(box);

  let scrubEl = null;
  if (o.scrubber) {
    scrubEl = document.createElement("div");
    scrubEl.className = "scrub";
    container.appendChild(scrubEl);
  }

  let data = { labels: [], series: {} };
  let shown = null; // values currently drawn (for morphing)
  let reveal = 0; // 0..1 reveal clip
  let revealed = false;
  let hover = -1;
  let geom = null;
  // grid + lines are cached in an offscreen canvas: moving the crosshair (hover / touch drag)
  // only copies that bitmap and draws the dots, instead of re-stroking every glowing line
  const layer = document.createElement("canvas");
  let layerSig = null;
  let layerPts = null;
  let stopAnim = () => {};
  let raf = 0;
  let pillCount = 0;
  let destroyed = false;

  function seriesList() {
    return o.series.filter((s) => s && s.key !== undefined);
  }

  function count() {
    let n = (data.labels || []).length;
    for (const s of seriesList()) n = Math.max(n, ((data.series || {})[s.key] || []).length);
    return n;
  }

  function values(source, key, n) {
    const arr = (source && source[key]) || [];
    const out = new Array(n);
    for (let i = 0; i < n; i++) out[i] = num(arr[i]);
    return out;
  }

  function draw() {
    raf = 0;
    if (destroyed) return;
    const { ctx, w, h, dpr } = setupCanvas(canvas);
    if (!w || !h) return;
    const n = count();
    const list = seriesList();
    const vals = shown || {};
    const sig = layerSig && layerSig.shown === shown && layerSig.reveal === reveal && layerSig.w === w && layerSig.h === h && layerSig.dpr === dpr && layerSig.n === n;
    if (sig && geom && n) {
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.drawImage(layer, 0, 0);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      drawHover(ctx, layerPts, list);
      return;
    }
    let max = 0;
    for (const s of list) for (const v of vals[s.key] || []) if (v > max) max = v;
    const ticks = Math.max(1, o.yTicks);
    const yMax = niceMax(max, ticks, o.minMax, o.minStep);

    ctx.font = MONO;
    let labelW = 0;
    for (let g = 0; g <= ticks; g++) labelW = Math.max(labelW, ctx.measureText(o.formatY((yMax * g) / ticks)).width);
    const pad = { l: Math.ceil(labelW) + 12, r: 8, t: 14, b: 12, ...(o.padding || {}) };
    const iw = Math.max(1, w - pad.l - pad.r);
    const ih = Math.max(1, h - pad.t - pad.b);
    const X = (i) => (n <= 1 ? pad.l + iw / 2 : pad.l + (i / (n - 1)) * iw);
    const Y = (v) => pad.t + (1 - v / yMax) * ih;
    geom = { pad, w, h, n, X, Y };

    // dotted grid + y labels
    for (let g = 0; g <= ticks; g++) {
      const y = Math.round(pad.t + (g * ih) / ticks) + 0.5;
      ctx.fillStyle = COLORS.grid;
      for (let x = pad.l; x < w - pad.r; x += 6) ctx.fillRect(x, y - 0.6, 1.2, 1.2);
      ctx.fillStyle = COLORS.label;
      ctx.textBaseline = "middle";
      ctx.fillText(o.formatY(yMax * (1 - g / ticks)), 0, y);
    }

    empty.hidden = n > 0;
    if (!n) {
      empty.textContent = o.emptyText;
      tip.hide();
      return;
    }

    ctx.save();
    ctx.beginPath();
    ctx.rect(0, 0, pad.l + (w - pad.l) * reveal + 12, h);
    ctx.clip();
    const ptsBy = {};
    list.forEach((s, si) => {
      const color = s.color || (si === 0 ? COLORS.line : COLORS.accent);
      const pts = (vals[s.key] || []).map((v, i) => [X(i), Y(v)]);
      ptsBy[s.key] = pts;
      if (!pts.length) return;
      if (s.fill ?? si === 0) {
        ctx.beginPath();
        monotonePath(ctx, pts);
        ctx.lineTo(pts[pts.length - 1][0], pad.t + ih);
        ctx.lineTo(pts[0][0], pad.t + ih);
        ctx.closePath();
        const grad = ctx.createLinearGradient(0, pad.t, 0, pad.t + ih);
        grad.addColorStop(0, hexToRgba(color, color === COLORS.line ? 0.07 : 0.14));
        grad.addColorStop(1, hexToRgba(color, 0));
        ctx.fillStyle = grad;
        ctx.fill();
      }
      ctx.beginPath();
      monotonePath(ctx, pts);
      if (pts.length === 1) {
        ctx.arc(pts[0][0], pts[0][1], 2.5, 0, Math.PI * 2);
        ctx.fillStyle = color;
        ctx.fill();
      }
      if (s.glow !== false) {
        ctx.shadowColor = hexToRgba(color, color === COLORS.line ? 0.25 : 0.55);
        ctx.shadowBlur = 14;
      }
      ctx.strokeStyle = color;
      ctx.lineWidth = s.width || 1.8;
      ctx.lineCap = "round";
      ctx.lineJoin = "round";
      ctx.stroke();
      ctx.shadowBlur = 0;
      ctx.shadowColor = "transparent";
    });
    ctx.restore();

    if (layer.width !== canvas.width) layer.width = canvas.width;
    if (layer.height !== canvas.height) layer.height = canvas.height;
    const lctx = layer.getContext("2d");
    lctx.clearRect(0, 0, layer.width, layer.height);
    lctx.drawImage(canvas, 0, 0);
    layerSig = { shown, reveal, w, h, dpr, n };
    layerPts = ptsBy;
    drawHover(ctx, ptsBy, list);
  }

  // hover: crosshair + glowing dots + tooltip
  function drawHover(ctx, ptsBy, list) {
    const { pad, n, X } = geom;
    const ih = Math.max(1, geom.h - pad.t - pad.b);
    if (hover >= 0 && hover < n && reveal >= 1) {
      const x = Math.round(X(hover)) + 0.5;
      ctx.strokeStyle = "rgba(255,255,255,.18)";
      ctx.lineWidth = 1;
      ctx.setLineDash([3, 4]);
      ctx.beginPath();
      ctx.moveTo(x, pad.t);
      ctx.lineTo(x, pad.t + ih);
      ctx.stroke();
      ctx.setLineDash([]);
      let topY = Infinity;
      list.forEach((s, si) => {
        const p = (ptsBy[s.key] || [])[hover];
        if (!p) return;
        const color = s.color || (si === 0 ? COLORS.line : COLORS.accent);
        topY = Math.min(topY, p[1]);
        ctx.beginPath();
        ctx.arc(p[0], p[1], 9, 0, Math.PI * 2);
        ctx.fillStyle = hexToRgba(color === COLORS.line ? "#ffffff" : color, color === COLORS.line ? 0.12 : 0.22);
        ctx.fill();
        ctx.beginPath();
        ctx.arc(p[0], p[1], 4, 0, Math.PI * 2);
        ctx.fillStyle = color === COLORS.line ? "#ffffff" : color;
        ctx.fill();
      });
      const html = tooltipHtml(hover);
      if (html && o.tooltip !== false) tip.show(X(hover), Number.isFinite(topY) ? topY : pad.t, html);
      else tip.hide();
    } else {
      tip.hide();
    }
    syncPills();
  }

  function tooltipHtml(i) {
    if (typeof o.tooltipHtml === "function") return o.tooltipHtml(i, data);
    const label = (data.labels || [])[i];
    const rows = seriesList()
      .map((s, si) => {
        const v = num(((data.series || {})[s.key] || [])[i]);
        const color = s.color || (si === 0 ? COLORS.line : COLORS.accent);
        return `<div class="v"><span class="dot" style="background:${escapeHtml(color)}"></span>${escapeHtml(o.formatValue(v, s))}</div>`;
      })
      .join("");
    return `<div class="t">${escapeHtml(o.formatX(i, label))}</div>${rows}`;
  }

  function schedule() {
    if (!raf && !destroyed) raf = requestAnimationFrame(draw);
  }

  /* --- scrubber pills --- */
  function buildPills() {
    if (!scrubEl) return;
    const n = count();
    const maxCfg = typeof o.scrubber === "object" && o.scrubber.max ? o.scrubber.max : 24;
    const byWidth = Math.max(2, Math.floor((scrubEl.clientWidth || box.clientWidth || 300) / 30));
    const k = Math.min(n, maxCfg, byWidth);
    const labels = data.labels || [];
    const key = `${k}|${n}|${labels.join("\u0001")}`;
    if (key === scrubEl.dataset.key) return;
    scrubEl.dataset.key = key;
    pillCount = k;
    const frag = document.createDocumentFragment();
    for (let j = 0; j < k; j++) {
      const idx = k === 1 ? 0 : Math.round((j * (n - 1)) / (k - 1));
      const b = document.createElement("button");
      b.type = "button";
      b.dataset.i = String(idx);
      const lab = typeof o.pillLabel === "function" ? o.pillLabel(idx, labels[idx]) : labels[idx] ?? String(idx + 1);
      b.textContent = String(lab ?? "");
      b.setAttribute("aria-label", String(o.formatX(idx, labels[idx])));
      frag.appendChild(b);
    }
    scrubEl.replaceChildren(frag);
  }

  function syncPills() {
    if (!scrubEl || !pillCount) return;
    const pills = scrubEl.querySelectorAll("button");
    let best = null;
    let bestD = Infinity;
    if (hover >= 0) {
      pills.forEach((b) => {
        const d = Math.abs(Number(b.dataset.i) - hover);
        if (d < bestD) {
          bestD = d;
          best = b;
        }
      });
    }
    pills.forEach((b) => b.classList.toggle("on", b === best));
  }

  if (scrubEl) {
    scrubEl.addEventListener("pointerover", (e) => {
      const b = e.target.closest("button");
      if (b) setHover(Number(b.dataset.i));
    });
    scrubEl.addEventListener("click", (e) => {
      const b = e.target.closest("button");
      if (b) setHover(Number(b.dataset.i));
    });
    scrubEl.addEventListener("pointerleave", (e) => {
      if (e.pointerType === "mouse") setHover(-1);
    });
  }

  const unScrub = bindScrub(box, {
    count,
    padL: () => (geom ? geom.pad.l : 0),
    padR: () => (geom ? geom.pad.r : 0),
    onIndex: (i) => setHover(i),
    onLeave: () => setHover(-1),
  });

  function setHover(i) {
    const next = Number.isFinite(i) ? i : -1;
    if (next === hover) return;
    hover = next;
    if (typeof o.onHover === "function") o.onHover(hover);
    schedule();
  }

  function update(next) {
    const d = {
      labels: Array.isArray(next && next.labels) ? next.labels.slice() : [],
      series: {},
    };
    const src = (next && next.series) || {};
    for (const s of seriesList()) d.series[s.key] = Array.isArray(src[s.key]) ? src[s.key].map(num) : [];
    if (shown && shallowEqual(d, data)) return; // nothing changed: no redraw
    const prev = shown;
    data = d;
    const n = count();
    const target = {};
    for (const s of seriesList()) target[s.key] = values(d.series, s.key, n);
    if (hover >= n) hover = -1;
    buildPills();
    stopAnim();

    if (!revealed && n > 0) {
      revealed = true;
      shown = target;
      reveal = 0;
      stopAnim = animate(900, (p) => {
        reveal = p;
        draw();
      });
      return;
    }
    if (!revealed) reveal = 1;
    const sameLen = prev && seriesList().every((s) => (prev[s.key] || []).length === n);
    if (sameLen && revealed && !reducedMotion()) {
      stopAnim = animate(420, (p) => {
        const mix = {};
        for (const s of seriesList()) {
          const a = prev[s.key];
          const b = target[s.key];
          mix[s.key] = b.map((v, i) => a[i] + (v - a[i]) * p);
        }
        shown = mix;
        draw();
      });
      return;
    }
    shown = target;
    draw();
  }

  const unResize = observeResize(box, () => {
    if (scrubEl) {
      scrubEl.dataset.key = "";
      buildPills();
    }
    draw();
  });
  whenFontsReady(() => {
    layerSig = null; // labels were measured with the fallback font
    schedule();
  });

  function destroy() {
    destroyed = true;
    stopAnim();
    unScrub();
    unResize();
    if (raf) cancelAnimationFrame(raf);
    tip.destroy();
    box.remove();
    if (scrubEl) scrubEl.remove();
    container.classList.remove("lc-host");
  }

  return { update, setHover, redraw: schedule, destroy, el: box };
}

/* ===================================================================== */
/* Sparkline                                                              */
/* ===================================================================== */

export function sparkline(canvas, values, color = COLORS.line, { fill = true, width = 1.6 } = {}) {
  if (!canvas) return;
  const w = canvas.clientWidth || 86;
  const h = canvas.clientHeight || 34;
  const { ctx } = setupCanvas(canvas, w, h);
  const data = (Array.isArray(values) ? values : []).map(num);
  if (!data.length) data.push(0, 0);
  if (data.length === 1) data.push(data[0]);
  const mn = Math.min(...data);
  const mx = Math.max(...data);
  const span = mx - mn;
  const pts = data.map((v, i) => [
    1 + (i / (data.length - 1)) * (w - 2),
    span ? h - 3 - ((v - mn) / span) * (h - 6) : h / 2,
  ]);
  ctx.beginPath();
  monotonePath(ctx, pts);
  ctx.strokeStyle = color;
  ctx.lineWidth = width;
  ctx.lineJoin = "round";
  ctx.lineCap = "round";
  ctx.stroke();
  if (fill) {
    ctx.lineTo(pts[pts.length - 1][0], h);
    ctx.lineTo(pts[0][0], h);
    ctx.closePath();
    const g = ctx.createLinearGradient(0, 0, 0, h);
    g.addColorStop(0, hexToRgba(color, 0.2));
    g.addColorStop(1, hexToRgba(color, 0));
    ctx.fillStyle = g;
    ctx.fill();
  }
}

/* ===================================================================== */
/* Capsule bars                                                           */
/* ===================================================================== */

export function capsuleBars(container, items, opts = {}) {
  const o = { selected: -1, formatValue: fmt, showCrit: false, ...opts };
  const root = document.createElement("div");
  root.className = "bars";
  root.setAttribute("role", "group");
  if (o.showCrit) root.classList.add("show-crit");
  container.appendChild(root);
  let list = [];
  let selected = o.selected;
  let firstPaint = true;

  function build(n) {
    const frag = document.createDocumentFragment();
    for (let i = 0; i < n; i++) {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "bar";
      b.dataset.i = String(i);
      b.innerHTML = '<span class="val"></span><span class="track"><span class="fill"></span><span class="crit"></span></span><span class="lbl"></span>';
      frag.appendChild(b);
    }
    root.replaceChildren(frag);
  }

  function paint(animateIn) {
    const max = Math.max(num(o.max), ...list.map((it) => num(it.value)), 1);
    const bars = root.children;
    for (let i = 0; i < bars.length; i++) {
      const it = list[i] || {};
      const b = bars[i];
      const v = num(it.value);
      b.classList.toggle("on", i === selected);
      b.setAttribute("aria-pressed", i === selected ? "true" : "false");
      b.querySelector(".val").textContent = o.formatValue(v, it);
      b.querySelector(".lbl").textContent = it.label === undefined || it.label === null ? "" : String(it.label);
      b.title = it.title ? String(it.title) : `${it.label ?? ""}: ${o.formatValue(v, it)}`;
      const fill = b.querySelector(".fill");
      const crit = b.querySelector(".crit");
      const fs = clamp(v / max, 0, 1);
      const cs = clamp(num(it.crit) / max, 0, 1);
      if (animateIn) {
        fill.style.transform = "scaleY(0)";
        crit.style.transform = "scaleY(0)";
      } else {
        fill.style.transform = `scaleY(${fs})`;
        crit.style.transform = `scaleY(${cs})`;
      }
      fill.dataset.s = String(fs);
      crit.dataset.s = String(cs);
    }
    if (animateIn) {
      requestAnimationFrame(() =>
        requestAnimationFrame(() => {
          root.querySelectorAll(".fill,.crit").forEach((el) => {
            el.style.transform = `scaleY(${el.dataset.s})`;
          });
        })
      );
    }
  }

  function update(next) {
    const n = Array.isArray(next) ? next.filter(Boolean) : [];
    if (!firstPaint && shallowEqual(n, list) && n.every((it, i) => shallowEqual(it, list[i]))) return;
    const rebuild = n.length !== list.length || firstPaint;
    list = n.map((it) => ({ ...it }));
    if (selected >= list.length) selected = -1;
    if (rebuild) build(list.length);
    paint(firstPaint && !reducedMotion());
    firstPaint = false;
  }

  function select(i) {
    selected = i;
    paint(false);
  }

  const onClick = (e) => {
    const b = e.target.closest(".bar");
    if (!b || !root.contains(b)) return;
    const i = Number(b.dataset.i);
    selected = i;
    paint(false);
    if (typeof o.onSelect === "function") o.onSelect(i, list[i]);
  };
  root.addEventListener("click", onClick);
  update(items);

  return {
    update,
    select,
    destroy() {
      root.removeEventListener("click", onClick);
      root.remove();
    },
    el: root,
  };
}

/* ===================================================================== */
/* Heatmap                                                                */
/* ===================================================================== */

export function heatmap(container, matrix, opts = {}) {
  const o = { hot: 3, footer: true, gap: 4, formatValue: fmt, ...opts };
  const wrap = document.createElement("div");
  wrap.className = "heat-wrap";
  wrap.style.position = "relative";
  const grid = document.createElement("div");
  grid.className = "heat";
  grid.style.gap = `${o.gap}px`;
  wrap.appendChild(grid);
  let foot = null;
  if (o.footer) {
    foot = document.createElement("div");
    foot.className = "heat-foot";
    wrap.appendChild(foot);
  }
  container.appendChild(wrap);
  const tip = createTooltip(wrap);
  let m = [];
  let rows = 0;
  let cols = 0;

  function colorFor(v, max, isHot) {
    if (isHot) return COLORS.accent;
    if (!(v > 0)) return "#1c1c1c";
    return `rgba(255,255,255,${(0.06 + (v / max) * 0.7).toFixed(3)})`;
  }

  function update(next) {
    const mm = (Array.isArray(next) ? next : []).map((r) => (Array.isArray(r) ? r.map(num) : []));
    const r = mm.length;
    const c = mm.reduce((a, row) => Math.max(a, row.length), 0);
    if (r === rows && c === cols && mm.every((row, i) => shallowEqual(row, m[i]))) return;
    const rebuild = r !== rows || c !== cols;
    m = mm;
    rows = r;
    cols = c;
    if (rebuild) {
      grid.style.gridTemplateColumns = `repeat(${Math.max(1, c)}, minmax(0, 1fr))`;
      const frag = document.createDocumentFragment();
      for (let i = 0; i < r * c; i++) {
        const cell = document.createElement("i");
        cell.dataset.r = String(Math.floor(i / c));
        cell.dataset.c = String(i % c);
        frag.appendChild(cell);
      }
      grid.replaceChildren(frag);
    }
    let max = 0;
    const flat = [];
    for (let i = 0; i < r; i++) for (let j = 0; j < c; j++) {
      const v = num(m[i][j]);
      if (v > max) max = v;
      if (v > 0) flat.push(v);
    }
    flat.sort((a, b) => b - a);
    const hotN = Math.max(0, Math.floor(num(o.hot)));
    const hotMin = hotN && flat.length ? flat[Math.min(hotN, flat.length) - 1] : Infinity;
    const cells = grid.children;
    let hotLeft = hotN;
    for (let k = 0; k < cells.length; k++) {
      const i = Math.floor(k / c);
      const j = k % c;
      const v = num(m[i][j]);
      const isHot = hotLeft > 0 && v > 0 && v >= hotMin;
      if (isHot) hotLeft -= 1;
      cells[k].style.background = colorFor(v, max || 1, isHot);
      cells[k].classList.toggle("hot", isHot);
    }
    if (foot) {
      const rl = o.rowLabels || [];
      foot.replaceChildren();
      const a = document.createElement("span");
      a.textContent = rl.length ? String(rl[0]) : "";
      const mid = document.createElement("span");
      mid.className = "heat-scale";
      mid.append("less ");
      [0.12, 0.35, 0.6, 0.85].forEach((t) => {
        const s = document.createElement("i");
        s.style.background = `rgba(255,255,255,${t})`;
        mid.appendChild(s);
      });
      const hot = document.createElement("i");
      hot.style.background = COLORS.accent;
      mid.appendChild(hot);
      mid.append(" more");
      const b = document.createElement("span");
      b.textContent = rl.length > 1 ? String(rl[rl.length - 1]) : "";
      foot.append(a, mid, b);
    }
  }

  function cellInfo(cell) {
    const r = Number(cell.dataset.r);
    const c = Number(cell.dataset.c);
    return { r, c, v: num((m[r] || [])[c]) };
  }

  function showTip(cell) {
    const { r, c, v } = cellInfo(cell);
    const html =
      typeof o.tooltipHtml === "function"
        ? o.tooltipHtml(r, c, v)
        : `<div class="t">${escapeHtml(
            [(o.rowLabels || [])[r], (o.colLabels || [])[c]].filter((x) => x !== undefined && x !== null).join(" · ")
          )}</div><div class="v">${escapeHtml(o.formatValue(v))}</div>`;
    const wr = wrap.getBoundingClientRect();
    const cr = cell.getBoundingClientRect();
    grid.querySelectorAll("i.on").forEach((x) => x.classList.remove("on"));
    cell.classList.add("on");
    if (html) tip.show(cr.left - wr.left + cr.width / 2, cr.top - wr.top, html, { offset: 6 });
  }

  const onOver = (e) => {
    const cell = e.target.closest("i[data-r]");
    if (cell && grid.contains(cell)) showTip(cell);
  };
  const onLeave = () => {
    tip.hide();
    grid.querySelectorAll("i.on").forEach((x) => x.classList.remove("on"));
  };
  const onClick = (e) => {
    const cell = e.target.closest("i[data-r]");
    if (!cell || !grid.contains(cell)) return;
    showTip(cell);
    if (typeof o.onSelect === "function") {
      const { r, c, v } = cellInfo(cell);
      o.onSelect(r, c, v);
    }
  };
  grid.addEventListener("pointerover", onOver);
  grid.addEventListener("pointerleave", onLeave);
  grid.addEventListener("click", onClick);
  update(matrix);

  return {
    update,
    destroy() {
      grid.removeEventListener("pointerover", onOver);
      grid.removeEventListener("pointerleave", onLeave);
      grid.removeEventListener("click", onClick);
      tip.destroy();
      wrap.remove();
    },
    el: wrap,
  };
}

/* ===================================================================== */
/* Sankey (two columns)                                                   */
/* ===================================================================== */

const SVG_NS = "http://www.w3.org/2000/svg";

function svgEl(tag, attrs) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, String(v));
  return el;
}

export function sankey(svgRoot, input, opts = {}) {
  const o = { height: 220, minNode: 18, gap: 8, showValues: true, formatValue: fmt, ...opts };
  svgRoot.classList.add("sankey");
  const host = svgRoot.parentElement || svgRoot;
  const tip = createTooltip(host);
  let data = null;
  let model = null;
  let hi = null; // { kind: "node", side, i } | { kind: "flow", k }
  let pinned = false;

  function norm(d) {
    const left = (d && Array.isArray(d.left) ? d.left : []).map((n) => (typeof n === "object" && n ? { ...n } : { label: n }));
    const right = (d && Array.isArray(d.right) ? d.right : []).map((n) => (typeof n === "object" && n ? { ...n } : { label: n }));
    const find = (arr, ref) => (typeof ref === "number" ? ref : arr.findIndex((n) => String(n.label) === String(ref)));
    const flows = (d && Array.isArray(d.flows) ? d.flows : [])
      .map((f) => ({ from: find(left, f.from), to: find(right, f.to), value: num(f.value) }))
      .filter((f) => f.from >= 0 && f.from < left.length && f.to >= 0 && f.to < right.length && f.value > 0);
    return { left, right, flows };
  }

  function layout() {
    const W = Math.max(160, Math.round(svgRoot.clientWidth || svgRoot.getBoundingClientRect().width || 420));
    const H = Math.max(60, Math.round(svgRoot.clientHeight || o.height));
    const { left, right, flows } = data;
    const sumBy = (side, i) => flows.reduce((a, f) => a + (f[side] === i ? f.value : 0), 0);
    left.forEach((n, i) => (n.v = Math.max(num(n.value), sumBy("from", i))));
    right.forEach((n, i) => (n.v = Math.max(num(n.value), sumBy("to", i))));
    const tot = (arr) => arr.reduce((a, n) => a + n.v, 0) || 1;
    const avail = (arr) => H - o.gap * Math.max(0, arr.length - 1) - o.minNode * arr.length;
    const k = Math.max(0, Math.min(avail(left) / tot(left), avail(right) / tot(right)));

    // node width: fit the longest label (approx. 6.4px per mono char at 10.5px)
    const longest = Math.max(1, ...[...left, ...right].map((n) => String(n.label ?? "").length));
    const maxW = Math.max(40, Math.floor(W * 0.3));
    const nw = Math.round(o.nodeWidth || clamp(longest * 6.4 + 18, 44, maxW));
    const maxChars = Math.max(2, Math.floor((nw - 12) / 6.4));
    const fit = (s) => {
      const t = String(s ?? "");
      return t.length > maxChars ? `${t.slice(0, maxChars - 1)}…` : t;
    };

    const place = (arr, x) => {
      const content = arr.reduce((a, n) => a + n.v * k + o.minNode, 0) + o.gap * Math.max(0, arr.length - 1);
      let y = Math.max(0, (H - content) / 2);
      return arr.map((n) => {
        const box = n.v * k + o.minNode;
        const node = { label: String(n.label ?? ""), short: fit(n.label), v: n.v, x, y, h: box, off: o.minNode / 2 };
        y += box + o.gap;
        return node;
      });
    };
    const L = place(left, 0);
    const R = place(right, W - nw);
    // order ribbons by target so they cross as little as possible
    const order = flows.map((f, idx) => ({ ...f, idx }));
    const outs = [...order].sort((a, b) => a.from - b.from || a.to - b.to);
    const ins = [...order].sort((a, b) => a.to - b.to || a.from - b.from);
    const y0 = {};
    const y1 = {};
    outs.forEach((f) => {
      const s = L[f.from];
      y0[f.idx] = s.y + s.off;
      s.off += f.value * k;
    });
    ins.forEach((f) => {
      const t = R[f.to];
      y1[f.idx] = t.y + t.off;
      t.off += f.value * k;
    });
    const ribbons = order.map((f) => ({ ...f, y0: y0[f.idx], y1: y1[f.idx], th: Math.max(1, f.value * k) }));
    return { W, H, nw, L, R, ribbons };
  }

  function render() {
    if (!data) return;
    model = layout();
    const { W, H, nw, L, R, ribbons } = model;
    svgRoot.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svgRoot.setAttribute("preserveAspectRatio", "none");
    const frag = document.createDocumentFragment();
    const x0 = nw;
    const x1 = W - nw;
    const cx = (x0 + x1) / 2;
    ribbons.forEach((r, k) => {
      const d = `M${x0},${r.y0} C${cx},${r.y0} ${cx},${r.y1} ${x1},${r.y1} L${x1},${r.y1 + r.th} C${cx},${r.y1 + r.th} ${cx},${r.y0 + r.th} ${x0},${r.y0 + r.th}Z`;
      const p = svgEl("path", { class: "flow", d, "data-k": k, "data-a": r.from, "data-b": r.to });
      frag.appendChild(p);
    });
    const node = (n, side, i) => {
      const g = svgEl("g", { class: "node", "data-side": side, "data-i": i, tabindex: 0, role: "button" });
      g.setAttribute("aria-label", `${n.label}: ${o.formatValue(n.v)}`);
      g.appendChild(svgEl("rect", { x: n.x + 0.5, y: n.y + 0.5, width: nw - 1, height: Math.max(1, n.h - 1), rx: 6 }));
      const showVal = o.showValues && n.h >= 34;
      const t = svgEl("text", { x: n.x + nw / 2, y: n.y + n.h / 2 + (showVal ? -2 : 3.5), "text-anchor": "middle" });
      t.textContent = n.short;
      g.appendChild(t);
      if (showVal) {
        const tv = svgEl("text", { class: "sk-val", x: n.x + nw / 2, y: n.y + n.h / 2 + 11, "text-anchor": "middle" });
        tv.textContent = o.formatValue(n.v);
        g.appendChild(tv);
      }
      return g;
    };
    L.forEach((n, i) => frag.appendChild(node(n, "left", i)));
    R.forEach((n, i) => frag.appendChild(node(n, "right", i)));
    svgRoot.replaceChildren(frag);
    applyHi();
  }

  function applyHi() {
    const cur = hi || (o.defaultHighlight ? { kind: "node", side: o.defaultHighlight.side, i: o.defaultHighlight.index } : null);
    const flows = svgRoot.querySelectorAll(".flow");
    const nodes = svgRoot.querySelectorAll(".node");
    svgRoot.classList.toggle("has-hi", Boolean(cur));
    flows.forEach((f) => {
      let on = false;
      if (cur && cur.kind === "node") on = Number(cur.side === "left" ? f.dataset.a : f.dataset.b) === cur.i;
      if (cur && cur.kind === "flow") on = Number(f.dataset.k) === cur.k;
      f.classList.toggle("hi", on);
    });
    let rf = null;
    if (cur && cur.kind === "flow" && model) rf = model.ribbons[cur.k];
    nodes.forEach((nd) => {
      const side = nd.dataset.side;
      const i = Number(nd.dataset.i);
      let on = false;
      if (cur && cur.kind === "node") on = side === cur.side && i === cur.i;
      if (rf) on = (side === "left" && i === rf.from) || (side === "right" && i === rf.to);
      nd.classList.toggle("hi", on);
    });
  }

  function flowTip(k, evt) {
    const r = model && model.ribbons[k];
    if (!r) return;
    const a = data.left[r.from];
    const b = data.right[r.to];
    const hr = host.getBoundingClientRect();
    tip.show(
      evt.clientX - hr.left,
      evt.clientY - hr.top,
      `<div class="t">${escapeHtml(String(a.label ?? ""))} → ${escapeHtml(String(b.label ?? ""))}</div><div class="v">${escapeHtml(o.formatValue(r.value))}</div>`
    );
  }

  function target(e) {
    const f = e.target.closest && e.target.closest(".flow");
    if (f) return { kind: "flow", k: Number(f.dataset.k) };
    const n = e.target.closest && e.target.closest(".node");
    if (n) return { kind: "node", side: n.dataset.side, i: Number(n.dataset.i) };
    return null;
  }

  const onOver = (e) => {
    if (e.pointerType !== "mouse" || pinned) return;
    const t = target(e);
    if (!t) return;
    hi = t;
    applyHi();
  };
  const onMove = (e) => {
    if (e.pointerType !== "mouse") return;
    const t = target(e);
    if (t && t.kind === "flow") flowTip(t.k, e);
    else tip.hide();
  };
  const onLeave = (e) => {
    if (e.pointerType !== "mouse") return;
    tip.hide();
    if (!pinned) {
      hi = null;
      applyHi();
    }
  };
  const onClick = (e) => {
    const t = target(e);
    if (!t) {
      pinned = false;
      hi = null;
      tip.hide();
      applyHi();
      return;
    }
    const same = hi && pinned && JSON.stringify(hi) === JSON.stringify(t);
    pinned = !same;
    hi = same ? null : t;
    applyHi();
    if (t.kind === "flow" && !same) flowTip(t.k, e);
    else tip.hide();
    if (!same && t.kind === "node" && typeof o.onSelect === "function") o.onSelect(t.side, t.i);
  };
  const onKey = (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const n = e.target.closest && e.target.closest(".node");
    if (!n) return;
    e.preventDefault();
    hi = { kind: "node", side: n.dataset.side, i: Number(n.dataset.i) };
    pinned = true;
    applyHi();
    if (typeof o.onSelect === "function") o.onSelect(hi.side, hi.i);
  };
  svgRoot.addEventListener("pointerover", onOver);
  svgRoot.addEventListener("pointermove", onMove);
  svgRoot.addEventListener("pointerleave", onLeave);
  svgRoot.addEventListener("click", onClick);
  svgRoot.addEventListener("keydown", onKey);
  const unResize = observeResize(svgRoot, () => render());

  function update(next) {
    const d = norm(next);
    if (data && JSON.stringify(d) === JSON.stringify(data)) return;
    data = d;
    render();
  }

  update(input);

  return {
    update,
    highlight(side, i) {
      hi = side ? { kind: "node", side, i } : null;
      pinned = Boolean(side);
      applyHi();
    },
    destroy() {
      unResize();
      svgRoot.removeEventListener("pointerover", onOver);
      svgRoot.removeEventListener("pointermove", onMove);
      svgRoot.removeEventListener("pointerleave", onLeave);
      svgRoot.removeEventListener("click", onClick);
      svgRoot.removeEventListener("keydown", onKey);
      tip.destroy();
      svgRoot.replaceChildren();
    },
  };
}

/* ===================================================================== */
/* Count-up numbers                                                       */
/* ===================================================================== */

const countMemory = new Map();
const countAnims = new WeakMap();

export function countUp(el, to, { duration = 900, format = fmt, key } = {}) {
  if (!el) return;
  const target = num(to);
  const k = key || el.dataset.countKey || el.id || null;
  el.style.fontVariantNumeric = "tabular-nums";
  const prevAnim = countAnims.get(el);
  if (prevAnim) prevAnim();
  let from;
  if (k && countMemory.has(k)) from = countMemory.get(k);
  else if (el.__cuVal !== undefined) from = el.__cuVal;
  else from = 0;
  if (k) countMemory.set(k, target);
  el.__cuVal = target;
  if (from === target) {
    el.textContent = format(target);
    return;
  }
  const stop = animate(duration, (p) => {
    el.textContent = format(from + (target - from) * p);
  });
  countAnims.set(el, stop);
}

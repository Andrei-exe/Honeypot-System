/**
 * charts/graph.js — force-directed graph of campaigns, behaviour families, malware servers and attacker IPs.
 *
 * Grayscale like the rest of the dashboard; the selected campaign / family and its links glow in the accent.
 * Attacker IPs show their address only on hover (mouse) or tap (touch), so the picture stays clean.
 *
 *   const g = new ForceGraph(hostEl, { onNodeClick(node) {}, onBackground() {} });
 *   g.setData({ nodes: [{ id, label, kind, weight, meta }], edges: [{ source, target, kind }] });
 *   g.select("camp:0");      // persistent accent group (null clears)
 *   g.highlight("fam:1");    // transient highlight, e.g. while a list card is hovered (null clears)
 *   g.resetView(); g.zoomBy(1.2); g.destroy();
 *
 * Interaction
 *   mouse : hover = label + tooltip, drag a node, drag the background to pan, wheel or trackpad pinch to zoom
 *           at the cursor, double-click the background to fit, click a node for details.
 *           A scroll that started elsewhere on the page keeps scrolling when the graph slides under the cursor,
 *           and a new scroll past the zoom limit moves the page.
 *   touch : tap a node = label + tooltip (tap it again for details), drag a node, two-finger pinch / pan.
 *           A one-finger vertical swipe on the background still scrolls the page (touch-action: pan-y).
 *
 * The host element gets its size from CSS; the canvas follows it (ResizeObserver, DPR aware) and the view
 * re-fits while the user has not panned or zoomed. setData() keeps every known node where it is, so the
 * 4 s refresh never restarts the layout; the simulation only re-heats when nodes or links really changed.
 * The animation loop sleeps when the graph is off-screen or the tab is hidden, and with
 * prefers-reduced-motion the layout is computed in one go and drawn once.
 */

import { COLORS, createTooltip, observeResize, reducedMotion, setupCanvas } from "../core/chart.js";
import { escapeHtml, fmtNum } from "../core/escape.js";

const KIND = {
  campaign: { r: 9, name: "Campaign" },
  family: { r: 7.5, name: "Behaviour family" },
  server: { r: 6.5, name: "Malware server" },
  ip: { r: 3.4, name: "Attacker IP" },
};

const LINK = {
  campaign_member: { dist: 44, alpha: 0.13, dash: null },
  malware_host: { dist: 58, alpha: 0.2, dash: null },
  behavior_cluster: { dist: 66, alpha: 0.075, dash: [2, 3] },
};

const FONT = '500 11px "Geist", system-ui, sans-serif';
const MONO = '11px "Geist Mono", ui-monospace, Menlo, Consolas, monospace';
const ALPHA_MIN = 0.003;
const ALPHA_DECAY = 1 - Math.pow(ALPHA_MIN, 1 / 280);
const VELOCITY_DECAY = 0.42;
const TAP_SLOP = 7;
const ZOOM_MIN = 0.25;
const ZOOM_MAX = 4;
const WHEEL_GAP_MS = 220; // a pause longer than this starts a new wheel gesture

function clamp(v, lo, hi) {
  return v < lo ? lo : v > hi ? hi : v;
}

function hash(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0) / 4294967295;
}

function radius(n) {
  const base = (KIND[n.kind] || KIND.ip).r;
  if (n.kind !== "ip") return base + Math.min(5, Math.sqrt(Math.max(0, n.weight || 0)) * 0.6);
  return base + Math.min(2.6, Math.sqrt(Math.max(1, n.weight || 1)) * 0.55);
}

export class ForceGraph {
  constructor(host, { onNodeClick = null, onBackground = null } = {}) {
    this.host = host;
    this.container = host; // kept for callers that check container.contains()
    this.onNodeClick = onNodeClick;
    this.onBackground = onBackground;

    this.nodes = [];
    this.edges = [];
    this.byId = new Map();
    this.adj = new Map();
    this.sig = "";
    this.alpha = 0;
    this.view = { k: 1, x: 0, y: 0 };
    this.autoFit = true;
    this.w = 0;
    this.h = 0;

    this.hovered = null; // node under the mouse / tapped on touch
    this.selected = null; // group node id (persistent accent)
    this.lit = null; // group node id (transient, list hover)
    this.drag = null; // { node, id, sx, sy, moved, type }
    this.pan = null;
    this.pinch = null;
    this.zoom = null; // running zoom { px, py, k, t }: the view eases to k around (px, py)
    this.wheel = { t: -Infinity, mode: "page" };
    this.pointers = new Map();
    this.visible = true;
    this.raf = 0;
    this.drawQueued = 0;
    this.destroyed = false;

    host.classList.add("cg");
    host._graph = this; // handy for tests and the console
    this.canvas = document.createElement("canvas");
    this.canvas.className = "cg-canvas";
    this.canvas.setAttribute("role", "img");
    this.canvas.setAttribute("aria-label", "Graph of linked attackers");
    host.appendChild(this.canvas);
    this.tip = createTooltip(host);

    this._bind();
    this._offResize = observeResize(host, () => this._resize());
    if (typeof IntersectionObserver !== "undefined") {
      this._io = new IntersectionObserver((entries) => {
        const e = entries[entries.length - 1];
        this.visible = Boolean(e && e.isIntersecting);
        if (this.visible) this._kick();
      });
      this._io.observe(host);
    }
    this._onVis = () => {
      if (!document.hidden) this._kick();
    };
    document.addEventListener("visibilitychange", this._onVis);
    this._resize();
  }

  /* ------------------------------------------------------------------ data */

  setData(graph) {
    const rawNodes = Array.isArray(graph && graph.nodes) ? graph.nodes : [];
    const rawEdges = Array.isArray(graph && graph.edges) ? graph.edges : [];
    const sig = JSON.stringify([
      rawNodes.map((n) => [n && n.id, n && n.kind, n && n.label, n && n.weight]),
      rawEdges.map((e) => [e && e.source, e && e.target]),
    ]);
    if (sig === this.sig) return; // same picture: keep positions, no re-heat
    const structural = this.sig === "" || !sameStructure(this.sig, sig);
    this.sig = sig;

    const prev = this.byId;
    const nodes = [];
    const byId = new Map();
    rawNodes.forEach((n) => {
      if (!n || typeof n !== "object" || n.id == null || byId.has(String(n.id))) return;
      const id = String(n.id);
      const old = prev.get(id);
      const node = {
        id,
        label: String(n.label ?? id),
        kind: KIND[n.kind] ? n.kind : "ip",
        weight: Number(n.weight) || 1,
        meta: n.meta && typeof n.meta === "object" ? n.meta : {},
        x: old ? old.x : NaN,
        y: old ? old.y : NaN,
        vx: old ? old.vx : 0,
        vy: old ? old.vy : 0,
        fx: null,
        fy: null,
      };
      node.r = radius(node);
      nodes.push(node);
      byId.set(id, node);
    });
    const edges = [];
    const adj = new Map(nodes.map((n) => [n.id, new Set()]));
    rawEdges.forEach((e) => {
      if (!e) return;
      const s = byId.get(String(e.source));
      const t = byId.get(String(e.target));
      if (!s || !t || s === t) return;
      edges.push({ source: s, target: t, kind: e.kind, cfg: LINK[e.kind] || LINK.campaign_member });
      adj.get(s.id).add(t.id);
      adj.get(t.id).add(s.id);
    });
    edges.forEach((e) => {
      const cs = adj.get(e.source.id).size;
      const ct = adj.get(e.target.id).size;
      e.bias = cs / (cs + ct);
      e.strength = 1 / Math.max(1, Math.min(cs, ct));
    });

    // Place new nodes: groups on a spiral, IPs next to their first group
    let gi = 0;
    nodes.forEach((n) => {
      if (Number.isFinite(n.x)) return;
      if (n.kind !== "ip") {
        const a = gi * 2.399963;
        const rr = 40 * Math.sqrt(gi + 0.5);
        n.x = Math.cos(a) * rr;
        n.y = Math.sin(a) * rr;
        gi += 1;
      }
    });
    nodes.forEach((n) => {
      if (Number.isFinite(n.x)) return;
      const nb = [...adj.get(n.id)].map((id) => byId.get(id)).find((m) => Number.isFinite(m.x));
      const a = hash(n.id) * Math.PI * 2;
      const d = 30 + hash(n.id + "r") * 40;
      n.x = (nb ? nb.x : 0) + Math.cos(a) * d;
      n.y = (nb ? nb.y : 0) + Math.sin(a) * d;
    });

    this.nodes = nodes;
    this.edges = edges;
    this.byId = byId;
    this.adj = adj;
    if (this.hovered && !byId.has(this.hovered.id)) this._setHover(null);
    if (this.selected && !byId.has(this.selected)) this.selected = null;

    const fresh = prev.size === 0;
    this.alpha = Math.max(this.alpha, structural ? (fresh ? 1 : 0.5) : 0.15);
    if (fresh || reducedMotion()) {
      // settle most of the layout before the first frame, so the graph does not "explode" on screen
      const ticks = reducedMotion() ? 400 : 140;
      for (let i = 0; i < ticks && this.alpha > ALPHA_MIN; i++) this._tick();
      if (this.autoFit) this._fit(true);
    }
    this._kick();
    this._requestDraw();
  }

  select(id) {
    const next = id && this.byId.has(id) ? id : null;
    if (next === this.selected) return;
    this.selected = next;
    this._requestDraw();
  }

  highlight(id) {
    const next = id && this.byId.has(id) ? id : null;
    if (next === this.lit) return;
    this.lit = next;
    this._requestDraw();
  }

  resetView() {
    this.zoom = null;
    this.autoFit = true;
    this._fit(reducedMotion());
    this._kick();
  }

  zoomBy(f) {
    this._zoomTo(this.w / 2, this.h / 2, f);
  }

  destroy() {
    this.destroyed = true;
    if (this.raf) cancelAnimationFrame(this.raf);
    if (this.drawQueued) cancelAnimationFrame(this.drawQueued);
    this.raf = 0;
    this.drawQueued = 0;
    this._offResize();
    if (this._io) this._io.disconnect();
    document.removeEventListener("visibilitychange", this._onVis);
    const c = this.canvas;
    c.removeEventListener("pointerdown", this._down);
    c.removeEventListener("pointermove", this._move);
    c.removeEventListener("pointerup", this._up);
    c.removeEventListener("pointercancel", this._cancel);
    c.removeEventListener("pointerleave", this._leave);
    window.removeEventListener("wheel", this._wheel, true);
    c.removeEventListener("touchstart", this._touchStart);
    c.removeEventListener("touchmove", this._touchMove);
    c.removeEventListener("dblclick", this._dbl);
    this.tip.destroy();
    this.canvas.remove();
    if (this.host._graph === this) delete this.host._graph;
  }

  /* ------------------------------------------------------------ simulation */

  _tick() {
    const nodes = this.nodes;
    const n = nodes.length;
    const alpha = this.alpha;
    if (!n) return;

    // many-body repulsion (groups push harder so their clusters spread out)
    for (let i = 0; i < n; i++) {
      const a = nodes[i];
      const sa = a.kind === "ip" ? 1 : 3.2;
      for (let j = i + 1; j < n; j++) {
        const b = nodes[j];
        let dx = b.x - a.x;
        let dy = b.y - a.y;
        let l2 = dx * dx + dy * dy;
        if (l2 > 90000) continue;
        if (l2 < 1) {
          dx = (hash(a.id + b.id) - 0.5) * 2;
          dy = (hash(b.id + a.id) - 0.5) * 2;
          l2 = dx * dx + dy * dy + 1;
        }
        const sb = b.kind === "ip" ? 1 : 3.2;
        const w = (-34 * alpha) / Math.max(l2, 36);
        a.vx += dx * w * sb;
        a.vy += dy * w * sb;
        b.vx -= dx * w * sa;
        b.vy -= dy * w * sa;
      }
    }

    // links
    for (const e of this.edges) {
      const s = e.source;
      const t = e.target;
      let dx = t.x + t.vx - s.x - s.vx;
      let dy = t.y + t.vy - s.y - s.vy;
      let l = Math.sqrt(dx * dx + dy * dy) || 0.01;
      l = ((l - e.cfg.dist) / l) * alpha * e.strength * 0.9;
      dx *= l;
      dy *= l;
      t.vx -= dx * e.bias;
      t.vy -= dy * e.bias;
      s.vx += dx * (1 - e.bias);
      s.vy += dy * (1 - e.bias);
    }

    // gentle pull to the centre + integrate
    for (const p of nodes) {
      p.vx += -p.x * 0.035 * alpha;
      p.vy += -p.y * 0.035 * alpha;
      if (p.fx != null) {
        p.x = p.fx;
        p.y = p.fy;
        p.vx = 0;
        p.vy = 0;
        continue;
      }
      p.vx *= 1 - VELOCITY_DECAY;
      p.vy *= 1 - VELOCITY_DECAY;
      p.x += clamp(p.vx, -20, 20);
      p.y += clamp(p.vy, -20, 20);
    }
    this.alpha += (0 - this.alpha) * ALPHA_DECAY;
  }

  _kick() {
    if (this.raf || this.destroyed) return;
    if (!this.visible || document.hidden) return;
    if (reducedMotion() && !this.drag) {
      if (this.alpha > ALPHA_MIN) {
        for (let i = 0; i < 400 && this.alpha > ALPHA_MIN; i++) this._tick();
        this.alpha = 0;
      }
      if (this.autoFit) this._fit(true);
      this._requestDraw();
      return;
    }
    const step = () => {
      this.raf = 0;
      if (this.destroyed || !this.visible || document.hidden) return;
      let busy = false;
      if (this.alpha > ALPHA_MIN || this.drag) {
        this._tick();
        busy = true;
        if (!this.drag && this.alpha <= ALPHA_MIN) this.alpha = 0;
      }
      if (this.zoom) busy = this._zoomStep() || busy;
      if (this.autoFit && !this.drag && !this.pinch && !this.pan) busy = this._fit(false) || busy;
      this._draw();
      if (busy) this.raf = requestAnimationFrame(step);
    };
    this.raf = requestAnimationFrame(step);
  }

  /** Moves the view toward "everything fits". Returns true while still moving. */
  _fit(instant) {
    if (!this.nodes.length || !this.w || !this.h) return false;
    const pad = this.w < 500 ? 16 : 30;
    // labels are drawn in screen pixels, so their world width depends on the zoom: solve twice
    let k = this.view.k || 1;
    let box = null;
    for (let pass = 0; pass < 2; pass++) {
      let x0 = Infinity;
      let y0 = Infinity;
      let x1 = -Infinity;
      let y1 = -Infinity;
      for (const n of this.nodes) {
        const extra = n.kind === "ip" ? n.r : n.r + 6;
        const label = n.kind === "ip" ? 0 : (Math.min(26, n.label.length) * 6.2 + 8) / k;
        x0 = Math.min(x0, n.x - extra);
        y0 = Math.min(y0, n.y - extra - (n.kind === "ip" ? 0 : 6 / k));
        x1 = Math.max(x1, n.x + extra + label);
        y1 = Math.max(y1, n.y + extra);
      }
      const bw = Math.max(40, x1 - x0);
      const bh = Math.max(40, y1 - y0);
      k = clamp(Math.min((this.w - pad * 2) / bw, (this.h - pad * 2) / bh), 0.3, 1.9);
      box = { x0, y0, x1, y1 };
    }
    const tx = this.w / 2 - ((box.x0 + box.x1) / 2) * k;
    const ty = this.h / 2 - ((box.y0 + box.y1) / 2) * k;
    const v = this.view;
    if (instant) {
      v.k = k;
      v.x = tx;
      v.y = ty;
      return false;
    }
    const f = 0.12;
    v.k += (k - v.k) * f;
    v.x += (tx - v.x) * f;
    v.y += (ty - v.y) * f;
    return Math.abs(k - v.k) > 0.002 || Math.abs(tx - v.x) > 0.4 || Math.abs(ty - v.y) > 0.4;
  }

  _resize() {
    const w = Math.round(this.host.clientWidth);
    const h = Math.round(this.host.clientHeight);
    if (!w || !h) return;
    if (this.w && this.h && !this.autoFit) {
      // keep the same world point in the middle
      this.view.x += (w - this.w) / 2;
      this.view.y += (h - this.h) / 2;
    }
    this.w = w;
    this.h = h;
    if (this.autoFit) this._fit(true);
    this._draw();
  }

  /* --------------------------------------------------------------- drawing */

  _requestDraw() {
    if (this.drawQueued || this.raf || this.destroyed) return;
    this.drawQueued = requestAnimationFrame(() => {
      this.drawQueued = 0;
      this._draw();
    });
  }

  /** ids lit by the selection / list hover / node hover, plus the group of each. */
  _focus() {
    const accent = new Set();
    const group = this.lit || this.selected;
    if (group && this.byId.has(group)) {
      accent.add(group);
      this.adj.get(group).forEach((id) => accent.add(id));
    }
    const near = new Set();
    if (this.hovered) {
      near.add(this.hovered.id);
      this.adj.get(this.hovered.id)?.forEach((id) => near.add(id));
    }
    return { accent, near, group };
  }

  _draw() {
    if (this.destroyed) return;
    const { ctx, w, h } = setupCanvas(this.canvas, this.host.clientWidth, this.host.clientHeight);
    if (!w || !h) return;
    this.w = w;
    this.h = h;

    if (!this.nodes.length) {
      ctx.fillStyle = COLORS.label;
      ctx.font = FONT;
      ctx.textAlign = "center";
      ctx.fillText("No linked attackers yet", w / 2, h / 2);
      return;
    }

    const { k, x: ox, y: oy } = this.view;
    const { accent, near, group } = this._focus();
    const dimOthers = accent.size > 0 || near.size > 0;
    const sx = (n) => n.x * k + ox;
    const sy = (n) => n.y * k + oy;

    // links: grey first, then the lit ones on top
    ctx.lineCap = "round";
    const lit = [];
    for (const e of this.edges) {
      const inAccent = group && (e.source.id === group || e.target.id === group);
      const inNear = this.hovered && (e.source === this.hovered || e.target === this.hovered);
      if (inAccent || inNear) {
        lit.push([e, inAccent]);
        continue;
      }
      ctx.strokeStyle = `rgba(255,255,255,${dimOthers ? e.cfg.alpha * 0.45 : e.cfg.alpha})`;
      ctx.lineWidth = 1;
      ctx.setLineDash(e.cfg.dash || []);
      ctx.beginPath();
      ctx.moveTo(sx(e.source), sy(e.source));
      ctx.lineTo(sx(e.target), sy(e.target));
      ctx.stroke();
    }
    ctx.setLineDash([]);
    for (const [e, inAccent] of lit) {
      ctx.strokeStyle = inAccent ? "rgba(255,77,31,.62)" : "rgba(255,255,255,.42)";
      ctx.lineWidth = inAccent ? 1.4 : 1.2;
      ctx.beginPath();
      ctx.moveTo(sx(e.source), sy(e.source));
      ctx.lineTo(sx(e.target), sy(e.target));
      ctx.stroke();
    }

    // nodes
    const zr = clamp(Math.sqrt(k), 0.75, 1.35);
    const order = [...this.nodes].sort((a, b) => rank(a, accent, near) - rank(b, accent, near));
    for (const n of order) {
      const x = sx(n);
      const y = sy(n);
      const r = n.r * zr;
      const isAcc = accent.has(n.id);
      const isNear = near.has(n.id);
      const isHover = this.hovered === n;
      const faded = dimOthers && !isAcc && !isNear;
      ctx.globalAlpha = faded ? 0.28 : 1;

      if (isAcc || isHover) {
        ctx.save();
        ctx.shadowColor = isAcc ? COLORS.accentGlow : "rgba(255,255,255,.35)";
        ctx.shadowBlur = isHover ? 16 : 10;
      }
      if (n.kind === "ip") {
        ctx.fillStyle = isAcc ? COLORS.accent : isHover || isNear ? COLORS.gray[0] : COLORS.gray[2];
        ctx.beginPath();
        ctx.arc(x, y, isHover ? r + 1.5 : r, 0, Math.PI * 2);
        ctx.fill();
      } else {
        const stroke = isAcc ? COLORS.accent : isHover || isNear ? COLORS.gray[0] : COLORS.gray[1];
        ctx.fillStyle = isAcc ? "rgba(255,77,31,.18)" : "#141414";
        ctx.strokeStyle = stroke;
        ctx.lineWidth = isHover ? 2 : 1.5;
        shape(ctx, n.kind, x, y, r);
        ctx.fill();
        ctx.stroke();
        // inner pip makes the shape readable at small sizes
        ctx.fillStyle = stroke;
        ctx.beginPath();
        ctx.arc(x, y, Math.max(1.6, r * 0.28), 0, Math.PI * 2);
        ctx.fill();
      }
      if (isAcc || isHover) ctx.restore();
      ctx.globalAlpha = 1;
    }

    // group labels (always), with a dark halo so they stay readable over links
    ctx.font = FONT;
    ctx.textAlign = "left";
    ctx.textBaseline = "middle";
    ctx.lineJoin = "round";
    for (const n of this.nodes) {
      if (n.kind === "ip" || n === this.hovered) continue;
      const faded = dimOthers && !accent.has(n.id) && !near.has(n.id);
      const x = sx(n) + n.r * zr + 6;
      const y = sy(n);
      const text = n.label.length > 26 ? `${n.label.slice(0, 25)}…` : n.label;
      ctx.globalAlpha = faded ? 0.35 : 1;
      ctx.strokeStyle = "rgba(12,12,12,.9)";
      ctx.lineWidth = 3;
      ctx.strokeText(text, x, y);
      ctx.fillStyle = accent.has(n.id) ? "#ffb39e" : n.kind === "campaign" ? COLORS.text : COLORS.muted;
      ctx.fillText(text, x, y);
    }
    ctx.globalAlpha = 1;

    // hovered / tapped node: its label on a pill, drawn last
    if (this.hovered) {
      const n = this.hovered;
      const x = sx(n) + n.r * zr + 8;
      const y = sy(n);
      ctx.font = n.kind === "ip" ? MONO : FONT;
      const text = n.label;
      const tw = ctx.measureText(text).width;
      const bx = clamp(x, 4, Math.max(4, w - tw - 20));
      pill(ctx, bx - 7, y - 11, tw + 14, 22);
      ctx.fillStyle = "rgba(24,24,24,.94)";
      ctx.fill();
      ctx.strokeStyle = accent.has(n.id) ? "rgba(255,77,31,.6)" : "rgba(255,255,255,.18)";
      ctx.lineWidth = 1;
      ctx.stroke();
      ctx.fillStyle = COLORS.text;
      ctx.fillText(text, bx, y + 0.5);
    }
  }

  /* ----------------------------------------------------------- interaction */

  _world(clientX, clientY) {
    const r = this.canvas.getBoundingClientRect();
    const px = clientX - r.left;
    const py = clientY - r.top;
    return { px, py, x: (px - this.view.x) / this.view.k, y: (py - this.view.y) / this.view.k };
  }

  _hit(clientX, clientY, touch) {
    const p = this._world(clientX, clientY);
    const zr = clamp(Math.sqrt(this.view.k), 0.75, 1.35);
    const slop = (touch ? 14 : 5) / this.view.k;
    let best = null;
    let bestD = Infinity;
    for (const n of this.nodes) {
      const d = Math.hypot(n.x - p.x, n.y - p.y) - (n.r * zr) / this.view.k;
      if (d < slop && d < bestD) {
        best = n;
        bestD = d;
      }
    }
    return best;
  }

  _setHover(node, touch = false) {
    if (node === this.hovered && !touch) return;
    this.hovered = node;
    this.canvas.style.cursor = node ? "pointer" : this.pan ? "grabbing" : "grab";
    if (!node) {
      this.tip.hide();
    } else {
      this._showTip(node, touch);
    }
    this._requestDraw();
  }

  _showTip(node, touch) {
    const x = node.x * this.view.k + this.view.x;
    const y = node.y * this.view.k + this.view.y;
    const kind = (KIND[node.kind] || KIND.ip).name;
    const groups = [...(this.adj.get(node.id) || [])]
      .map((id) => this.byId.get(id))
      .filter((m) => m && m.kind !== "ip")
      .map((m) => m.label);
    const ips = [...(this.adj.get(node.id) || [])].filter((id) => this.byId.get(id)?.kind === "ip").length;
    const rows = [];
    if (node.kind === "ip") {
      if (groups.length) rows.push(`In ${escapeHtml(groups.slice(0, 3).join(", "))}${groups.length > 3 ? "…" : ""}`);
      if (node.weight > 1) rows.push(`${fmtNum(node.weight)} sessions`);
    } else {
      rows.push(`${fmtNum(ips)} attacker IP${ips === 1 ? "" : "s"}`);
      const why = node.meta.reasons || node.meta.traits;
      if (Array.isArray(why) && why.length) rows.push(escapeHtml(why.slice(0, 2).join(" · ")));
      if (node.kind === "server" && groups.length) rows.push(`used by ${escapeHtml(groups.join(", "))}`);
    }
    const action = node.kind === "ip" ? "details" : "highlight";
    const hint = touch ? `Tap again for ${action}` : `Click for ${action}`;
    const html = `<div class="t">${escapeHtml(kind)}</div>
      <div class="v cg-tip-title">${escapeHtml(node.label)}</div>
      ${rows.map((r) => `<div class="v cg-tip-row">${r}</div>`).join("")}
      <div class="t cg-tip-hint">${hint}</div>`;
    this.tip.show(x, y - node.r - 4, html, { below: y < 90 });
  }

  /** Zooms by f around a canvas point, with a short glide (instant with prefers-reduced-motion). */
  _zoomTo(px, py, f) {
    const k = clamp((this.zoom ? this.zoom.k : this.view.k) * f, ZOOM_MIN, ZOOM_MAX);
    this.autoFit = false;
    if (reducedMotion()) {
      this._zoomAt(px, py, k / this.view.k);
      return;
    }
    this.zoom = { px, py, k, t: this.zoom ? this.zoom.t : performance.now() };
    this._kick();
  }

  /** One frame of the glide. Same speed on 60 and 144 Hz screens. Returns true while still moving. */
  _zoomStep() {
    const z = this.zoom;
    const now = performance.now();
    const dt = clamp(now - z.t, 4, 50);
    z.t = now;
    const left = Math.log(z.k / this.view.k);
    const done = Math.abs(left) < 0.002;
    this._zoomAt(z.px, z.py, Math.exp(done ? left : left * (1 - Math.exp(-dt / 55))));
    if (done) this.zoom = null;
    return !done;
  }

  _zoomAt(px, py, f) {
    const v = this.view;
    const k = clamp(v.k * f, ZOOM_MIN, ZOOM_MAX);
    const wx = (px - v.x) / v.k;
    const wy = (py - v.y) / v.k;
    v.k = k;
    v.x = px - wx * k;
    v.y = py - wy * k;
    this.autoFit = false;
    if (this.hovered) this._showTip(this.hovered, false);
    this._requestDraw();
  }

  _bind() {
    const c = this.canvas;
    c.style.touchAction = "pan-y";

    // touchstart decides, before the browser does, whether this touch scrolls the page or moves the graph
    this._touchStart = (ev) => {
      if (ev.touches.length >= 2) {
        ev.preventDefault();
        return;
      }
      const t = ev.touches[0];
      if (t && this._hit(t.clientX, t.clientY, true)) ev.preventDefault();
    };
    this._touchMove = (ev) => {
      if (this.drag || this.pinch) ev.preventDefault();
    };
    c.addEventListener("touchstart", this._touchStart, { passive: false });
    c.addEventListener("touchmove", this._touchMove, { passive: false });

    this._down = (ev) => {
      if (ev.pointerType === "mouse" && ev.button !== 0) return;
      this.zoom = null;
      this.pointers.set(ev.pointerId, { x: ev.clientX, y: ev.clientY });
      const touch = ev.pointerType !== "mouse";
      if (this.pointers.size === 2) {
        // second finger: switch to pinch / two-finger pan
        if (this.drag) {
          this.drag.node.fx = null;
          this.drag.node.fy = null;
          this.drag = null;
        }
        this.pan = null;
        const [a, b] = [...this.pointers.values()];
        this.pinch = {
          d: Math.max(10, Math.hypot(a.x - b.x, a.y - b.y)),
          mid: this._world((a.x + b.x) / 2, (a.y + b.y) / 2),
          k: this.view.k,
        };
        this.autoFit = false;
        return;
      }
      if (this.pointers.size > 2) return;
      const hit = this._hit(ev.clientX, ev.clientY, touch);
      try {
        c.setPointerCapture(ev.pointerId);
      } catch (_) {
        /* ignore */
      }
      if (hit) {
        this.drag = { node: hit, sx: ev.clientX, sy: ev.clientY, moved: false, touch, id: ev.pointerId };
      } else {
        this.pan = { sx: ev.clientX, sy: ev.clientY, vx: this.view.x, vy: this.view.y, moved: false, touch };
        c.style.cursor = "grabbing";
      }
    };

    this._move = (ev) => {
      if (this.pointers.has(ev.pointerId)) this.pointers.set(ev.pointerId, { x: ev.clientX, y: ev.clientY });
      if (this.pinch && this.pointers.size >= 2) {
        const [a, b] = [...this.pointers.values()];
        const d = Math.max(10, Math.hypot(a.x - b.x, a.y - b.y));
        const r = c.getBoundingClientRect();
        const mx = (a.x + b.x) / 2 - r.left;
        const my = (a.y + b.y) / 2 - r.top;
        const k = clamp((this.pinch.k * d) / this.pinch.d, ZOOM_MIN, ZOOM_MAX);
        this.view.k = k;
        this.view.x = mx - this.pinch.mid.x * k;
        this.view.y = my - this.pinch.mid.y * k;
        this.tip.hide();
        this._requestDraw();
        return;
      }
      if (this.drag) {
        const dist = Math.hypot(ev.clientX - this.drag.sx, ev.clientY - this.drag.sy);
        if (!this.drag.moved && dist < TAP_SLOP) return;
        if (!this.drag.moved) {
          this.drag.moved = true;
          this.autoFit = false;
          this.tip.hide();
        }
        const p = this._world(ev.clientX, ev.clientY);
        const n = this.drag.node;
        n.fx = p.x;
        n.fy = p.y;
        n.x = p.x;
        n.y = p.y;
        this.alpha = Math.max(this.alpha, 0.25);
        if (this.hovered !== n) {
          this.hovered = n;
        }
        this._kick();
        this._requestDraw();
        return;
      }
      if (this.pan) {
        const dx = ev.clientX - this.pan.sx;
        const dy = ev.clientY - this.pan.sy;
        if (!this.pan.moved && Math.hypot(dx, dy) < TAP_SLOP) return;
        this.pan.moved = true;
        this.autoFit = false;
        this.view.x = this.pan.vx + dx;
        this.view.y = this.pan.vy + dy;
        if (this.hovered) this._setHover(null);
        this._requestDraw();
        return;
      }
      if (ev.pointerType === "mouse") this._setHover(this._hit(ev.clientX, ev.clientY, false));
    };

    this._up = (ev) => {
      this.pointers.delete(ev.pointerId);
      if (this.pinch) {
        if (this.pointers.size < 2) this.pinch = null;
        return;
      }
      if (this.drag) {
        const { node, moved, touch } = this.drag;
        node.fx = null;
        node.fy = null;
        this.drag = null;
        if (!moved) {
          if (!touch) {
            if (this.onNodeClick) this.onNodeClick(node);
          } else if (this.hovered === node) {
            this._setHover(null);
            if (this.onNodeClick) this.onNodeClick(node);
          } else {
            this._setHover(node, true);
          }
        } else if (touch) {
          this._setHover(null);
        } else {
          this._setHover(this._hit(ev.clientX, ev.clientY, false));
        }
        this._kick();
        return;
      }
      if (this.pan) {
        const { moved } = this.pan;
        this.pan = null;
        this.canvas.style.cursor = "grab";
        if (!moved) {
          if (this.hovered) this._setHover(null);
          if (this.onBackground) this.onBackground();
        }
      }
    };

    this._cancel = (ev) => {
      this.pointers.delete(ev.pointerId);
      if (this.drag) {
        this.drag.node.fx = null;
        this.drag.node.fy = null;
        this.drag = null;
      }
      this.pan = null;
      if (this.pointers.size < 2) this.pinch = null;
    };

    this._leave = (ev) => {
      if (ev.pointerType === "mouse" && !this.drag && !this.pan) this._setHover(null);
    };

    this._wheel = (ev) => {
      // Listens on the window, so it knows whether a gesture started on the graph or somewhere else on the page.
      const w = this.wheel;
      const pinch = ev.ctrlKey || ev.metaKey; // a trackpad pinch arrives as ctrl + wheel
      const over = ev.target === c;
      const fresh = ev.timeStamp - w.t > WHEEL_GAP_MS;
      w.t = ev.timeStamp;
      if (fresh || pinch) {
        const k = this.zoom ? this.zoom.k : this.view.k;
        const atLimit = ev.deltaY > 0 ? k <= ZOOM_MIN * 1.001 : k >= ZOOM_MAX * 0.999;
        w.mode = over && (pinch || !atLimit) ? "zoom" : "page";
      }
      if (!over || w.mode !== "zoom") return;
      ev.preventDefault();
      if (!ev.deltaY || this.drag || this.pan || this.pinch) return;
      const px = ev.deltaMode === 1 ? ev.deltaY * 33 : ev.deltaMode === 2 ? ev.deltaY * 100 : ev.deltaY;
      const p = this._world(ev.clientX, ev.clientY);
      this._zoomTo(p.px, p.py, Math.exp(-clamp(px, -100, 100) * (pinch ? 0.008 : 0.0022)));
    };

    this._dbl = (ev) => {
      if (!this._hit(ev.clientX, ev.clientY, false)) this.resetView();
    };

    c.addEventListener("pointerdown", this._down);
    c.addEventListener("pointermove", this._move);
    c.addEventListener("pointerup", this._up);
    c.addEventListener("pointercancel", this._cancel);
    c.addEventListener("pointerleave", this._leave);
    window.addEventListener("wheel", this._wheel, { passive: false, capture: true });
    c.addEventListener("dblclick", this._dbl);
  }
}

/* keep the old name working */
export { ForceGraph as CorrelationGraph };

function sameStructure(a, b) {
  try {
    const pa = JSON.parse(a);
    const pb = JSON.parse(b);
    return JSON.stringify(pa[0].map((n) => n[0])) === JSON.stringify(pb[0].map((n) => n[0])) && JSON.stringify(pa[1]) === JSON.stringify(pb[1]);
  } catch (_) {
    return false;
  }
}

function rank(n, accent, near) {
  if (accent.has(n.id)) return n.kind === "ip" ? 3 : 4;
  if (near.has(n.id)) return 2;
  return n.kind === "ip" ? 0 : 1;
}

function shape(ctx, kind, x, y, r) {
  ctx.beginPath();
  if (kind === "family") {
    const s = r * 0.92;
    const q = s * 0.45;
    ctx.moveTo(x - s + q, y - s);
    ctx.arcTo(x + s, y - s, x + s, y + s, q);
    ctx.arcTo(x + s, y + s, x - s, y + s, q);
    ctx.arcTo(x - s, y + s, x - s, y - s, q);
    ctx.arcTo(x - s, y - s, x + s, y - s, q);
    ctx.closePath();
  } else if (kind === "server") {
    const s = r * 1.15;
    ctx.moveTo(x, y - s);
    ctx.lineTo(x + s, y);
    ctx.lineTo(x, y + s);
    ctx.lineTo(x - s, y);
    ctx.closePath();
  } else {
    ctx.arc(x, y, r, 0, Math.PI * 2);
  }
}

function pill(ctx, x, y, w, h) {
  const r = h / 2;
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + w, y, x + w, y + h, r);
  ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r);
  ctx.arcTo(x, y, x + w, y, r);
  ctx.closePath();
}

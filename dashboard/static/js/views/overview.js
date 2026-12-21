/**
 * Overview page: hero number, protocol cards, alert volume, alerts by day/hour,
 * latest alerts, where attacks go (sankey), busiest hours (heatmap), malware,
 * top attackers and most tried logins.
 *
 * The page is built ONCE per visit (mountOverview) and every 4 s poll only
 * updates it in place (updateOverview): charts get .update() (they skip
 * unchanged data), text is written only when it changed. Nothing is rebuilt
 * with innerHTML on a poll, so nothing flickers, re-animates or jumps.
 *
 * Data: /api/v1/overview -> `insights` (services/overview_insights.py) plus the
 * older fields (stats, recent_alerts, honeytokens, counters). Every field is
 * optional: a missing one shows an empty state, never NaN or an error.
 */

import { inspectAttacker } from "../components/inspector.js";
import { capsuleBars, COLORS, countUp, heatmap, lineChart, sankey, sparkline } from "../core/chart.js";
import { asList, escapeHtml, fmtLocal, fmtNum, timeAgo } from "../core/escape.js";
import { findNewKeys } from "../core/fresh.js";
import { filterItems } from "../core/query.js";
import { rowKey } from "../core/selection.js";
import { store } from "../core/store.js";

export const OVERVIEW_ROW_LIMIT = 5;
const TOP_LIMIT = 5;

const PROTOS = [
  { key: "SSH", tag: "SSH", name: "SSH", q: "ssh" },
  { key: "TELNET", tag: "TEL", name: "Telnet", q: "telnet" },
  { key: "HTTP", tag: "WEB", name: "HTTP", q: "http" },
  { key: "FTP", tag: "FTP", name: "FTP", q: "ftp" },
];

const RANGES = [
  { id: "24h", label: "24h" },
  { id: "7d", label: "7d" },
  { id: "30d", label: "30d" },
  { id: "auto", label: "All" },
];

const DAYS_SHORT = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const SHA_RE = /^[0-9a-f]{64}$/;

/* ---------------------------------------------------------------------------
 * Module state (one Overview at a time)
 * ------------------------------------------------------------------------- */

let ui = null; // mounted page: elements + chart instances
let lastRows = [];
let unsubStore = null;
let rangeChoice = null; // user's pick in the 24h/7d/30d/All control (null = automatic)
let barPick = null; // start time (s) of the bar the user clicked (null = follow the latest)

export function destroyOverview() {
  if (unsubStore) {
    unsubStore();
    unsubStore = null;
  }
  if (!ui) return;
  for (const c of [ui.line, ui.bars, ui.heat, ui.sankey]) {
    try {
      if (c) c.destroy();
    } catch (err) {
      console.error("[overview] cleanup", err);
    }
  }
  ui = null;
}

export function getOverviewRows() {
  return lastRows;
}

/* ---------------------------------------------------------------------------
 * Small helpers
 * ------------------------------------------------------------------------- */

const n0 = (v) => {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
};
const plural = (n, one, many = `${one}s`) => `${fmtNum(n)} ${n === 1 ? one : many}`;
const obj = (v) => (v && typeof v === "object" && !Array.isArray(v) ? v : {});

function setText(el, text) {
  if (el && el.textContent !== text) el.textContent = text;
}

/** Writes innerHTML only when the markup changed (caller escapes!). */
function setHtml(el, html) {
  if (!el || el.__html === html) return false;
  el.innerHTML = html;
  el.__html = html;
  return true;
}

function toggle(el, show) {
  if (el && el.hidden === Boolean(show)) el.hidden = !show;
}

function dateOf(ts) {
  return new Date(n0(ts) * 1000);
}

// Intl formatters built once (toLocale*String with options builds a new one per call: slow on phones)
const CLOCK_FMT = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
const CLOCK_SEC_FMT = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
const DAY_FMT = new Intl.DateTimeFormat("en-GB", { month: "short", day: "numeric" });
const WEEKDAY_DAY_FMT = new Intl.DateTimeFormat("en-GB", { weekday: "short", month: "short", day: "numeric" });

function clock(ts, withSeconds = false) {
  return (withSeconds ? CLOCK_SEC_FMT : CLOCK_FMT).format(dateOf(ts));
}

function dayLabel(ts, weekday = false) {
  return (weekday ? WEEKDAY_DAY_FMT : DAY_FMT).format(dateOf(ts));
}

function sameLocalDay(a, b) {
  return dateOf(a).toDateString() === dateOf(b).toDateString();
}

function stepText(step) {
  const s = n0(step);
  if (s <= 0) return "";
  if (s === 1) return "per second";
  if (s < 60) return `every ${s} s`;
  if (s === 60) return "per minute";
  if (s < 3600) return `every ${s / 60} min`;
  if (s === 3600) return "per hour";
  if (s < 86400) return `every ${s / 3600} h`;
  if (s === 86400) return "per day";
  return `every ${Math.round(s / 86400)} days`;
}

function heldText(sec) {
  const s = Math.max(0, Math.round(n0(sec)));
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min${s % 60 ? ` ${s % 60} s` : ""}`;
  const h = Math.floor(m / 60);
  return `${h} h${m % 60 ? ` ${m % 60} min` : ""}`;
}

/** Delta chip markup for cur vs prev, or "" when it cannot be computed. */
function deltaChip(cur, prev) {
  const p = Number(prev);
  if (!Number.isFinite(p) || p <= 0) return "";
  const pct = Math.round(((n0(cur) - p) / p) * 100);
  if (pct === 0) return `<span class="chip flat">0%</span>`;
  const up = pct > 0;
  return `<span class="chip ${up ? "up" : "down"}" title="vs the previous 24 hours">${up ? "↑" : "↓"} ${fmtNum(Math.abs(pct))}%</span>`;
}

function applyFilter(expr, view = null) {
  store.setQuery(expr);
  const input = document.getElementById("dsl-query-input");
  if (input) input.value = expr;
  if (view) store.setView(view);
}

function ico(id) {
  return `<svg width="15" height="15" aria-hidden="true"><use href="#i-${id}"/></svg>`;
}

/* ---------------------------------------------------------------------------
 * Skeleton / offline (before the first data arrives)
 * ------------------------------------------------------------------------- */

function renderWaiting(container, state) {
  const offline = state.telemetry && state.telemetry.online === false && state.telemetry.error;
  const html = offline
    ? `<div class="ov-wait">
        <div class="card ov-offline">
          <div class="empty-state">
            <span class="empty-ic">${ico("alert")}</span>
            <b>Can't reach the threat engine</b>
            The dashboard keeps trying every few seconds. The numbers appear as soon as the engine answers.
          </div>
        </div>
      </div>`
    : `<div class="ov-wait" aria-busy="true" aria-label="Loading">
        <div class="ov-skel-hero"><div class="skel-line w-40"></div><div class="skeleton ov-skel-big"></div><div class="skel-line w-60"></div></div>
        <div class="skeleton-page">
          <div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div>
          <div class="skeleton wide"></div><div class="skeleton tall"></div>
        </div>
      </div>`;
  // also compare the DOM: another page may have replaced the content since the last call
  if (container.__ovWait !== html || !container.firstElementChild?.classList.contains("ov-wait")) {
    container.innerHTML = html;
    container.__ovWait = html;
  }
}

/* ---------------------------------------------------------------------------
 * Mount: build the page once
 * ------------------------------------------------------------------------- */

function protoCard(p, i) {
  return `
    <div class="card proto clickable" data-proto="${p.q}" role="button" tabindex="0" style="--i:${i}"
         aria-label="Show ${p.name} alerts">
      <div class="card-h"><span class="tag">${p.tag}</span>${p.name}</div>
      <div class="proto-row">
        <div class="proto-txt">
          <div class="card-v" data-f="count">0</div>
          <small><span data-f="delta"></span><span class="proto-sub" data-f="sub"></span></small>
        </div>
        <canvas class="spark" aria-hidden="true"></canvas>
      </div>
    </div>`;
}

function mountOverview(container) {
  container.__ovWait = null;
  container.innerHTML = `
    <div class="ov" id="ov-root">
      <section class="hero ov-hero">
        <div class="ov-hero-main">
          <div class="eyebrow" id="ov-eyebrow">Attacks</div>
          <div class="big"><span id="ov-big">0</span><span id="ov-delta"></span></div>
          <div class="subline">
            <span>Critical <i id="ov-crit">0</i></span>
            <span>Unique IPs <i id="ov-ips">0</i></span>
            <span>Logins accepted <i id="ov-logins">0</i></span>
          </div>
        </div>
        <div class="actions">
          <a class="btn primary" href="/api/v1/export/report.md" download>${ico("dl")}Export report</a>
          <button type="button" class="btn" data-act="blocklist">${ico("shield")}Block list</button>
          <button type="button" class="btn" data-act="replay" id="ov-replay">${ico("term")}Replay latest</button>
        </div>
      </section>

      <div id="ov-banner"></div>

      <section class="ov-protos snap-row" id="ov-protos">
        ${PROTOS.map(protoCard).join("")}
        <div class="card dashed clickable ov-tarpit" role="button" tabindex="0" style="--i:4" aria-label="Show tarpit sessions">
          <span class="plus">${ico("trap")}</span>
          <p id="ov-tarpit-text"></p>
        </div>
      </section>

      <section class="grid-asymmetric ov-row">
        <div class="card ov-volume" style="--i:5">
          <div class="card-h">Alert volume
            <div class="right">
              <div class="legend"><span><i style="background:${COLORS.line}"></i>All</span><span><i style="background:${COLORS.accent}"></i>High + critical</span></div>
              <div class="seg" id="ov-range" role="group" aria-label="Time range">
                ${RANGES.map((r) => `<button type="button" data-r="${r.id}">${r.label}</button>`).join("")}
              </div>
            </div>
          </div>
          <div class="ov-valrow"><span class="card-v" id="ov-vol-total">0</span><span class="card-sub" id="ov-vol-sub"></span></div>
          <div id="ov-line" class="ov-line"></div>
        </div>
        <div class="card ov-bars-card" style="--i:6">
          <div class="card-h"><span id="ov-bars-title">Alerts by day</span>
            <div class="right"><button type="button" class="ghost" data-nav="alerts">See all</button></div>
          </div>
          <div class="ov-valrow"><span class="card-v" id="ov-bars-total">0</span><span class="card-sub" id="ov-bars-sub"></span></div>
          <div id="ov-bars" class="ov-bars"></div>
          <div class="empty-state ov-empty" id="ov-bars-empty" hidden><b>No alerts yet</b>Bars appear with the first attack.</div>
        </div>
      </section>

      <section class="ov-grid3 ov-row">
        <div class="card ov-latest-card" style="--i:7">
          <div class="card-h">Latest alerts <div class="right"><button type="button" class="ghost" data-nav="alerts">See all</button></div></div>
          <table class="ov-latest" aria-label="Latest alerts"><tbody id="ov-latest"></tbody></table>
        </div>
        <div class="card ov-sankey-card" style="--i:8">
          <div class="card-h">Where attacks go <div class="right"><span class="ov-meta">protocol → stage</span></div></div>
          <div class="ov-valrow"><span class="card-v" id="ov-sankey-total">0</span><span class="card-sub">sessions</span></div>
          <div class="ov-sankey-box"><svg id="ov-sankey" role="img" aria-label="Sessions by protocol and how far they got"></svg></div>
          <div class="empty-state ov-empty" id="ov-sankey-empty" hidden><b>No sessions yet</b>Each session is drawn from its protocol to the deepest step it reached.</div>
        </div>
        <div class="card ov-heat-card" style="--i:9">
          <div class="card-h">Busiest hours <div class="right"><span class="ov-meta">your time</span></div></div>
          <div class="ov-valrow"><span class="card-v" id="ov-heat-top">—</span><span class="card-sub" id="ov-heat-sub"></span></div>
          <div id="ov-heat" class="ov-heat"></div>
          <div class="empty-state ov-empty" id="ov-heat-empty" hidden><b>Nothing yet</b>Busy hours show up after the first alerts.</div>
        </div>
      </section>

      <section class="ov-grid3 ov-row" id="ov-bottom">
        <div class="card" style="--i:10">
          <div class="card-h">Most active attackers <div class="right"><button type="button" class="ghost" data-nav="attackers">See all</button></div></div>
          <div class="ov-rank" id="ov-top-ips"></div>
        </div>
        <div class="card" style="--i:11">
          <div class="card-h">Most tried logins <div class="right"><span class="ov-meta">user : password</span></div></div>
          <div class="ov-rank" id="ov-top-creds"></div>
        </div>
        <div class="card" style="--i:12" id="ov-third">
          <div class="card-h"><span id="ov-third-title">Malware caught</span><div class="right"><span class="ov-meta" id="ov-third-meta"></span></div></div>
          <div id="ov-third-body"></div>
        </div>
      </section>
    </div>`;

  const $ = (sel) => container.querySelector(sel);
  const root = $("#ov-root");
  const u = {
    root,
    big: $("#ov-big"),
    eyebrow: $("#ov-eyebrow"),
    delta: $("#ov-delta"),
    crit: $("#ov-crit"),
    ips: $("#ov-ips"),
    logins: $("#ov-logins"),
    replay: $("#ov-replay"),
    banner: $("#ov-banner"),
    protoCards: PROTOS.map((p) => root.querySelector(`.proto[data-proto="${p.q}"]`)),
    tarpitText: $("#ov-tarpit-text"),
    range: $("#ov-range"),
    volTotal: $("#ov-vol-total"),
    volSub: $("#ov-vol-sub"),
    barsTitle: $("#ov-bars-title"),
    barsTotal: $("#ov-bars-total"),
    barsSub: $("#ov-bars-sub"),
    barsEmpty: $("#ov-bars-empty"),
    latest: $("#ov-latest"),
    sankeyTotal: $("#ov-sankey-total"),
    sankeyBox: root.querySelector(".ov-sankey-box"),
    sankeyEmpty: $("#ov-sankey-empty"),
    heatTop: $("#ov-heat-top"),
    heatSub: $("#ov-heat-sub"),
    heatEmpty: $("#ov-heat-empty"),
    topIps: $("#ov-top-ips"),
    topCreds: $("#ov-top-creds"),
    thirdTitle: $("#ov-third-title"),
    thirdMeta: $("#ov-third-meta"),
    thirdBody: $("#ov-third-body"),
    sparkSig: [],
    vol: null, // current volume series (for tooltips / click)
    barItems: [],
    heatRows: [],
    latestReplay: null,
    hoverIdx: -1,
    downHover: -1,
  };

  // Main line chart
  u.line = lineChart($("#ov-line"), {
    height: 250,
    heightSm: 200,
    scrubber: { max: 24 },
    series: [
      { key: "all", label: "alerts", color: COLORS.line, fill: true },
      { key: "hi", label: "high + critical", color: COLORS.accent },
    ],
    emptyText: "No alerts in this time range",
    pillLabel: (i) => pillLabel(u.vol, i),
    formatX: (i) => pointTitle(u.vol, i),
    tooltipHtml: (i) => volumeTip(u.vol, i),
    onHover: (i) => {
      u.hoverIdx = i;
    },
  });
  // Click a point -> Alerts page. On touch the first tap only shows the tooltip.
  const lineBox = u.line.el;
  lineBox.addEventListener("pointerdown", () => {
    u.downHover = u.hoverIdx;
  }, true);
  lineBox.addEventListener("click", (e) => {
    if (u.hoverIdx < 0 || !u.vol || !u.vol.count) return;
    if (e.pointerType && e.pointerType !== "mouse" && u.downHover !== u.hoverIdx) return;
    store.setView("alerts");
  });
  lineBox.style.cursor = "pointer";
  lineBox.title = "Click to open the alerts";

  // Capsule bars
  u.bars = capsuleBars($("#ov-bars"), [], {
    showCrit: false,
    onSelect: (i, item) => {
      barPick = item ? item.t : null;
      showBarValue(u, i);
    },
  });

  // Sankey: created with the first data (its default highlight depends on it)
  u.sankeySvg = $("#ov-sankey");
  u.sankey = null;

  // Heatmap 7 x 12 (two-hour blocks, local time)
  u.heat = heatmap($("#ov-heat"), [], {
    rowLabels: DAYS_SHORT,
    colLabels: Array.from({ length: 12 }, (_, c) => `${String(c * 2).padStart(2, "0")}:00`),
    hot: 3,
    tooltipHtml: (r, c, v) =>
      `<div class="t">${escapeHtml(DAYS_SHORT[r] || "")} · ${String(c * 2).padStart(2, "0")}:00–${String(c * 2 + 2).padStart(2, "0")}:00</div>` +
      `<div class="v">${escapeHtml(plural(v, "alert"))}</div>`,
  });

  bindStatic(u, container);
  return u;
}

function bindStatic(u, container) {
  const root = u.root;
  root.addEventListener("click", (e) => {
    const nav = e.target.closest("[data-nav]");
    if (nav) {
      store.setView(nav.dataset.nav);
      return;
    }
    const act = e.target.closest("[data-act]");
    if (act) {
      if (act.dataset.act === "blocklist") store.setView("defense");
      if (act.dataset.act === "replay" && u.latestReplay) store.openInspector("session", u.latestReplay, "replay");
      return;
    }
    const proto = e.target.closest(".proto[data-proto]");
    if (proto) {
      applyFilter(`proto:${proto.dataset.proto}`, "alerts");
      return;
    }
    if (e.target.closest(".ov-tarpit")) {
      store.setSessionFilter("tarpit");
      store.setView("sessions");
      return;
    }
    const filter = e.target.closest("[data-filter]");
    if (filter) {
      applyFilter(filter.dataset.filter, filter.dataset.target || null);
      return;
    }
    const ipEl = e.target.closest("[data-inspect-ip]");
    if (ipEl) {
      e.stopPropagation();
      inspectAttacker(ipEl.dataset.inspectIp);
      return;
    }
    const tr = e.target.closest("tr[data-row-idx]");
    if (tr) {
      const item = lastRows[Number(tr.dataset.rowIdx)];
      if (!item) return;
      store.set({ selectedKey: rowKey("overview", item) }, "selection");
      store.openInspector("alert", item, "summary");
    }
  });
  root.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const card = e.target.closest(".proto[data-proto], .ov-tarpit");
    if (!card || e.target !== card) return;
    e.preventDefault();
    card.click();
  });
  u.range.addEventListener("click", (e) => {
    const b = e.target.closest("button[data-r]");
    if (!b) return;
    rangeChoice = b.dataset.r;
    const st = store.get();
    if (st.data.overview) updateVolume(u, obj(st.data.overview.insights));
  });
  // Resizing to/from the phone layout changes how many sparkline pixels there are
  u.sparkRO = null;
}

/* ---------------------------------------------------------------------------
 * Line chart helpers
 * ------------------------------------------------------------------------- */

function pointTs(vol, i) {
  return n0(vol && vol.start) + i * n0(vol && vol.step);
}

function pillLabel(vol, i) {
  if (!vol || !vol.step) return "";
  const ts = pointTs(vol, i);
  const d = dateOf(ts);
  if (vol.step < 60) return `:${String(d.getSeconds()).padStart(2, "0")}`;
  if (vol.step < 3600) return `:${String(d.getMinutes()).padStart(2, "0")}`;
  if (vol.step < 86400) return String(d.getHours()).padStart(2, "0");
  return String(d.getDate());
}

function pointTitle(vol, i) {
  if (!vol || !vol.step) return "";
  const a = pointTs(vol, i);
  const b = a + vol.step;
  if (vol.step >= 86400) return vol.step === 86400 ? dayLabel(a, true) : `${dayLabel(a)} – ${dayLabel(b - 1)}`;
  const secs = vol.step < 60;
  const span = n0(vol.step) * (asList(vol.all).length || 1);
  const prefix = span >= 86400 || !sameLocalDay(a, Date.now() / 1000) ? `${dayLabel(a)}, ` : "";
  return `${prefix}${clock(a, secs)}–${clock(b, secs)}`;
}

function volumeTip(vol, i) {
  if (!vol) return null;
  const all = n0(asList(vol.all)[i]);
  const hi = n0(asList(vol.hi)[i]);
  return (
    `<div class="t">${escapeHtml(pointTitle(vol, i))}</div>` +
    `<div class="v"><span class="dot" style="background:${COLORS.line}"></span>${escapeHtml(plural(all, "alert"))}</div>` +
    `<div class="v"><span class="dot" style="background:${COLORS.accent}"></span>${escapeHtml(fmtNum(hi))} high + critical</div>`
  );
}

function updateVolume(u, ins) {
  const volumes = obj(ins.volume);
  const hasData = (id) => n0(obj(volumes[id]).count) > 0;
  let id = rangeChoice;
  if (!id || !volumes[id]) id = hasData("24h") ? "24h" : "auto";
  u.range.querySelectorAll("button[data-r]").forEach((b) => {
    const on = b.dataset.r === id;
    b.classList.toggle("on", on);
    b.setAttribute("aria-pressed", on ? "true" : "false");
  });
  const v = obj(volumes[id]);
  const all = asList(v.all).map(n0);
  const vol = { start: n0(v.start), step: n0(v.step), all, hi: asList(v.hi).map(n0), count: n0(v.count) };
  u.vol = vol;
  countUp(u.volTotal, vol.count, { key: "ov-vol-total" });
  let sub = "";
  if (vol.count && vol.step) {
    const a = vol.start;
    const b = vol.start + vol.step * all.length;
    const span = b - a;
    const range = span >= 86400 || !sameLocalDay(a, b) ? `${dayLabel(a)} – ${dayLabel(b - 1)}` : `${clock(a)} – ${clock(b)}`;
    sub = `${range} · ${stepText(vol.step)}`;
  } else if (!vol.count) {
    sub = id === "auto" ? "" : `nothing in the last ${id === "24h" ? "24 hours" : id === "7d" ? "7 days" : "30 days"}`;
  }
  setText(u.volSub, sub);
  // `labels` carry the bucket start so that a new range with the same numbers still redraws
  u.line.update({
    labels: vol.count ? all.map((_, i) => String(pointTs(vol, i))) : [],
    series: vol.count ? { all, hi: vol.hi } : { all: [], hi: [] },
  });
}

/* ---------------------------------------------------------------------------
 * Bars: by day (>= 2 days of data), by hour (>= 3 h) or in short steps
 * ------------------------------------------------------------------------- */

function localDayStart(ts) {
  const d = dateOf(ts);
  return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime() / 1000;
}

function buildBarItems(ins, wide) {
  const hours = asList(ins.hours).filter(Array.isArray);
  const first = Number(ins.first_ts);
  const last = Number(ins.last_ts);
  const now = n0(ins.now) || Date.now() / 1000;
  if (!Number.isFinite(first) || !Number.isFinite(last)) return { mode: "none", items: [] };
  const span = last - first;

  if (span >= 2 * 86400) {
    let endDay = localDayStart(now);
    if (now - last > 7 * 86400) endDay = localDayStart(last);
    const starts = [];
    for (let k = 6; k >= 0; k--) {
      const d = dateOf(endDay);
      starts.push(new Date(d.getFullYear(), d.getMonth(), d.getDate() - k).getTime() / 1000);
    }
    const items = starts.map((t, k) => ({ t, end: k < 6 ? starts[k + 1] : t + 86400 * 1.5, all: 0, crit: 0 }));
    for (const h of hours) {
      const ts = n0(h[0]);
      const it = items.find((x) => ts >= x.t && ts < x.end);
      if (it) {
        it.all += n0(h[1]);
        it.crit += n0(h[3]);
      }
    }
    return {
      mode: "day",
      items: items.map((x) => ({
        t: x.t,
        label: dateOf(x.t).toLocaleDateString("en-GB", { weekday: "short" }),
        value: x.all,
        crit: x.crit,
        title: `${dayLabel(x.t, true)}: ${plural(x.all, "alert")}, ${fmtNum(x.crit)} critical`,
        caption: dayLabel(x.t, true),
      })),
    };
  }

  if (span >= 3 * 3600) {
    const endH = Math.floor(last / 3600) * 3600;
    const items = [];
    for (let k = 11; k >= 0; k--) items.push({ t: endH - k * 3600, all: 0, crit: 0 });
    for (const h of hours) {
      const it = items.find((x) => x.t === n0(h[0]));
      if (it) {
        it.all += n0(h[1]);
        it.crit += n0(h[3]);
      }
    }
    return {
      mode: "hour",
      items: items.map((x) => ({
        t: x.t,
        label: `${String(dateOf(x.t).getHours()).padStart(2, "0")}h`,
        value: x.all,
        crit: x.crit,
        title: `${clock(x.t)}–${clock(x.t + 3600)}: ${plural(x.all, "alert")}, ${fmtNum(x.crit)} critical`,
        caption: `${sameLocalDay(x.t, now) ? "" : `${dayLabel(x.t)}, `}${clock(x.t)}–${clock(x.t + 3600)}`,
      })),
    };
  }

  const f = obj(ins.bars_fine);
  const step = n0(f.step);
  const all = asList(f.all).map(n0);
  const crit = asList(f.crit).map(n0);
  if (!step || !all.length) return { mode: "none", items: [] };
  const secs = step < 60;
  // "16:05" when the bars are wide enough, ":05" when they are not
  const roomy = (wide || 0) / Math.max(1, all.length) >= 46;
  return {
    mode: "fine",
    step,
    items: all.map((v, i) => {
      const t = n0(f.start) + i * step;
      return {
        t,
        label: secs
          ? `:${String(dateOf(t).getSeconds()).padStart(2, "0")}`
          : roomy
            ? clock(t)
            : `:${String(dateOf(t).getMinutes()).padStart(2, "0")}`,
        value: v,
        crit: crit[i] || 0,
        title: `${clock(t, secs)}–${clock(t + step, secs)}: ${plural(v, "alert")}, ${fmtNum(crit[i] || 0)} critical`,
        caption: `${clock(t, secs)}–${clock(t + step, secs)}`,
      };
    }),
  };
}

function showBarValue(u, i) {
  const it = u.barItems[i];
  countUp(u.barsTotal, it ? it.value : 0, { key: "ov-bars-total", duration: 500 });
  setText(u.barsSub, it ? `${it.caption}${it.crit ? ` · ${fmtNum(it.crit)} critical` : ""}` : "");
}

function updateBars(u, ins) {
  const { mode, items, step } = buildBarItems(ins, u.bars.el.parentElement.clientWidth);
  setText(
    u.barsTitle,
    mode === "day" ? "Alerts by day" : mode === "hour" ? "Alerts by hour" : mode === "fine" ? `Alerts ${stepText(step)}` : "Alerts by day"
  );
  const empty = !items.length || items.every((x) => !x.value);
  toggle(u.barsEmpty, empty);
  toggle(u.bars.el, !empty);
  u.barItems = items;
  u.bars.update(items.map(({ label, value, crit, title, t }) => ({ label, value, crit, title, t })));
  let sel = barPick !== null ? items.findIndex((x) => x.t === barPick) : -1;
  if (sel < 0) {
    barPick = null;
    // newest bar that has something in it
    for (let i = items.length - 1; i >= 0; i--) {
      if (items[i].value > 0) {
        sel = i;
        break;
      }
    }
    if (sel < 0) sel = items.length - 1;
  }
  u.bars.select(sel);
  showBarValue(u, sel);
}

/* ---------------------------------------------------------------------------
 * Heatmap: weekday x two-hour block, local time
 * ------------------------------------------------------------------------- */

function updateHeat(u, ins) {
  const m = Array.from({ length: 7 }, () => new Array(12).fill(0));
  const byHour = new Array(24).fill(0);
  let total = 0;
  for (const h of asList(ins.hours).filter(Array.isArray)) {
    const d = dateOf(h[0]);
    const v = n0(h[1]);
    if (!v) continue;
    m[(d.getDay() + 6) % 7][Math.floor(d.getHours() / 2)] += v;
    byHour[d.getHours()] += v;
    total += v;
  }
  toggle(u.heatEmpty, total === 0);
  toggle(u.heat.el, total > 0);
  u.heat.update(m);
  if (!total) {
    setText(u.heatTop, "—");
    setText(u.heatSub, "");
    return;
  }
  const top = byHour.indexOf(Math.max(...byHour));
  setText(u.heatTop, `${String(top).padStart(2, "0")}:00`);
  setText(u.heatSub, `${Math.round((byHour[top] / total) * 100)}% of alerts`);
}

/* ---------------------------------------------------------------------------
 * Sankey
 * ------------------------------------------------------------------------- */

function updateSankey(u, ins) {
  const sk = obj(ins.sankey);
  const left = asList(sk.left).map((n) => ({ label: String(obj(n).label ?? ""), value: n0(obj(n).value) }));
  const right = asList(sk.right).map((n) => ({ label: String(obj(n).label ?? ""), value: n0(obj(n).value) }));
  const flows = asList(sk.flows)
    .map((f) => ({ from: n0(obj(f).from), to: n0(obj(f).to), value: n0(obj(f).value) }))
    .filter((f) => f.value > 0);
  const total = n0(sk.total);
  const empty = !flows.length;
  toggle(u.sankeyEmpty, empty);
  toggle(u.sankeyBox, !empty);
  countUp(u.sankeyTotal, total, { key: "ov-sankey-total" });
  if (empty) return;
  const sig = JSON.stringify([left, right, flows]);
  if (sig === u.sankeySig) return;
  u.sankeySig = sig;
  // Default highlight: the deepest step most people reached (Download / Persist...). Hover takes over;
  // leaving the chart goes back to it. It is a creation option, so the chart is re-created only when it moves.
  let def = -1;
  for (const name of ["Download", "Persist", "Recon", "Login"]) {
    def = right.findIndex((n) => n.label === name);
    if (def >= 0) break;
  }
  if (!u.sankey || u.sankeyDefault !== def) {
    if (u.sankey) u.sankey.destroy();
    u.sankeyDefault = def;
    u.sankey = sankey(u.sankeySvg, { left, right, flows }, {
      height: 220,
      ...(def >= 0 ? { defaultHighlight: { side: "right", index: def } } : {}),
      formatValue: (v) => fmtNum(v),
    });
  } else {
    u.sankey.update({ left, right, flows });
  }
}

/* ---------------------------------------------------------------------------
 * Lists
 * ------------------------------------------------------------------------- */

function alertIcon(al) {
  const tags = asList(al.tags);
  const pd = obj(al.payload_details);
  if (tags.includes("MALWARE_HASH") || pd.extracted_url || al.event_type === "file_download") return "dl";
  if (al.credentials || al.event_type === "login_attempt") return "key";
  if (al.event_type === "command_exec" || pd.command) return "term";
  if (al.protocol === "HTTP") return "globe";
  return "alert";
}

const SEV_LABEL = { CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low", NONE: "Info" };
const PROTO_LABEL = { SSH: "SSH", TELNET: "Telnet", HTTP: "HTTP", FTP: "FTP", TCP_RAW: "Tarpit" };

function updateLatest(u, data, state) {
  const recent = asList(data.recent_alerts);
  const fresh = findNewKeys("overview", recent.map((a) => rowKey("overview", a)));
  const filtered = filterItems(recent, state.query, "alert").items;
  lastRows = filtered.slice(0, OVERVIEW_ROW_LIMIT);
  if (!lastRows.length) {
    setHtml(
      u.latest,
      `<tr class="ov-latest-empty"><td><div class="empty-state">${
        state.query ? "<b>No alerts match this search</b>Clear the search to see the newest alerts." : "<b>No alerts yet</b>New alerts show up here within seconds."
      }</div></td></tr>`
    );
    return;
  }
  const html = lastRows
    .map((al, idx) => {
      const key = rowKey("overview", al) || "";
      const sev = String(al.severity || "NONE").toUpperCase();
      const crit = sev === "CRITICAL";
      const sha = String(obj(al.payload_details).sha256 || "").toLowerCase();
      const right = SHA_RE.test(sha) ? `<span class="mono">${escapeHtml(`${sha.slice(0, 6)}…${sha.slice(-4)}`)}</span>` : escapeHtml(SEV_LABEL[sev] || sev);
      return `
        <tr class="ov-item ${key === state.selectedKey ? "selected" : ""} ${fresh.has(key) ? "is-new" : ""}" data-row-idx="${idx}" data-row-key="${escapeHtml(key)}">
          <td class="ov-ic-cell"><span class="ov-ic ${crit ? "crit" : ""}">${ico(alertIcon(al))}</span></td>
          <td class="ov-tx">
            <b title="${escapeHtml(al.alert_reason)}">${escapeHtml(al.alert_reason || "Alert")}</b>
            <small class="mono">${escapeHtml(al.source_ip || "")} · ${escapeHtml(PROTO_LABEL[al.protocol] || al.protocol || "")}</small>
          </td>
          <td class="ov-rt ${crit ? "crit" : ""}">${right}<small title="${escapeHtml(fmtLocal(al.timestamp))}">${escapeHtml(timeAgo(al.timestamp))}</small></td>
        </tr>`;
    })
    .join("");
  setHtml(u.latest, html);
}

function rankRows(items, labelKey, { clickIp = false, empty }) {
  const list = asList(items).filter((x) => x && x[labelKey] !== undefined && x[labelKey] !== null).slice(0, TOP_LIMIT);
  if (!list.length) return `<div class="empty-state">${empty}</div>`;
  const max = Math.max(1, ...list.map((x) => n0(x.count)));
  return list
    .map((item, i) => {
      const label = escapeHtml(item[labelKey]);
      const pct = Math.max(2, Math.round((n0(item.count) / max) * 100));
      const lab = clickIp
        ? `<button type="button" class="ov-rank-label mono clickable" data-inspect-ip="${label}" title="Open attacker details">${label}</button>`
        : `<span class="ov-rank-label mono" title="${label}">${label}</span>`;
      return `
        <div class="ov-rank-row ${i === 0 ? "first" : ""}">
          ${lab}
          <span class="ov-rank-track"><span class="ov-rank-fill" style="transform:scaleX(${(pct / 100).toFixed(3)})"></span></span>
          <span class="ov-rank-n">${fmtNum(item.count)}</span>
        </div>`;
    })
    .join("");
}

function malwareRows(mal) {
  const items = asList(obj(mal).items).filter((x) => x && typeof x === "object");
  return items
    .slice(0, 5)
    .map((it) => {
      const sha = String(it.sha256 || "").toLowerCase();
      const valid = SHA_RE.test(sha);
      const proto = PROTO_LABEL[String(it.protocol || "").toUpperCase()] || "";
      const meta = [plural(n0(it.count), "download"), n0(it.ips) ? plural(n0(it.ips), "IP") : "", proto].filter(Boolean).join(" · ");
      const hash = valid
        ? `<a class="ov-hash mono" href="https://www.virustotal.com/gui/file/${sha}" target="_blank" rel="noopener noreferrer" title="Look up ${sha} on VirusTotal">${sha.slice(0, 6)}…${sha.slice(-4)}<svg width="11" height="11" aria-hidden="true"><use href="#i-chev"/></svg></a>`
        : `<span class="ov-hash none" title="The engine saw the download command but did not store the file">no hash</span>`;
      return `
        <div class="ov-mal">
          <span class="ov-ic">${ico("dl")}</span>
          <div class="ov-tx"><b class="mono" title="${escapeHtml(it.url || it.name)}">${escapeHtml(it.name || "unknown file")}</b><small>${escapeHtml(meta)}</small></div>
          ${hash}
        </div>`;
    })
    .join("");
}

function updateBottom(u, data, ins) {
  const stats = obj(data.stats);
  setHtml(u.topIps, rankRows(stats.top_ips, "ip", { clickIp: true, empty: "<b>No attackers yet</b>" }));
  setHtml(u.topCreds, rankRows(stats.top_credentials, "credentials", { empty: "<b>No login attempts yet</b>" }));

  const mal = obj(ins.malware);
  const malItems = asList(mal.items);
  const countries = asList(stats.top_countries);
  if (malItems.length) {
    setText(u.thirdTitle, "Malware caught");
    setText(u.thirdMeta, `${plural(n0(mal.total), "download")}`);
    setHtml(u.thirdBody, `<div class="ov-mal-list">${malwareRows(mal)}</div>`);
  } else if (countries.length) {
    setText(u.thirdTitle, "Top countries");
    setText(u.thirdMeta, "");
    setHtml(u.thirdBody, `<div class="ov-rank">${rankRows(countries, "country", { empty: "<b>No location data</b>" })}</div>`);
  } else {
    setText(u.thirdTitle, "Malware caught");
    setText(u.thirdMeta, "");
    setHtml(
      u.thirdBody,
      `<div class="empty-state"><span class="empty-ic">${ico("dl")}</span><b>No downloads yet</b>Files that attackers try to fetch are listed here.</div>`
    );
  }
}

/* ---------------------------------------------------------------------------
 * Hero, protocol cards, tarpit, banner
 * ------------------------------------------------------------------------- */

function updateHero(u, data, ins) {
  const stats = obj(data.stats);
  const hero = obj(ins.hero);
  const has = ins.hero !== undefined && ins.hero !== null;
  const sev = obj(stats.alerts_by_severity);
  // The engine sends only its newest 500 alerts. When the whole history fits in the hero window,
  // its own totals (stats) are exact, so prefer them over what we counted from the sample.
  const firstSeen = stats.first_seen ? Date.parse(stats.first_seen) / 1000 : NaN;
  const whole = !has || hero.kind !== "24h" || (Number.isFinite(firstSeen) && firstSeen >= n0(ins.now) - 86400);
  const best = (mine, total) => (whole ? Math.max(n0(mine), n0(total)) : n0(mine));
  const count = best(has ? hero.count : 0, stats.total_alerts);
  let eyebrow = "Attacks · last 24 hours";
  if (!has || hero.kind !== "24h") {
    const since = Number.isFinite(firstSeen) ? firstSeen : n0(hero.start);
    eyebrow = count && since ? `Attacks · since ${dayLabel(since)}` : "Attacks · all time";
  }
  setText(u.eyebrow, eyebrow);
  countUp(u.big, count, { key: "ov-hero" });
  setHtml(u.delta, hero.prev ? deltaChip(count, obj(hero.prev).count) : "");
  countUp(u.crit, best(has ? hero.critical : 0, sev.CRITICAL), { key: "ov-hero-crit", duration: 600 });
  countUp(u.ips, best(has ? hero.ips : 0, stats.unique_attacker_ips), { key: "ov-hero-ips", duration: 600 });
  countUp(u.logins, has ? n0(hero.logins) : n0(obj(data.counters).successful_logins), { key: "ov-hero-logins", duration: 600 });

  const replay = ins.latest_replay && typeof ins.latest_replay === "object" ? ins.latest_replay : null;
  u.latestReplay = replay;
  const dis = replay ? "false" : "true";
  if (u.replay.getAttribute("aria-disabled") !== dis) u.replay.setAttribute("aria-disabled", dis);
  const tip = replay
    ? `Watch the newest session with commands: ${replay.source_ip || ""} (${PROTO_LABEL[replay.protocol] || replay.protocol || ""})`
    : "No session with commands yet";
  if (u.replay.title !== tip) u.replay.title = tip;
}

function protoSub(p, card) {
  const c = obj(card);
  if (!n0(c.count)) return "nothing yet";
  if (p.key === "TELNET" && n0(c.mirai)) return `${fmtNum(c.mirai)} Mirai hits`;
  if (p.key === "HTTP") return `${plural(n0(c.ips), "scanner")}`;
  if (n0(c.logins_tried)) return `${fmtNum(c.logins_tried)} logins tried`;
  return `${plural(n0(c.ips), "IP")}`;
}

function updateProtos(u, data, ins) {
  const cards = asList(ins.protocols);
  const byProto = obj(obj(data.stats).alerts_by_protocol);
  // read every sparkline size BEFORE writing to the cards: reading clientWidth after a write
  // forces a layout, once per card, on every 4 s refresh
  const sizes = u.protoCards.map((el) => {
    const c = el && el.querySelector("canvas");
    return c ? `${c.clientWidth}x${c.clientHeight}` : "";
  });
  PROTOS.forEach((p, i) => {
    const el = u.protoCards[i];
    if (!el) return;
    const card = obj(cards.find((c) => obj(c).key === p.key));
    const count = cards.length ? n0(card.count) : n0(byProto[p.key]);
    countUp(el.querySelector('[data-f="count"]'), count, { key: `ov-proto-${p.key}`, duration: 700 });
    const chip = deltaChip(count, card.prev);
    setHtml(el.querySelector('[data-f="delta"]'), chip);
    setText(el.querySelector('[data-f="sub"]'), protoSub(p, { ...card, count }));
    const spark = asList(card.spark).map(n0);
    const color = chip.includes("chip up") ? COLORS.up : chip.includes("chip down") ? COLORS.down : COLORS.line;
    const canvas = el.querySelector("canvas");
    const sig = `${color}|${spark.join(",")}|${sizes[i]}`;
    if (u.sparkSig[i] !== sig) {
      u.sparkSig[i] = sig;
      sparkline(canvas, spark.length ? spark : [0, 0], color);
    }
  });

  const tp = obj(ins.tarpit);
  const n = n0(tp.sessions);
  const ports = asList(tp.ports).map(n0).filter((x) => x > 0 && x < 65536);
  const portTxt = ports.length ? ` on port${ports.length > 1 ? "s" : ""} ${ports.slice(0, -1).join(", ")}${ports.length > 1 ? " and " : ""}${ports[ports.length - 1]}` : "";
  const html = n
    ? `<b>${escapeHtml(plural(n, "bot"))}</b> stuck in the tarpit${escapeHtml(portTxt)}, held for <b>${escapeHtml(heldText(tp.held_seconds))}</b> in total.`
    : `<b>No bots in the tarpit yet.</b> It holds bots that knock on ports with no real service, one byte at a time.`;
  setHtml(u.tarpitText, html);
}

function updateBanner(u, data) {
  const ht = asList(data.honeytokens);
  const html = ht.length
    ? `<div class="honeytoken-banner ov-banner">
        <span class="ov-ic crit">${ico("key")}</span>
        <div><strong>Decoy files were read ${escapeHtml(plural(ht.length, "time"))}.</strong>
        <span class="ov-banner-more">Someone opened a fake secret planted on the honeypot. That usually means a real person, not a bot.</span></div>
        <button type="button" class="btn sm" data-filter="has:honeytoken" data-target="alerts">Review</button>
      </div>`
    : "";
  setHtml(u.banner, html);
}

/* ---------------------------------------------------------------------------
 * Entry point (called on every store change for this page)
 * ------------------------------------------------------------------------- */

export function renderOverview(container, state) {
  if (!unsubStore) {
    // Offline before the first answer: swap the skeleton for a friendly message
    unsubStore = store.subscribe((st, reason) => {
      if (reason === "error" && st.view === "overview" && !st.data.overview && !ui) {
        const host = document.getElementById("workspace-main");
        if (host) renderWaiting(host, st);
      }
    });
  }

  const data = state.data.overview;
  if (!data) {
    if (ui) destroyOverview();
    lastRows = [];
    renderWaiting(container, state);
    return;
  }

  if (!ui || !container.contains(ui.root)) {
    if (ui) {
      const keep = unsubStore;
      unsubStore = null;
      destroyOverview();
      unsubStore = keep;
    }
    ui = mountOverview(container);
  }

  const ins = obj(data.insights);
  const steps = [
    () => updateHero(ui, data, ins),
    () => updateBanner(ui, data),
    () => updateProtos(ui, data, ins),
    () => updateVolume(ui, ins),
    () => updateBars(ui, ins),
    () => updateLatest(ui, data, state),
    () => updateSankey(ui, ins),
    () => updateHeat(ui, ins),
    () => updateBottom(ui, data, ins),
  ];
  // One broken widget must not blank the whole page
  for (const step of steps) {
    try {
      step();
    } catch (err) {
      console.error("[overview] widget failed", err);
    }
  }
}

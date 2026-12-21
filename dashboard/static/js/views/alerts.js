/**
 * Alerts page: every recent alert, searchable and sortable, with exports.
 *
 * Layout: header (title, count-up stat chips, quick filters, exports) + a small
 * alert-rate line + the table. On phones each row becomes a compact 2-line item
 * (severity dot + what happened / IP · protocol · age · score).
 *
 * The page skeleton is built once per visit; the 4 s poll only patches the
 * numbers, feeds the chart (which skips unchanged data) and rebuilds the table
 * body when its markup really changed, so nothing flickers and the selection,
 * hover and scroll position stay put.
 */

import { inspectAttacker } from "../components/inspector.js";
import { COLORS, fmt, lineChart } from "../core/chart.js";
import { asList, badgeProtocol, escapeHtml, fmtLocal, fmtNum, fmtShort, timeAgo } from "../core/escape.js";
import { findNewKeys, keepScroll } from "../core/fresh.js";
import { filterItems } from "../core/query.js";
import { rowKey } from "../core/selection.js";
import { store } from "../core/store.js";
import { bucketize, sevBadge, sevDot, setHtml, setStat, setTextIf, shortAgo, statChip, stepText, tagChip } from "./list-kit.js";

const PAGE_SIZE = 100;

let lastRows = [];
let shown = PAGE_SIZE;
let shownForQuery = "";
let rateChart = null;
let rateSig = "";

const QUICK = [
  { label: "All", dsl: "" },
  { label: "Critical", dsl: "sev:critical" },
  { label: "High & up", dsl: "sev:high+" },
  { label: "Logins", dsl: "has:creds" },
  { label: "Commands", dsl: "has:cmd" },
  { label: "Malware", dsl: "tag:malware_hash", title: "Alerts with the SHA-256 of a file the attacker downloaded" },
];

const PROTO_NAMES = { SSH: "SSH", TELNET: "Telnet", FTP: "FTP", HTTP: "HTTP", TCP_RAW: "Tarpit" };

export function destroyAlerts() {
  if (rateChart) {
    try {
      rateChart.destroy();
    } catch {
      // already gone
    }
  }
  rateChart = null;
  rateSig = "";
}

export function getAlertsRows() {
  return lastRows;
}

function sortAlerts(list, sortCfg) {
  const { key, dir } = sortCfg || { key: "timestamp", dir: "desc" };
  const mult = dir === "asc" ? 1 : -1;
  return [...list].sort((a, b) => {
    const va = a[key] ?? "";
    const vb = b[key] ?? "";
    if (typeof va === "number" && typeof vb === "number") return (va - vb) * mult;
    return String(va).localeCompare(String(vb)) * mult;
  });
}

/* ---------- Skeleton (built once per visit) ---------- */

function skeleton() {
  return `
    <div class="lists" id="al-root">
      <section class="lp-top">
        <div class="lp-intro">
          <div class="eyebrow">Everything the honeypot flagged</div>
          <div class="lp-title-row">
            <h1 class="page-title">Alerts</h1>
            <div class="lp-actions">
              <a class="btn sm" href="/api/v1/export/alerts.csv" download title="Download every alert as CSV"><svg aria-hidden="true"><use href="#i-dl"/></svg>CSV</a>
              <a class="btn sm ghost" href="/api/v1/export/alerts.json" download title="Download every alert as JSON">JSON</a>
            </div>
          </div>
          <div class="stat-chips">
            ${statChip("al-st-total", "total")}
            ${statChip("al-st-crit", "critical", { crit: true })}
            ${statChip("al-st-high", "high")}
            ${statChip("al-st-med", "medium")}
          </div>
        </div>
        <div class="card lp-rate" style="--i:1">
          <div class="card-h">
            <span>Alert rate</span>
            <span class="lp-rate-step mono" id="al-rate-step"></span>
            <div class="right legend">
              <span><i style="background:${COLORS.line}"></i>All</span>
              <span><i style="background:${COLORS.accent}"></i>High + critical</span>
            </div>
          </div>
          <div class="lp-rate-chart" id="al-rate"></div>
        </div>
      </section>

      <div class="lp-toolbar">
        <div class="seg lp-quick" role="tablist" aria-label="Quick filters" id="al-quick"></div>
        <span class="lp-count" id="al-count"></span>
      </div>

      <div class="panel lp-panel" style="--i:2">
        <div class="table-scroll bounded-lg" data-scroll-key="alerts-table" id="al-table"></div>
        <div id="al-foot"></div>
      </div>
    </div>`;
}

function bindSkeleton(root) {
  root.querySelector("#al-quick")?.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-preset]");
    if (!btn) return;
    const expr = btn.dataset.preset;
    store.setQuery(expr);
    const input = document.getElementById("dsl-query-input");
    if (input) input.value = expr;
  });

  const table = root.querySelector("#al-table");
  table?.addEventListener("click", (ev) => {
    const th = ev.target.closest("th[data-sort]");
    if (th) {
      store.setSort("alerts", th.dataset.sort);
      return;
    }
    const ip = ev.target.closest("[data-inspect-ip]");
    if (ip) {
      ev.stopPropagation();
      inspectAttacker(ip.dataset.inspectIp);
      return;
    }
    const tr = ev.target.closest("tbody tr[data-row-idx]");
    if (!tr) return;
    const item = lastRows[Number(tr.dataset.rowIdx)];
    if (!item) return;
    store.set({ selectedKey: rowKey("alerts", item) }, "selection");
    store.openInspector("alert", item, "summary");
  });

  root.querySelector("#al-foot")?.addEventListener("click", (ev) => {
    if (!ev.target.closest("#alerts-more")) return;
    shown += PAGE_SIZE;
    const host = root.parentElement;
    keepScroll(host, () => renderAlerts(host, store.get()));
  });
}

/* ---------- Chart ---------- */

function updateRate(root, all) {
  const box = root.querySelector("#al-rate");
  if (!box) return;
  const sig = `${all.length}|${all[0]?.alert_id || ""}|${all[all.length - 1]?.alert_id || ""}`;
  if (rateChart && sig === rateSig) return;
  rateSig = sig;

  const b = bucketize(
    all.map((a) => ({ ts: Date.parse(a.timestamp), hi: a.severity === "HIGH" || a.severity === "CRITICAL" })),
    40
  );
  if (!rateChart) {
    rateChart = lineChart(box, {
      height: 92,
      heightSm: 84,
      yTicks: 2,
      emptyText: "No alerts yet",
      series: [
        { key: "all", label: "alerts", color: COLORS.line, fill: true },
        { key: "hi", label: "high + critical", color: COLORS.accent },
      ],
      formatValue: (v, s) => `${fmt(v)} ${s.label}`,
    });
  }
  rateChart.update({ labels: b.labels, series: { all: b.all, hi: b.hi } });
  setTextIf(root.querySelector("#al-rate-step"), b.stepMs ? `per ${stepText(b.stepMs)}` : "");
}

/* ---------- Table ---------- */

function whatHappened(al) {
  const tags = asList(al.tags).filter((t) => t !== "WEB").slice(0, 2);
  return `<div class="wh"><span class="wh-t" title="${escapeHtml(al.alert_reason || "")}">${escapeHtml(al.alert_reason || "Alert")}</span>${tags.length ? `<span class="wh-tags">${tags.map(tagChip).join("")}</span>` : ""}</div>`;
}

function rowHtml(al, idx, selectedKey, fresh) {
  const key = rowKey("alerts", al) || "";
  const sev = String(al.severity || "NONE").toUpperCase();
  const proto = PROTO_NAMES[String(al.protocol || "").toUpperCase()] || String(al.protocol || "?");
  const reason = al.alert_reason || "Alert";
  return `
    <tr class="sev-row-${escapeHtml(sev)}${key === selectedKey ? " selected" : ""}${fresh.has(key) ? " is-new" : ""}" data-row-idx="${idx}" data-row-key="${escapeHtml(key)}">
      <td class="d-cell"><span class="time-cell" title="${escapeHtml(`${timeAgo(al.timestamp)} · ${fmtLocal(al.timestamp)}`)}">${escapeHtml(fmtShort(al.timestamp))}</span></td>
      <td class="d-cell">${sevBadge(sev)}</td>
      <td class="d-cell k-proto">${badgeProtocol(al.protocol)}</td>
      <td class="d-cell"><span class="ip-link" data-inspect-ip="${escapeHtml(al.source_ip)}">${escapeHtml(al.source_ip)}</span></td>
      <td class="d-cell wh-cell">${whatHappened(al)}</td>
      <td class="d-cell num mono">${fmtNum(al.score)}</td>
      <td class="m-cell">
        <div class="m-l1">${sevDot(sev)}<span class="m-title">${escapeHtml(reason)}</span></div>
        <div class="m-l2"><span class="mono">${escapeHtml(al.source_ip)}</span><span class="m-sep">·</span><span>${escapeHtml(proto)}</span><span class="m-sep">·</span><span>${escapeHtml(shortAgo(al.timestamp))}</span><span class="m-score mono">${fmtNum(al.score)}</span></div>
      </td>
    </tr>`;
}

function tableHtml(state, fresh, q) {
  const sortCfg = state.sort.alerts || { key: "timestamp", dir: "desc" };
  const th = (k, label, cls = "") =>
    `<th class="sortable ${cls} ${sortCfg.key === k ? (sortCfg.dir === "asc" ? "sort-asc" : "sort-desc") : ""}" data-sort="${k}">${label}</th>`;
  const body = lastRows.length
    ? lastRows.map((al, idx) => rowHtml(al, idx, state.selectedKey, fresh)).join("")
    : `<tr><td colspan="6" class="empty-state"><b>${q ? "No alerts match this filter" : "No alerts yet"}</b>${q ? "Try another quick filter or clear the search." : "They show up here a few seconds after an attack."}</td></tr>`;
  return `
    <table class="soc-table lp-table al-table">
      <thead><tr>
        ${th("timestamp", "Time", "c-time")}
        ${th("severity_rank", "Severity", "c-sev")}
        ${th("protocol", "Protocol", "c-proto k-proto")}
        ${th("source_ip", "Source IP", "c-ip")}
        <th>What happened</th>
        ${th("score", "Score", "num c-score")}
      </tr></thead>
      <tbody>${body}</tbody>
    </table>`;
}

/* ---------- Render ---------- */

export function renderAlerts(container, state) {
  const data = state.data.alerts;
  if (!data) {
    destroyAlerts();
    const offline = state.telemetry && state.telemetry.online === false;
    const html = offline
      ? `<div class="card lp-offline" data-wait="alerts-offline"><div class="empty-state"><b>Can't reach the threat engine</b>The alerts appear as soon as it answers. The dashboard keeps trying every few seconds.</div></div>`
      : `<div class="skeleton-page" data-wait="alerts-loading"><div class="skeleton wide"></div><div class="skeleton tall wide"></div></div>`;
    if (container.firstElementChild?.dataset.wait !== `alerts-${offline ? "offline" : "loading"}`) container.innerHTML = html;
    lastRows = [];
    return;
  }

  let root = container.querySelector("#al-root");
  if (!root) {
    destroyAlerts();
    container.innerHTML = skeleton();
    root = container.querySelector("#al-root");
    bindSkeleton(root);
  }

  if (state.query !== shownForQuery) {
    shown = PAGE_SIZE;
    shownForQuery = state.query;
  }

  const all = asList(data.alerts);
  const fresh = findNewKeys("alerts", all.map((a) => rowKey("alerts", a)));
  const { items: filtered } = filterItems(all, state.query, "alert");
  const sorted = sortAlerts(filtered, state.sort.alerts);
  lastRows = sorted.slice(0, shown);
  const q = state.query.trim();

  // Header numbers (count up only when they change)
  const sev = data.by_severity || {};
  setStat(root, "al-st-total", data.total ?? all.length);
  setStat(root, "al-st-crit", sev.CRITICAL || 0);
  setStat(root, "al-st-high", sev.HIGH || 0);
  setStat(root, "al-st-med", sev.MEDIUM || 0);

  setHtml(
    root.querySelector("#al-quick"),
    QUICK.map(
      (t) =>
        `<button class="${q === t.dsl ? "on" : ""}" data-preset="${escapeHtml(t.dsl)}" role="tab" aria-selected="${q === t.dsl}"${t.title ? ` title="${escapeHtml(t.title)}"` : ""}>${t.label}</button>`
    ).join("")
  );
  setTextIf(
    root.querySelector("#al-count"),
    sorted.length ? `${fmtNum(lastRows.length)} of ${fmtNum(sorted.length)}${q ? " matching" : ""}` : ""
  );

  updateRate(root, all);

  // Minute bucket so the "5m ago" ages on phones refresh once a minute
  const tableHost = root.querySelector("#al-table");
  setHtml(tableHost, tableHtml(state, fresh, q) + `<!--${Math.floor(Date.now() / 60000)}-->`);

  setHtml(
    root.querySelector("#al-foot"),
    sorted.length > lastRows.length
      ? `<div class="table-foot">
          <span>Showing ${fmtNum(lastRows.length)} of ${fmtNum(sorted.length)}</span>
          <button class="btn sm" id="alerts-more">Show ${fmtNum(Math.min(PAGE_SIZE, sorted.length - lastRows.length))} more</button>
        </div>`
      : sorted.length
      ? `<div class="table-foot"><span>${fmtNum(sorted.length)} alert${sorted.length === 1 ? "" : "s"}${q ? " match this filter" : " in the recent window"}</span></div>`
      : ""
  );
}

/**
 * Sessions page: one row per connection, with replay of what the attacker typed.
 * HTTP sessions have one session_id per TCP connection and no start/end events.
 * Tarpit (TCP_RAW) sessions only show in their own tab, so they never bury SSH / Telnet.
 *
 * Same structure as the Alerts page: a stable skeleton built once per visit, the poll
 * only patches numbers and the table body when its markup changed. On phones each row
 * is a compact 2-line item with a Replay button.
 */

import { inspectAttacker } from "../components/inspector.js";
import { asList, badgeProtocol, escapeHtml, fmtLocal, fmtNum, fmtShort, renderStagePips, timeAgo } from "../core/escape.js";
import { findNewKeys, keepScroll } from "../core/fresh.js";
import { filterItems } from "../core/query.js";
import { rowKey } from "../core/selection.js";
import { store } from "../core/store.js";
import { plural, sevDot, setHtml, setStat, setTextIf, shortAgo, statChip } from "./list-kit.js";

const PAGE_SIZE = 100;
const KIND_TABS = [
  { id: "all", label: "All" },
  { id: "interactive", label: "SSH · Telnet", title: "Shell sessions (SSH and Telnet)" },
  { id: "ftp", label: "FTP" },
  { id: "http", label: "HTTP" },
  { id: "tarpit", label: "Tarpit", title: "Bots held on ports with no real service" },
  { id: "no-scanners", label: "Hide web scanners" },
];
const PROTO_NAMES = { SSH: "SSH", TELNET: "Telnet", FTP: "FTP", HTTP: "HTTP", TCP_RAW: "Tarpit" };

let lastRows = [];
let shown = PAGE_SIZE;
let shownFor = "";

export function getSessionsRows() {
  return lastRows;
}

function sortSessions(list, sortCfg) {
  const { key, dir } = sortCfg || { key: "start", dir: "desc" };
  const mult = dir === "asc" ? 1 : -1;
  return [...list].sort((a, b) => {
    const va = a[key] ?? "";
    const vb = b[key] ?? "";
    if (typeof va === "number" && typeof vb === "number") return (va - vb) * mult;
    return String(va).localeCompare(String(vb)) * mult;
  });
}

function heldText(sec) {
  const s = Math.round(Number(sec) || 0);
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`;
  return `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`;
}

function durationText(s) {
  const d = s.duration_seconds;
  if (s.kind === "raw") return d === null || d === undefined ? "still held" : heldText(d);
  if (s.protocol === "HTTP") return d ? `${Number(d).toFixed(1)} s` : "1 request";
  if (d === null || d === undefined) return "still open";
  if (d < 60) return `${Number(d).toFixed(1)} s`;
  return `${Math.floor(d / 60)} min ${Math.round(d % 60)} s`;
}

function loginCell(s) {
  if (s.successful_login) {
    return `<span class="login-ok mono" title="Logged in as ${escapeHtml(s.successful_login)}"><i></i>${escapeHtml(s.successful_login)}</span>`;
  }
  const n = Number(s.login_attempts) || 0;
  return n ? `<span class="cell-muted">${plural(n, "try", "tries")}</span>` : `<span class="cell-faint">—</span>`;
}

function riskCell(v) {
  const n = Math.max(0, Math.min(100, Number(v) || 0));
  return `<span class="risk${n >= 80 ? " hot" : ""}"><span class="risk-bar"><i style="transform:scaleX(${(n / 100).toFixed(3)})"></i></span><b class="mono">${fmtNum(n)}</b></span>`;
}

/** One-line plain-English title for the phone card. */
function sessionTitle(s) {
  if (s.kind === "raw") {
    return `Tarpit${s.target_port ? ` :${s.target_port}` : ""}, held ${durationText(s)}`;
  }
  if (s.protocol === "HTTP") {
    const n = asList(s.http_requests).length;
    return n ? `${plural(n, "flagged web request", "flagged web requests")}` : "Web request";
  }
  const cmds = asList(s.commands).length;
  if (s.successful_login) return `Logged in as ${s.successful_login}${cmds ? `, ran ${plural(cmds, "command", "commands")}` : ""}`;
  const n = Number(s.login_attempts) || 0;
  if (n) return `Tried ${plural(n, "password", "passwords")}, none worked`;
  return "Connected, did nothing";
}

function actionFor(s) {
  if (s.kind === "raw") return { label: "Bytes", tab: "replay" };
  if (s.protocol === "HTTP") return asList(s.http_requests).length ? { label: "Requests", tab: "replay" } : null;
  return asList(s.commands).length ? { label: "Replay", tab: "replay" } : null;
}

function actionBtn(s, idx) {
  const a = actionFor(s);
  if (!a) return "";
  return `<button class="btn sm rp-open" data-replay-idx="${idx}" title="${a.label === "Replay" ? "Watch what it typed" : a.label === "Bytes" ? "What the bot sent" : "Requests it sent"}">${a.label === "Replay" ? '<svg aria-hidden="true"><use href="#i-play"/></svg>' : ""}${a.label}</button>`;
}

/* ---------- Skeleton ---------- */

function skeleton() {
  return `
    <div class="lists" id="se-root">
      <section class="lp-top single">
        <div class="lp-intro">
          <div class="eyebrow">Every connection, from first knock to last command</div>
          <div class="lp-title-row">
            <h1 class="page-title">Sessions</h1>
            <div class="lp-actions">
              <a class="btn sm" href="/api/v1/export/sessions.csv" download title="Download every session as CSV"><svg aria-hidden="true"><use href="#i-dl"/></svg>CSV</a>
              <a class="btn sm ghost" href="/api/v1/export/sessions.json" download title="Download every session as JSON">JSON</a>
            </div>
          </div>
          <div class="stat-chips">
            ${statChip("se-st-total", "stored")}
            ${statChip("se-st-login", "logged in", { crit: true })}
            ${statChip("se-st-cmds", "ran commands")}
            <span class="stat-chip tarpit-chip" id="se-tarpit" hidden></span>
          </div>
        </div>
      </section>

      <div id="se-note"></div>

      <div class="lp-toolbar">
        <div class="seg lp-quick" role="tablist" aria-label="Session type" id="se-tabs"></div>
        <span class="lp-count" id="se-count"></span>
      </div>

      <div class="panel lp-panel" style="--i:1">
        <div class="table-scroll bounded-lg" data-scroll-key="sessions-table" id="se-table"></div>
        <div id="se-foot"></div>
      </div>
      <p class="muted-note lp-note" id="se-help"></p>
    </div>`;
}

function bindSkeleton(root) {
  root.querySelector("#se-tabs")?.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-sfilter]");
    if (btn) store.setSessionFilter(btn.dataset.sfilter);
  });

  const open = (idx, tab) => {
    const item = lastRows[idx];
    if (!item) return;
    store.set({ selectedKey: rowKey("sessions", item) }, "selection");
    store.openInspector("session", item, tab);
  };

  root.querySelector("#se-table")?.addEventListener("click", (ev) => {
    const th = ev.target.closest("th[data-sort]");
    if (th) {
      store.setSort("sessions", th.dataset.sort);
      return;
    }
    const ip = ev.target.closest("[data-inspect-ip]");
    if (ip) {
      ev.stopPropagation();
      inspectAttacker(ip.dataset.inspectIp);
      return;
    }
    const rp = ev.target.closest("[data-replay-idx]");
    if (rp) {
      ev.stopPropagation();
      open(Number(rp.dataset.replayIdx), "replay");
      return;
    }
    const tr = ev.target.closest("tbody tr[data-row-idx]");
    if (tr) open(Number(tr.dataset.rowIdx), "summary");
  });

  root.querySelector("#se-foot")?.addEventListener("click", (ev) => {
    if (!ev.target.closest("#sessions-more")) return;
    shown += PAGE_SIZE;
    const host = root.parentElement;
    keepScroll(host, () => renderSessions(host, store.get()));
  });
}

/* ---------- Table ---------- */

function timeTd(iso) {
  return `<td class="d-cell"><span class="time-cell" title="${escapeHtml(`${timeAgo(iso)} · ${fmtLocal(iso)}`)}">${escapeHtml(fmtShort(iso))}</span></td>`;
}

function mobileCell(s, idx) {
  const proto = PROTO_NAMES[String(s.protocol || "").toUpperCase()] || String(s.protocol || "?");
  const risk = Math.max(0, Math.min(100, Number(s.risk_score) || 0));
  return `
    <td class="m-cell">
      <div class="m-l1">${sevDot(s.max_severity)}<span class="m-title">${escapeHtml(sessionTitle(s))}</span>${actionBtn(s, idx)}</div>
      <div class="m-l2"><span class="mono">${escapeHtml(s.source_ip)}</span><span class="m-sep">·</span><span>${escapeHtml(proto)}</span><span class="m-sep">·</span><span>${escapeHtml(durationText(s))}</span><span class="m-sep">·</span><span>${escapeHtml(shortAgo(s.start))}</span><span class="m-score mono" title="Risk">${fmtNum(risk)}</span></div>
    </td>`;
}

function rowHtml(s, idx, state, fresh, tarpitTab) {
  const key = rowKey("sessions", s) || "";
  const sev = String(s.max_severity || "NONE").toUpperCase();
  const cls = `sev-row-${escapeHtml(sev)}${key === state.selectedKey ? " selected" : ""}${fresh.has(key) ? " is-new" : ""}`;
  const ip = `<td class="d-cell"><span class="ip-link" data-inspect-ip="${escapeHtml(s.source_ip)}">${escapeHtml(s.source_ip)}</span></td>`;

  if (tarpitTab) {
    const sample = asList(s.raw_samples)[0];
    return `
      <tr class="${cls}" data-row-idx="${idx}" data-row-key="${escapeHtml(key)}">
        ${timeTd(s.start)}
        ${ip}
        <td class="d-cell mono k-port">${escapeHtml(s.target_port ?? "—")}</td>
        <td class="d-cell">${escapeHtml(durationText(s))}</td>
        <td class="d-cell mono cell-muted bytes-cell"><span title="${escapeHtml(sample || "")}">${sample ? escapeHtml(sample) : '<span class="cell-faint">sent nothing</span>'}</span></td>
        <td class="d-cell num">${riskCell(s.risk_score)}</td>
        <td class="d-cell act">${actionBtn(s, idx)}</td>
        ${mobileCell(s, idx)}
      </tr>`;
  }

  const cmds = asList(s.commands).length;
  const reqs = asList(s.http_requests).length;
  const cmdText = s.protocol === "HTTP" ? (reqs ? `${fmtNum(reqs)} req` : "—") : cmds ? fmtNum(cmds) : "—";
  return `
    <tr class="${cls}" data-row-idx="${idx}" data-row-key="${escapeHtml(key)}">
      ${timeTd(s.start)}
      ${ip}
      <td class="d-cell k-proto">${badgeProtocol(s.protocol)}</td>
      <td class="d-cell cell-muted k-dur">${escapeHtml(durationText(s))}</td>
      <td class="d-cell">${loginCell(s)}</td>
      <td class="d-cell num mono ${cmds || reqs ? "" : "cell-faint"}">${cmdText}</td>
      <td class="d-cell k-stages">${renderStagePips(s.stages)}</td>
      <td class="d-cell num">${riskCell(s.risk_score)}</td>
      <td class="d-cell act">${actionBtn(s, idx)}</td>
      ${mobileCell(s, idx)}
    </tr>`;
}

function tableHtml(state, fresh, tarpitTab) {
  const sortCfg = state.sort.sessions || { key: "start", dir: "desc" };
  const th = (k, label, cls = "") =>
    `<th class="sortable ${cls} ${sortCfg.key === k ? (sortCfg.dir === "asc" ? "sort-asc" : "sort-desc") : ""}" data-sort="${k}">${label}</th>`;
  const cols = tarpitTab ? 7 : 9;
  const empty = tarpitTab
    ? `<b>No bots in the tarpit yet</b>Bots that connect to ports 2323 or 7547 show up here.`
    : `<b>No sessions match this filter</b>Try another tab or clear the search.`;
  const body = lastRows.length
    ? lastRows.map((s, idx) => rowHtml(s, idx, state, fresh, tarpitTab)).join("")
    : `<tr><td colspan="${cols}" class="empty-state">${empty}</td></tr>`;

  const head = tarpitTab
    ? `<thead><tr>${th("start", "Started", "c-time")}${th("source_ip", "Source IP", "c-ip")}<th class="c-port k-port">Port</th>${th("duration_seconds", "Held for", "c-dur")}<th>First bytes</th>${th("risk_score", "Risk", "num c-risk")}<th class="c-act"></th></tr></thead>`
    : `<thead><tr>${th("start", "Started", "c-time")}${th("source_ip", "Source IP", "c-ip")}${th("protocol", "Protocol", "c-proto k-proto")}${th("duration_seconds", "Duration", "c-dur k-dur")}${th("login_attempts", "Logins", "c-login")}<th class="num c-cmds">Commands</th>${th("stage_count", "Stages", "c-stages k-stages")}${th("risk_score", "Risk", "num c-risk")}<th class="c-act"></th></tr></thead>`;

  return `<table class="soc-table lp-table se-table${tarpitTab ? " tp-table" : ""}">${head}<tbody>${body}</tbody></table>`;
}

/* ---------- Render ---------- */

export function renderSessions(container, state) {
  const data = state.data.sessions;
  if (!data) {
    const offline = state.telemetry && state.telemetry.online === false;
    const html = offline
      ? `<div class="card lp-offline" data-wait="sessions-offline"><div class="empty-state"><b>Can't reach the threat engine</b>The sessions appear as soon as it answers. The dashboard keeps trying every few seconds.</div></div>`
      : `<div class="skeleton-page" data-wait="sessions-loading"><div class="skeleton wide"></div><div class="skeleton tall wide"></div></div>`;
    if (container.firstElementChild?.dataset.wait !== `sessions-${offline ? "offline" : "loading"}`) container.innerHTML = html;
    lastRows = [];
    return;
  }

  let root = container.querySelector("#se-root");
  if (!root) {
    container.innerHTML = skeleton();
    root = container.querySelector("#se-root");
    bindSkeleton(root);
  }

  const filterId = `${state.sessionFilter}|${state.query}`;
  if (filterId !== shownFor) {
    shown = PAGE_SIZE;
    shownFor = filterId;
  }

  const all = asList(data.sessions);
  const fresh = findNewKeys("sessions", all.map((s) => rowKey("sessions", s)));
  const mode = KIND_TABS.some((t) => t.id === state.sessionFilter) ? state.sessionFilter : "all";
  const tarpitTab = mode === "tarpit";

  const tarpit = all.filter((s) => s.kind === "raw");
  let rows = tarpitTab ? tarpit : all.filter((s) => s.kind !== "raw");
  if (mode === "interactive") rows = rows.filter((s) => s.protocol === "SSH" || s.protocol === "TELNET");
  else if (mode === "ftp") rows = rows.filter((s) => s.protocol === "FTP");
  else if (mode === "http") rows = rows.filter((s) => s.protocol === "HTTP");
  else if (mode === "no-scanners") rows = rows.filter((s) => !s.is_web_scanner);

  const { items: filtered } = filterItems(rows, state.query, "session");
  const sorted = sortSessions(filtered, state.sort.sessions);
  lastRows = sorted.slice(0, shown);

  // Header numbers
  const loggedIn = all.filter((s) => s.successful_login).length;
  const withCmds = all.filter((s) => asList(s.commands).length > 0).length;
  setStat(root, "se-st-total", data.total ?? all.length);
  setStat(root, "se-st-login", loggedIn);
  setStat(root, "se-st-cmds", withCmds);

  const heldSec = tarpit.reduce((sum, s) => sum + (Number(s.duration_seconds) || 0), 0);
  const tp = root.querySelector("#se-tarpit");
  if (tp) {
    tp.hidden = !tarpit.length;
    setHtml(
      tp,
      tarpit.length
        ? `<b class="tnum">${fmtNum(tarpit.length)}</b><span class="sc-l">bot${tarpit.length === 1 ? "" : "s"} held for</span><b class="tnum">${escapeHtml(heldText(heldSec))}</b>`
        : ""
    );
    tp.title = "Bots kept busy in the tarpit, on ports with no real service";
  }

  const health = data.health || {};
  setHtml(
    root.querySelector("#se-note"),
    health.eviction_risk
      ? `<div class="honeytoken-banner"><div><strong>Session storage is almost full (${fmtNum(health.saturation_pct || 0)}%).</strong> Mostly HTTP scanners (${fmtNum(health.http_share_pct || 0)}%). Older sessions will be dropped first.</div></div>`
      : ""
  );

  setHtml(
    root.querySelector("#se-tabs"),
    KIND_TABS.map((t) => {
      const n = t.id === "tarpit" && tarpit.length ? ` <span class="seg-n">${fmtNum(tarpit.length)}</span>` : "";
      return `<button class="${mode === t.id ? "on" : ""}" data-sfilter="${t.id}" role="tab" aria-selected="${mode === t.id}"${t.title ? ` title="${escapeHtml(t.title)}"` : ""}>${t.label}${n}</button>`;
    }).join("")
  );
  setTextIf(root.querySelector("#se-count"), sorted.length ? `${fmtNum(lastRows.length)} of ${fmtNum(sorted.length)}` : "");

  setHtml(root.querySelector("#se-table"), tableHtml(state, fresh, tarpitTab) + `<!--${Math.floor(Date.now() / 60000)}-->`);

  setHtml(
    root.querySelector("#se-foot"),
    sorted.length > lastRows.length
      ? `<div class="table-foot">
          <span>Showing ${fmtNum(lastRows.length)} of ${fmtNum(sorted.length)}</span>
          <button class="btn sm" id="sessions-more">Show ${fmtNum(Math.min(PAGE_SIZE, sorted.length - lastRows.length))} more</button>
        </div>`
      : sorted.length > PAGE_SIZE
      ? `<div class="table-foot"><span>All ${fmtNum(sorted.length)} sessions shown</span></div>`
      : ""
  );

  setTextIf(
    root.querySelector("#se-help"),
    tarpitTab
      ? "The tarpit listens on ports with no real service (2323, 7547) and keeps every bot that connects busy, one byte every 10 seconds, for up to 10 minutes."
      : `Stages: connected, tried to log in, logged in, ran commands, downloaded files, set up persistence.${tarpit.length ? ` ${plural(tarpit.length, "tarpit session is", "tarpit sessions are")} in the Tarpit tab.` : ""}`
  );
}

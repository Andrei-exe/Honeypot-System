/**
 * Details panel (inspector): right-hand panel on desktop, bottom sheet on phones.
 * Kinds: alert / session / attacker / campaign / family / server / ip.
 * Every kind starts with a plain-English summary; raw data is one tab away.
 * Credentials are always shown apart from raw_data. All attacker text is escaped.
 *
 * ---------------------------------------------------------------------------
 * EXPORTS (other modules import these; keep the names stable)
 * ---------------------------------------------------------------------------
 * renderInspector()                 redraws the panel from store.inspector (main.js, on "inspector")
 * initInspectorResizer()            desktop drag-to-resize handle (main.js, once)
 * inspectAttacker(ip)               opens the attacker view for an IP (fetches /api/v1/attackers/<ip>)
 *
 * openAlert(id, tab = "summary") -> Promise<boolean>
 *     Opens an alert by alert_id / id. Looks in the loaded alerts, the overview's
 *     recent alerts and the open attacker, then fetches /api/v1/alerts if needed.
 *     tab: "summary" | "payload" | "raw". Resolves false (and shows a toast) if not found.
 *       openAlert(al.alert_id, "payload");
 *
 * openSession(id, tab = "summary") -> Promise<boolean>
 *     Opens a session by session_id (loaded sessions first, else fetches /api/v1/sessions).
 *     tab: "summary" | "replay" | "raw".
 *       openSession(sid, "replay");
 *
 * openNewestSession({ tab = "replay", withCommands = true } = {}) -> Promise<boolean>
 *     Opens the most recent session (by default the newest one where the attacker typed
 *     commands) — e.g. for a "Replay latest" button.
 *       openNewestSession();                 // newest session with commands, Replay tab
 *       openNewestSession({ withCommands: false, tab: "summary" });
 *
 * Polling: the panel is NOT redrawn by the 4 s poll. When fresh data arrives for the
 * alert / session that is open and its content really changed, the panel is refreshed
 * in place (same tab, same scroll position, replay keeps its place).
 */

import { api } from "../core/api.js";
import { COLORS, fmt, lineChart } from "../core/chart.js";
import {
  agoCell,
  asList,
  badgeProtocol,
  classifyCommand,
  copyText,
  escapeHtml,
  fmtLocal,
  fmtNum,
  shortId,
  showToast,
  stageLabel,
  timeAgo,
} from "../core/escape.js";
import { store } from "../core/store.js";
import { mountReplay, replayMarkup, stopReplay } from "./replay.js";

let maskPasswords = false;
let attackerRequest = 0;
let panelChart = null;
let lastPanelKey = "";

const SEV_NAMES = { CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low", NONE: "Info" };
const PROTO_NAMES = { SSH: "SSH", TELNET: "Telnet", FTP: "FTP", HTTP: "HTTP", TCP_RAW: "Tarpit" };
const KILL_STAGES = ["conectare", "incercare login", "login reusit", "comenzi", "descarcare", "persistenta"];

function maskVal(val) {
  if (!val) return "(empty)";
  return maskPasswords ? "•".repeat(Math.min(10, String(val).length)) : String(val);
}

function plural(n, one, many) {
  return `${fmtNum(n)} ${n === 1 ? one : many}`;
}

function sevKey(sev) {
  const s = String(sev || "NONE").toUpperCase();
  return SEV_NAMES[s] ? s : "NONE";
}

function protoName(p) {
  const k = String(p || "").toUpperCase();
  return PROTO_NAMES[k] || String(p || "?");
}

function sevPill(sev) {
  const s = sevKey(sev);
  return `<span class="sev-badge sev-${s}"><i></i>${SEV_NAMES[s]}</span>`;
}

function chip(text, cls = "") {
  return `<span class="i-chip ${cls}">${text}</span>`;
}

function tagChipHtml(tag) {
  const raw = String(tag || "").toUpperCase();
  const label = String(tag || "").toLowerCase().replace(/_/g, " ");
  const hot = raw === "AUTH_OK" || raw === "HONEYTOKEN" || raw === "COMPROMISED_AUTH";
  return chip(escapeHtml(label), hot ? "hot" : "");
}

/* ---------- Opening things (exports) ---------- */

export async function inspectAttacker(ip) {
  if (!ip) return;
  const req = ++attackerRequest;
  store.openInspector("attacker", { ip }, "summary", true);
  try {
    const detail = await api.getAttackerDetail(ip, false);
    if (req !== attackerRequest) return; // user already clicked another IP
    store.openInspector("attacker", detail, "summary", false);
  } catch (err) {
    if (req !== attackerRequest || (err && err.name === "AbortError")) return;
    store.openInspector("attacker", { ip, error: err.message || "Could not load this IP" }, "summary", false);
  }
}

function findAlertLocal(id) {
  const st = store.get();
  const pools = [
    asList(st.data.alerts && st.data.alerts.alerts),
    asList(st.data.overview && st.data.overview.recent_alerts),
    asList(st.inspector && st.inspector.kind === "attacker" && st.inspector.data && st.inspector.data.alerts),
    asList(st.inspector && st.inspector.kind === "session" && st.inspector.data && st.inspector.data.related_alerts),
  ];
  for (const list of pools) {
    const hit = list.find((a) => a && (a.alert_id === id || a.id === id));
    if (hit) return hit;
  }
  return null;
}

export async function openAlert(id, tab = "summary") {
  if (!id) return false;
  let item = findAlertLocal(id);
  if (!item) {
    try {
      const res = await api.getAlerts(false);
      store.setData("alerts", res);
      item = asList(res && res.alerts).find((a) => a && (a.alert_id === id || a.id === id)) || null;
    } catch (err) {
      if (err && err.name === "AbortError") item = findAlertLocal(id);
    }
  }
  if (!item) {
    showToast("That alert is no longer in the recent window", true);
    return false;
  }
  store.openInspector("alert", item, tab);
  return true;
}

async function loadSessions() {
  const st = store.get();
  const have = asList(st.data.sessions && st.data.sessions.sessions);
  if (have.length) return have;
  try {
    const res = await api.getSessions(500, false);
    store.setData("sessions", res);
    return asList(res && res.sessions);
  } catch {
    return asList(store.get().data.sessions && store.get().data.sessions.sessions);
  }
}

export async function openSession(id, tab = "summary") {
  if (!id) return false;
  let list = asList(store.get().data.sessions && store.get().data.sessions.sessions);
  let item = list.find((s) => s && s.session_id === id);
  if (!item) {
    try {
      const res = await api.getSessions(500, true);
      store.setData("sessions", res);
      list = asList(res && res.sessions);
    } catch {
      list = [];
    }
    item = list.find((s) => s && s.session_id === id);
  }
  if (!item) {
    showToast("That session is no longer stored", true);
    return false;
  }
  store.openInspector("session", item, tab);
  return true;
}

export async function openNewestSession({ tab = "replay", withCommands = true } = {}) {
  const list = await loadSessions();
  const pick = list
    .filter((s) => s && s.kind !== "raw" && (!withCommands || asList(s.commands).length > 0))
    .sort((a, b) => String(b.start || "").localeCompare(String(a.start || "")))[0];
  if (!pick) {
    showToast(withCommands ? "No session with commands yet" : "No sessions yet", true);
    return false;
  }
  store.openInspector("session", pick, tab);
  return true;
}

/* ---------- Resizer ---------- */

export function initInspectorResizer() {
  const resizer = document.getElementById("inspector-resizer");
  const pane = document.getElementById("inspector-pane");
  if (!resizer || !pane) return;

  let dragging = false;
  resizer.addEventListener("mousedown", (ev) => {
    dragging = true;
    resizer.classList.add("dragging");
    document.body.style.userSelect = "none";
    ev.preventDefault();
  });

  window.addEventListener("mousemove", (ev) => {
    if (!dragging) return;
    const nextW = Math.max(340, Math.min(window.innerWidth * 0.65, window.innerWidth - ev.clientX));
    pane.style.width = `${Math.round(nextW)}px`;
    pane.style.flexBasis = `${Math.round(nextW)}px`;
  });

  window.addEventListener("mouseup", () => {
    if (!dragging) return;
    dragging = false;
    resizer.classList.remove("dragging");
    document.body.style.userSelect = "";
  });
}

/* ---------- Building blocks ---------- */

function kv(rows) {
  return `<dl class="i-kv">${rows
    .filter(Boolean)
    .map(([k, v]) => `<div class="i-kv-row"><dt>${escapeHtml(k)}</dt><dd>${v}</dd></div>`)
    .join("")}</dl>`;
}

function section(title, inner, right = "") {
  return `<section class="i-sec"><div class="i-sec-h"><span>${escapeHtml(title)}</span>${right ? `<span class="i-sec-r">${right}</span>` : ""}</div>${inner}</section>`;
}

/** JSON with keys tinted. The text is escaped first; only spans are added. */
function prettyJson(obj) {
  let json;
  try {
    json = JSON.stringify(obj, null, 2);
  } catch {
    json = String(obj);
  }
  const html = escapeHtml(json)
    .replace(/^(\s*)(&quot;(?:[^&]|&(?!quot;))*?&quot;)(:)/gm, '$1<span class="j-k">$2</span>$3')
    .replace(/: (-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(,?)$/gm, ': <span class="j-n">$1</span>$2')
    .replace(/: (true|false|null)(,?)$/gm, ': <span class="j-b">$1</span>$2');
  return { json, html };
}

function rawTab(obj) {
  const { json, html } = prettyJson(obj);
  return `
    <div class="i-code-card">
      <div class="i-code-h"><span>Raw JSON</span><span class="i-code-meta mono">${fmtNum(json.length)} chars</span>
        <button class="btn sm" data-copy="${escapeHtml(json)}"><svg aria-hidden="true"><use href="#i-copy"/></svg>Copy</button></div>
      <pre class="i-code tall">${html}</pre>
    </div>`;
}

function credentialsBlock(creds, protocol) {
  if (!creds) return "";
  const ok = Boolean(creds.success);
  return `
    <div class="i-card creds ${ok ? "ok" : ""}">
      <div class="i-card-h">
        <span class="i-ic ${ok ? "crit" : ""}"><svg aria-hidden="true"><use href="#i-key"/></svg></span>
        <span>Login over ${escapeHtml(protoName(protocol) || "the network")} · ${ok ? '<b class="acc">accepted</b>' : "rejected"}</span>
        <span class="i-card-r">
          <button class="btn sm ghost" data-action="toggle-mask">${maskPasswords ? "Show" : "Hide"}</button>
          <button class="btn sm" data-copy="${escapeHtml(`${creds.username ?? ""}:${creds.password ?? ""}`)}">Copy</button>
        </span>
      </div>
      <div class="creds-grid">
        <span>Username</span><code>${escapeHtml(creds.username || "(empty)")}</code>
        <span>Password</span><code>${escapeHtml(maskVal(creds.password))}</code>
      </div>
    </div>`;
}

function ipLink(ip) {
  return `<span class="ip-link" data-inspect-ip="${escapeHtml(ip)}">${escapeHtml(ip)}</span>`;
}

function stageSteps(stages) {
  const set = new Set(asList(stages));
  let lastOn = -1;
  KILL_STAGES.forEach((st, i) => {
    if (set.has(st)) lastOn = i;
  });
  return `<ol class="i-steps">${KILL_STAGES.map((st, i) => {
    const on = set.has(st);
    return `<li class="${on ? "on" : ""}${on && i >= 4 ? " hot" : ""}${i === lastOn ? " last" : ""}"><i></i><span>${escapeHtml(stageLabel(st))}</span></li>`;
  }).join("")}</ol>`;
}

/* ---------- Alert ---------- */

const SHA256_RE = /^[0-9a-f]{64}$/;

/* SHA-256 of a file the attacker fetched. Links open in the browser only;
   the server never contacts VirusTotal / MalwareBazaar. */
function hashLinks(sha) {
  const h = String(sha || "").toLowerCase();
  if (!SHA256_RE.test(h)) return '<span class="cell-faint">—</span>';
  return `<div class="i-hash"><code>${escapeHtml(h)}</code>
      <div class="i-hash-links">
        <a class="btn sm" href="https://www.virustotal.com/gui/file/${h}" target="_blank" rel="noopener noreferrer">VirusTotal ↗</a>
        <a class="btn sm" href="https://bazaar.abuse.ch/sample/${h}/" target="_blank" rel="noopener noreferrer">MalwareBazaar ↗</a>
        <button class="btn sm ghost" data-copy="${h}">Copy</button>
      </div></div>`;
}

function alertStory(al) {
  const pd = al.payload_details || {};
  const ip = ipLink(al.source_ip);
  const proto = escapeHtml(protoName(al.protocol));
  const when = escapeHtml(timeAgo(al.timestamp));
  const c = al.credentials || null;
  switch (al.event_type) {
    case "login_attempt":
      if (c && c.success) return `${ip} logged in over ${proto} as <code>${escapeHtml(c.username || "?")}</code>, ${when}. The honeypot accepts weak passwords on purpose, so everything it did next was recorded.`;
      if (c) return `${ip} tried to log in over ${proto} as <code>${escapeHtml(c.username || "?")}</code>, ${when}, and was rejected.`;
      break;
    case "command_exec":
      return `${ip} typed a command in the fake ${proto} shell, ${when}.`;
    case "file_download":
      return `${ip} tried to download a file over ${proto}, ${when}. Nothing reached the internet: the honeypot blocks every outgoing connection.`;
    case "http_request":
      return `${ip} sent a web request${pd.http_path ? ` for <code>${escapeHtml(pd.http_path)}</code>` : ""}, ${when}.`;
    case "port_scan":
      return `${ip} knocked on port ${escapeHtml(al.target_port ?? "?")}${String(al.protocol).toUpperCase() === "TCP_RAW" ? " and got stuck in the tarpit" : ""}, ${when}.`;
    default:
      break;
  }
  return `From ${ip} over ${proto}, ${when}.`;
}

function alertBody(al, tab) {
  const pd = al.payload_details || {};
  if (tab === "raw") return rawTab(al);

  if (tab === "payload") {
    const rows = [
      ["Command", pd.command ? `<code class="wrap">${escapeHtml(pd.command)}</code>` : null],
      ["HTTP request", pd.http_path ? `<code class="wrap">${escapeHtml(`${pd.http_method || ""} ${pd.http_path}`)}</code>` : null],
      ["User agent", pd.http_user_agent ? `<span class="wrap">${escapeHtml(pd.http_user_agent)}</span>` : null],
      ["Download URL", pd.extracted_url ? `<code class="wrap">${escapeHtml(pd.extracted_url)}</code>` : null],
      ["File", pd.file_name ? `<code class="wrap">${escapeHtml(pd.file_name)}</code>` : '<span class="cell-faint">—</span>'],
      ["SHA-256", hashLinks(pd.sha256)],
    ].filter(([, v]) => v !== null);
    return `
      ${credentialsBlock(al.credentials, al.protocol)}
      <div class="i-card">${kv(rows)}</div>
      ${section(
        "Raw data",
        `<pre class="i-code">${pd.raw_data ? escapeHtml(pd.raw_data) : '<span class="cell-faint">(nothing captured)</span>'}</pre>`,
        pd.raw_data ? `<button class="btn sm ghost" data-copy="${escapeHtml(pd.raw_data)}">Copy</button>` : ""
      )}
    `;
  }

  const geo = al.geo ? [al.geo.country, al.geo.city].filter(Boolean).join(", ") : "";
  const sev = sevKey(al.severity);
  return `
    <div class="i-summary ${sev === "CRITICAL" ? "crit" : ""}">
      <div class="i-headline">${escapeHtml(al.alert_reason || "Alert")}</div>
      <p>${alertStory(al)}</p>
      <div class="i-chips">
        ${sevPill(sev)}
        ${badgeProtocol(al.protocol)}
        ${chip(`Score <b>${fmtNum(al.score)}</b>`)}
        ${al.technique ? chip(escapeHtml(al.technique), "mono") : ""}
        ${asList(al.tags).filter((t) => t !== "WEB").map(tagChipHtml).join("")}
      </div>
    </div>

    ${credentialsBlock(al.credentials, al.protocol)}

    ${
      pd.command
        ? `<div class="i-term">
            <div class="i-term-h"><span>Command typed</span><button class="btn sm ghost" data-copy="${escapeHtml(pd.command)}"><svg aria-hidden="true"><use href="#i-copy"/></svg>Copy</button></div>
            <div class="i-term-b flag-${classifyCommand(pd.command) || "none"}"><span class="rp-prompt">$ </span><span>${escapeHtml(pd.command)}</span></div>
          </div>`
        : ""
    }

    ${
      pd.sha256 && SHA256_RE.test(String(pd.sha256).toLowerCase())
        ? `<button class="i-link-row" data-tab-go="payload"><svg aria-hidden="true"><use href="#i-dl"/></svg><span>Downloaded file <code>${escapeHtml(shortId(String(pd.sha256), 12))}…</code></span><span class="cell-faint">SHA-256 · VirusTotal</span></button>`
        : ""
    }

    ${al.recommendation ? section("What to do", `<p class="i-p">${escapeHtml(al.recommendation)}</p>`) : ""}

    ${section(
      "Details",
      kv([
        ["When", escapeHtml(fmtLocal(al.timestamp))],
        ["Source", `${ipLink(al.source_ip)}${al.source_port ? `<span class="cell-faint mono">:${escapeHtml(al.source_port)}</span>` : ""}`],
        ["Target port", `<span class="mono">${escapeHtml(al.target_port ?? "—")}</span>`],
        al.session_id ? ["Session", `<button class="i-inline mono" data-open-session="${escapeHtml(al.session_id)}">${escapeHtml(shortId(al.session_id, 16))}</button>`] : null,
        al.technique ? ["MITRE", `<span class="mono">${escapeHtml(al.technique)}</span> · ${escapeHtml(al.technique_name || "")}${al.tactic ? ` <span class="cell-faint">(${escapeHtml(al.tactic)})</span>` : ""}`] : null,
        al.node_id ? ["Sensor", `<span class="mono">${escapeHtml(al.node_id)}</span>`] : null,
        geo ? ["Location", escapeHtml(geo)] : null,
      ])
    )}

    <div class="i-actions">
      <button class="btn sm" data-inspect-ip="${escapeHtml(al.source_ip)}"><svg aria-hidden="true"><use href="#i-user"/></svg>Attacker profile</button>
      ${al.session_id ? `<button class="btn sm" data-open-session="${escapeHtml(al.session_id)}" data-open-tab="replay"><svg aria-hidden="true"><use href="#i-term"/></svg>Session</button>` : ""}
      <button class="btn sm ghost" data-filter-query="ip:${escapeHtml(al.source_ip)}" data-filter-view="alerts">All alerts from this IP</button>
    </div>
  `;
}

/* ---------- Session ---------- */

function sessionStory(s) {
  if (s.kind === "raw") {
    const held = s.duration_seconds === null || s.duration_seconds === undefined
      ? "and is still being held"
      : `and held it for ${escapeHtml(String(Math.round(s.duration_seconds)))} s`;
    const port = s.target_port ? ` on port ${escapeHtml(String(s.target_port))}` : "";
    const sent = asList(s.raw_samples).length ? ", after it sent some bytes" : "";
    const url = asList(s.downloads).length ? ` <strong>It tried to download ${plural(asList(s.downloads).length, "file", "files")}.</strong>` : "";
    return `${ipLink(s.source_ip)} connected to the tarpit${port}${sent}. The tarpit answered one byte at a time ${held}.${url}`;
  }
  const parts = [`${ipLink(s.source_ip)} connected over ${escapeHtml(protoName(s.protocol))}`];
  if (s.protocol === "HTTP") {
    const n = asList(s.http_requests).length;
    if (n) parts.push(`sent ${plural(n, "flagged request", "flagged requests")}`);
  } else {
    if (s.login_attempts) parts.push(`tried ${plural(s.login_attempts, "password", "passwords")}`);
    if (s.successful_login) parts.push(`<strong>logged in as <code>${escapeHtml(s.successful_login)}</code></strong>`);
    const cmds = asList(s.commands).length;
    if (cmds) parts.push(`ran ${plural(cmds, "command", "commands")}`);
    const dl = asList(s.downloads).length;
    if (dl) parts.push(`<strong>tried to download ${plural(dl, "file", "files")}</strong>`);
  }
  if (s.honeytoken_hit) parts.push(`<strong>read a decoy secret</strong>`);
  const last = parts.pop();
  return parts.length ? `${parts.join(", ")} and ${last}.` : `${last}.`;
}

function sessionBody(s, tab) {
  if (tab === "raw") return rawTab(s);

  if (tab === "replay") {
    if (s.protocol === "HTTP") {
      const reqs = asList(s.http_requests);
      if (!reqs.length) return `<div class="empty-state"><b>No flagged requests</b>This connection sent nothing suspicious.</div>`;
      return reqs
        .map(
          (r, i) => `
          <div class="i-card http-req">
            <div class="i-card-h"><code class="wrap">${i + 1}. ${escapeHtml(r.method || "GET")} ${escapeHtml(r.path || "/")}</code><span class="i-card-r">${sevPill(r.severity)}</span></div>
            <div class="cell-faint i-small">${escapeHtml(fmtLocal(r.timestamp))}${r.user_agent ? ` · ${escapeHtml(r.user_agent)}` : ""}</div>
            <p class="i-p">${escapeHtml(r.reason)}</p>
            ${credentialsBlock(r.credentials, "HTTP")}
            ${r.raw_data ? `<pre class="i-code">${escapeHtml(r.raw_data)}</pre>` : ""}
          </div>`
        )
        .join("");
    }

    return `
      ${replayMarkup(s)}
      ${asList(s.downloads).length ? section("Files it tried to download", `<pre class="i-code">${escapeHtml(asList(s.downloads).join("\n"))}</pre>`) : ""}
      <p class="i-note">${
        s.kind === "raw"
          ? "These are the first bytes the bot sent, escaped so nothing in them can run."
          : "The honeypot records what was typed, not what the shell answered, so the grey ↳ lines show what was detected instead. Marked lines: orange = decoy secret, bright = download or botnet, faint = crypto-miner checks."
      }</p>
    `;
  }

  const related = asList(s.related_alerts);
  const cmds = asList(s.commands);
  const hasReplay = cmds.length || s.kind === "raw" || asList(s.http_requests).length;
  return `
    <div class="i-summary ${s.successful_login || s.honeytoken_hit ? "crit" : ""}">
      <p class="i-story">${sessionStory(s)}</p>
      <div class="i-chips">
        ${sevPill(s.max_severity)}
        ${badgeProtocol(s.protocol)}
        ${chip(`Risk <b>${fmtNum(s.risk_score)}</b>/100`)}
        ${asList(s.family_labels).map((f) => chip(escapeHtml(f))).join("")}
      </div>
      ${hasReplay ? `<button class="btn sm primary i-cta" data-tab-go="replay"><svg aria-hidden="true"><use href="#i-play"/></svg>${s.protocol === "HTTP" ? "See requests" : s.kind === "raw" ? "See the bytes" : `Replay ${plural(cmds.length, "command", "commands")}`}</button>` : ""}
    </div>

    ${s.kind === "raw" ? "" : section("How far it got", stageSteps(s.stages))}

    ${section(
      "Details",
      kv([
        ["Started", escapeHtml(fmtLocal(s.start))],
        ["Ended", s.end ? escapeHtml(fmtLocal(s.end)) : '<span class="cell-faint">still open</span>'],
        ["Duration", s.duration_label ? `<span class="mono">${escapeHtml(s.duration_label)}</span>` : "—"],
        ["Source", ipLink(s.source_ip)],
        s.target_port ? ["Target port", `<span class="mono">${escapeHtml(s.target_port)}</span>`] : null,
        ["Session ID", `<code>${escapeHtml(s.session_id)}</code>`],
      ])
    )}

    ${
      asList(s.passwords).length
        ? section(
            `Passwords tried (${fmtNum(asList(s.passwords).length)})`,
            `<div class="i-chips">${asList(s.passwords).slice(0, 60).map((p) => chip(escapeHtml(maskVal(p)), "mono")).join("")}</div>`,
            `<button class="btn sm ghost" data-action="toggle-mask">${maskPasswords ? "Show" : "Hide"}</button>`
          )
        : ""
    }

    ${
      related.length
        ? section(
            `Alerts in this session (${fmtNum(related.length)})`,
            `<div class="i-list">${related
              .slice(0, 15)
              .map(
                (a) => `<button class="i-li" data-open-alert="${escapeHtml(a.alert_id || a.id || "")}">
                  <span class="sev-dot sev-${sevKey(a.severity)}"></span><span class="i-li-t">${escapeHtml(a.alert_reason)}</span><span class="i-li-r mono">${fmtNum(a.score)}</span></button>`
              )
              .join("")}</div>`
          )
        : ""
    }

    <div class="i-actions">
      <button class="btn sm" data-inspect-ip="${escapeHtml(s.source_ip)}"><svg aria-hidden="true"><use href="#i-user"/></svg>Attacker profile</button>
      <button class="btn sm ghost" data-filter-query="sid:${escapeHtml(s.session_id)}" data-filter-view="alerts">Its alerts</button>
    </div>
  `;
}

/* ---------- Attacker ---------- */

function scoreRing(score, sev) {
  const v = Math.max(0, Number(score) || 0);
  // saturating scale: 100 -> 50 %, 300 -> 75 %, never quite full
  const f = v / (v + 100);
  const r = 26;
  const c = 2 * Math.PI * r;
  const hot = sevKey(sev) === "CRITICAL";
  return `<svg class="i-ring${hot ? " hot" : ""}" viewBox="0 0 64 64" aria-hidden="true">
      <circle class="trk" cx="32" cy="32" r="${r}"/>
      <circle class="val" cx="32" cy="32" r="${r}" stroke-dasharray="${(f * c).toFixed(2)} ${c.toFixed(2)}" transform="rotate(-90 32 32)"/>
    </svg>`;
}

function campaignsFor(ip) {
  const camp = store.get().data.campaigns;
  return asList(camp && camp.campaigns)
    .map((c, idx) => ({ c, idx }))
    .filter(({ c }) => asList(c.ips).includes(ip));
}

function attackerBody(detail, tab, loading) {
  if (loading) {
    return `<div class="i-loading"><div class="skel-line w-80"></div><div class="skel-line w-60"></div><div class="skel-line w-40"></div><div class="cell-faint">Loading ${escapeHtml(detail.ip)}…</div></div>`;
  }
  if (detail.error) {
    return `<div class="error-panel"><h3>Could not load this IP</h3><p>${escapeHtml(detail.error)}</p></div>`;
  }
  const p = detail.profile || {};
  const ip = p.ip || detail.ip || "";
  if (tab === "raw") return rawTab(detail);

  if (tab === "activity") {
    const cmds = asList(p.commands);
    const creds = asList(detail.credentials_seen);
    return `
      ${section(
        `Logins tried (${fmtNum(creds.length)})`,
        creds.length
          ? `<div class="i-card flush"><table class="i-table"><thead><tr><th>User</th><th>Password</th><th>Result</th></tr></thead><tbody>
              ${creds
                .map(
                  (c) => `<tr><td class="mono">${escapeHtml(c.username)}</td><td class="mono">${escapeHtml(maskVal(c.password))}</td>
                  <td>${c.success ? '<span class="sev-badge sev-CRITICAL"><i></i>Accepted</span>' : '<span class="cell-faint">Rejected</span>'}</td></tr>`
                )
                .join("")}
            </tbody></table></div>`
          : `<p class="i-note">None recorded.</p>`,
        creds.length ? `<button class="btn sm ghost" data-action="toggle-mask">${maskPasswords ? "Show" : "Hide"}</button>` : ""
      )}
      ${section(
        `Commands (${fmtNum(cmds.length)})`,
        cmds.length ? `<pre class="i-code">${escapeHtml(cmds.join("\n"))}</pre>` : `<p class="i-note">None recorded.</p>`,
        cmds.length ? `<button class="btn sm ghost" data-copy="${escapeHtml(cmds.join("\n"))}">Copy</button>` : ""
      )}
      ${asList(detail.user_agents).length ? section("HTTP user agents", `<pre class="i-code">${escapeHtml(asList(detail.user_agents).join("\n"))}</pre>`) : ""}
    `;
  }

  const okLogins = asList(p.successful_logins).length;
  const geo = p.geo ? [p.geo.country, p.geo.city].filter(Boolean).join(", ") : "";
  const story = [
    `First seen ${escapeHtml(timeAgo(p.first_seen))}, last seen ${escapeHtml(timeAgo(p.last_seen))}.`,
    `${plural(p.total_alerts || 0, "alert", "alerts")} across ${plural(p.sessions || 0, "session", "sessions")}.`,
    p.login_attempts ? `Tried ${plural(p.login_attempts, "login", "logins")}${okLogins ? `, <strong>${plural(okLogins, "worked", "worked")}</strong>` : ", none worked"}.` : "",
    p.journey && p.journey.type && p.journey.type !== "unknown" ? `Behaves like a <strong>${escapeHtml(String(p.journey.type).replace(/_/g, " "))}</strong>.` : "",
  ]
    .filter(Boolean)
    .join(" ");
  const sev = p.overall_severity || p.worst_severity;
  const camps = campaignsFor(ip);
  const fams = asList(detail.families);
  const buckets = asList(detail.timeline && detail.timeline.buckets);
  const block = `iptables -I INPUT 1 -s ${ip} -j DROP`;

  return `
    <div class="i-summary att ${sevKey(sev) === "CRITICAL" ? "crit" : ""}">
      <div class="att-top">
        <div class="att-ring">${scoreRing(p.threat_score, sev)}<b class="tnum">${fmtNum(p.threat_score)}</b><small>score</small></div>
        <div class="att-meta">
          <div class="i-chips">${sevPill(sev)}${asList(p.protocols).map(badgeProtocol).join("")}</div>
          <div class="att-nums">
            <span><b class="tnum">${fmtNum(p.total_alerts || 0)}</b> alerts</span>
            <span><b class="tnum">${fmtNum(p.sessions || 0)}</b> sessions</span>
            <span><b class="tnum ${okLogins ? "acc" : ""}">${fmtNum(okLogins)}</b> logins</span>
          </div>
        </div>
      </div>
      <p class="i-story">${story}</p>
      ${
        fams.length || camps.length
          ? `<div class="i-chips">${camps
              .map(({ c, idx }) => `<button class="i-chip btn-chip hot" data-open-campaign="${idx}">Campaign ${idx + 1} · ${fmtNum(c.size || asList(c.ips).length)} IPs</button>`)
              .join("")}${fams.map((f) => chip(escapeHtml(f))).join("")}</div>`
          : ""
      }
    </div>

    ${
      buckets.length > 1
        ? section(
            "Its alerts over time",
            `<div class="i-chart" id="insp-att-chart"></div>`,
            `<span class="legend"><span><i style="background:${COLORS.line}"></i>All</span><span><i style="background:${COLORS.accent}"></i>High+</span></span>`
          )
        : ""
    }

    <div class="i-actions">
      <button class="btn sm primary" data-filter-query="ip:${escapeHtml(ip)}" data-filter-view="alerts">Show its alerts</button>
      <button class="btn sm" data-filter-query="ip:${escapeHtml(ip)}" data-filter-view="sessions">Its sessions</button>
      ${p.worst_session_id ? `<button class="btn sm" data-open-session="${escapeHtml(p.worst_session_id)}" data-open-tab="replay"><svg aria-hidden="true"><use href="#i-play"/></svg>Worst session</button>` : ""}
      <button class="btn sm ghost" data-copy="${escapeHtml(ip)}">Copy IP</button>
    </div>

    ${section(
      "Details",
      kv([
        ["First seen", escapeHtml(fmtLocal(p.first_seen))],
        ["Last seen", agoCell(p.last_seen)],
        geo ? ["Location", escapeHtml(geo)] : null,
        asList(p.downloads).length ? ["Downloads", `<code class="wrap">${escapeHtml(asList(p.downloads).slice(0, 3).join("\n"))}</code>`] : null,
      ])
    )}

    ${section("How far it got", stageSteps(p.stages))}

    ${
      asList(p.recommendations).length
        ? section("What to do", `<ul class="i-ul">${asList(p.recommendations).map((r) => `<li>${escapeHtml(r)}</li>`).join("")}</ul>`)
        : ""
    }

    ${section("Block it", `<pre class="i-code">${escapeHtml(block)}</pre>`, `<button class="btn sm ghost" data-copy="${escapeHtml(block)}">Copy rule</button>`)}
  `;
}

function mountAttackerChart(pane, detail) {
  const box = pane.querySelector("#insp-att-chart");
  if (!box) return;
  const buckets = asList(detail.timeline && detail.timeline.buckets);
  panelChart = lineChart(box, {
    height: 110,
    heightSm: 100,
    yTicks: 2,
    series: [
      { key: "all", label: "alerts", color: COLORS.line, fill: true },
      { key: "hi", label: "high + critical", color: COLORS.accent },
    ],
    formatValue: (v, s) => `${fmt(v)} ${s.label}`,
  });
  panelChart.update({
    labels: buckets.map((b) => String(b.label ?? "")),
    series: {
      all: buckets.map((b) => Number(b.total) || 0),
      hi: buckets.map((b) => (Number(b.CRITICAL) || 0) + (Number(b.HIGH) || 0)),
    },
  });
}

/* ---------- Campaign / family (from the Campaigns page or the graph) ---------- */

function groupBody(kind, g, tab) {
  if (tab === "raw") return rawTab(g);
  const ips = asList(g.ips).length ? asList(g.ips) : g.meta && g.meta.ip ? [g.meta.ip] : [];
  const reasons = asList(g.reasons).length ? asList(g.reasons) : asList(g.meta && g.meta.reasons);
  const traits = asList(g.common_behavior).length ? asList(g.common_behavior) : asList(g.meta && g.meta.traits);
  return `
    <div class="i-summary">
      <p class="i-story">${
        kind === "campaign"
          ? `${plural(g.size || ips.length, "IP", "IPs")} working together. Linked by: ${escapeHtml(reasons.join("; ") || "shared infrastructure")}.`
          : kind === "family"
          ? `${plural(g.size || ips.length, "IP", "IPs")} that behave alike.`
          : kind === "server"
          ? `Malware server <code>${escapeHtml(g.label || "")}</code>, used by linked attackers to download files.`
          : `<code>${escapeHtml(g.label || "")}</code>`
      }</p>
    </div>
    ${traits.length ? section("Common behaviour", `<div class="i-chips">${traits.map((t) => chip(escapeHtml(t))).join("")}</div>`) : ""}
    ${asList(g.servers).length ? section("Malware servers", `<pre class="i-code">${escapeHtml(asList(g.servers).join("\n"))}</pre>`) : ""}
    ${asList(g.malware).length ? section("Files", `<pre class="i-code">${escapeHtml(asList(g.malware).join("\n"))}</pre>`) : ""}
    ${ips.length ? section(`IPs (${fmtNum(ips.length)})`, `<div class="chip-list i-ips">${ips.map(ipLink).join("")}</div>`) : ""}
  `;
}

/* ---------- Panel ---------- */

const KINDS = {
  alert: (d) => ({
    kicker: `Alert · ${SEV_NAMES[sevKey(d.severity)]}`,
    icon: d.event_type === "login_attempt" ? "i-key" : d.event_type === "file_download" ? "i-dl" : d.event_type === "command_exec" ? "i-term" : "i-bell",
    hot: sevKey(d.severity) === "CRITICAL",
    title: d.source_ip || "?",
    sub: protoName(d.protocol),
    tabs: [
      ["summary", "Summary"],
      ["payload", "Payload"],
      ["raw", "Raw"],
    ],
  }),
  session: (d) => ({
    kicker: d.kind === "raw" ? "Tarpit session" : "Session",
    icon: d.kind === "raw" ? "i-trap" : "i-term",
    hot: Boolean(d.successful_login),
    title: d.source_ip || "?",
    sub: protoName(d.protocol),
    tabs: [
      ["summary", "Summary"],
      ["replay", d.protocol === "HTTP" ? "Requests" : d.kind === "raw" ? "Bytes" : "Replay"],
      ["raw", "Raw"],
    ],
  }),
  attacker: (d) => ({
    kicker: "Attacker",
    icon: "i-user",
    hot: sevKey(d.profile && (d.profile.overall_severity || d.profile.worst_severity)) === "CRITICAL",
    title: (d.profile && d.profile.ip) || d.ip || "?",
    sub: "",
    tabs: [
      ["summary", "Summary"],
      ["activity", "Logins & commands"],
      ["raw", "Raw"],
    ],
  }),
};

function groupMeta(kind, d) {
  const names = { campaign: "Campaign", family: "Behaviour family", server: "Malware server", ip: "IP" };
  return {
    kicker: names[kind] || "Details",
    icon: kind === "server" ? "i-dl" : "i-net",
    hot: false,
    title: d.name || d.label || "",
    sub: "",
    tabs: [
      ["summary", "Summary"],
      ["raw", "Raw"],
    ],
  };
}

function bodyFor(kind, data, tab, loading) {
  if (kind === "alert") return alertBody(data, tab);
  if (kind === "session") return sessionBody(data, tab);
  if (kind === "attacker") return attackerBody(data, tab, loading);
  return groupBody(kind, data, tab);
}

function itemKey(kind, d) {
  if (!d) return "";
  if (kind === "alert") return d.alert_id || d.id || "";
  if (kind === "session") return d.session_id || "";
  if (kind === "attacker") return (d.profile && d.profile.ip) || d.ip || "";
  return d.name || d.label || d.id || "";
}

function destroyPanelChart() {
  if (panelChart) {
    try {
      panelChart.destroy();
    } catch {
      // already gone
    }
  }
  panelChart = null;
}

export function renderInspector() {
  const st = store.get();
  const pane = document.getElementById("inspector-pane");
  const resizer = document.getElementById("inspector-resizer");
  if (!pane || !resizer) return;

  if (!st.inspector.open || !st.inspector.data) {
    stopReplay();
    destroyPanelChart();
    lastPanelKey = "";
    pane.classList.add("collapsed");
    resizer.classList.add("collapsed");
    return;
  }

  pane.classList.remove("collapsed");
  resizer.classList.remove("collapsed");

  const { kind, data, loading } = st.inspector;
  const meta = KINDS[kind] ? KINDS[kind](data) : groupMeta(kind, data);
  const tab = meta.tabs.some(([id]) => id === st.inspector.tab) ? st.inspector.tab : "summary";

  // Same item and tab redrawn (live update, password mask): keep the reading position
  const panelKey = `${kind}|${itemKey(kind, data)}|${tab}|${loading ? 1 : 0}`;
  const prevContent = pane.querySelector(".inspector-content");
  const keepTop = panelKey === lastPanelKey && prevContent ? prevContent.scrollTop : 0;
  lastPanelKey = panelKey;

  let body;
  try {
    body = bodyFor(kind, data, tab, loading);
  } catch (err) {
    console.error("[inspector]", err);
    body = `<div class="error-panel"><h3>Could not show these details</h3><p>Some data has an unexpected format. The Raw tab still works.</p></div>`;
  }

  destroyPanelChart();
  pane.innerHTML = `
    <div class="inspector-header">
      <span class="i-ic big ${meta.hot ? "crit" : ""}"><svg aria-hidden="true"><use href="#${meta.icon}"/></svg></span>
      <div class="i-head-t">
        <div class="inspector-kicker">${escapeHtml(meta.kicker)}</div>
        <div class="inspector-title" title="${escapeHtml(meta.title)}"><span class="mono">${escapeHtml(meta.title)}</span>${meta.sub ? `<span class="i-sub"> · ${escapeHtml(meta.sub)}</span>` : ""}</div>
      </div>
      <button class="icon-btn sm i-close" data-action="close-inspector" title="Close (Esc)" aria-label="Close details"><svg width="15" height="15" aria-hidden="true"><use href="#i-close"/></svg></button>
    </div>
    <div class="inspector-tabs">
      <div class="seg i-seg" role="tablist">
        ${meta.tabs.map(([id, label]) => `<button class="inspector-tab ${tab === id ? "on" : ""}" role="tab" aria-selected="${tab === id}" data-tab="${id}">${escapeHtml(label)}</button>`).join("")}
      </div>
    </div>
    <div class="inspector-content">${body}</div>
  `;

  const content = pane.querySelector(".inspector-content");
  if (content && keepTop) content.scrollTop = keepTop;

  if (kind === "session" && tab === "replay" && data.protocol !== "HTTP") {
    try {
      mountReplay(pane, data);
    } catch (err) {
      console.error("[replay]", err);
    }
  } else {
    stopReplay();
  }

  if (kind === "attacker" && tab === "summary" && !loading && !data.error) {
    try {
      mountAttackerChart(pane, data);
    } catch (err) {
      console.error("[inspector] chart", err);
    }
  }

  bindPane(pane);
}

function bindPane(pane) {
  pane.querySelector('[data-action="close-inspector"]')?.addEventListener("click", () => store.closeInspector());

  pane.querySelectorAll(".inspector-tab").forEach((btn) => {
    btn.addEventListener("click", () => store.setInspectorTab(btn.dataset.tab));
  });
  pane.querySelectorAll("[data-tab-go]").forEach((btn) => {
    btn.addEventListener("click", () => store.setInspectorTab(btn.dataset.tabGo));
  });

  pane.querySelectorAll("[data-action='toggle-mask']").forEach((btn) => {
    btn.addEventListener("click", () => {
      maskPasswords = !maskPasswords;
      renderInspector();
    });
  });

  pane.querySelectorAll("[data-copy]").forEach((btn) => {
    btn.addEventListener("click", () => copyText(btn.dataset.copy));
  });

  pane.querySelectorAll("[data-inspect-ip]").forEach((el) => {
    el.addEventListener("click", () => inspectAttacker(el.dataset.inspectIp));
  });

  pane.querySelectorAll("[data-open-session]").forEach((el) => {
    el.addEventListener("click", () => openSession(el.dataset.openSession, el.dataset.openTab || "summary"));
  });

  pane.querySelectorAll("[data-open-alert]").forEach((el) => {
    el.addEventListener("click", () => openAlert(el.dataset.openAlert, "summary"));
  });

  pane.querySelectorAll("[data-open-campaign]").forEach((el) => {
    el.addEventListener("click", () => {
      const idx = Number(el.dataset.openCampaign);
      const c = asList(store.get().data.campaigns && store.get().data.campaigns.campaigns)[idx];
      if (c) store.openInspector("campaign", { ...c, name: `Campaign ${idx + 1}` }, "summary");
    });
  });

  pane.querySelectorAll("[data-filter-query]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const expr = btn.dataset.filterQuery;
      if (btn.dataset.filterView) store.setView(btn.dataset.filterView);
      store.setQuery(expr);
      const qInput = document.getElementById("dsl-query-input");
      if (qInput) qInput.value = expr;
    });
  });
}

/* ---------- Live refresh of the open item (only when its data changed) ---------- */

function freshCopy(st, reason) {
  const insp = st.inspector;
  if (!insp || !insp.open || !insp.data || insp.loading) return null;
  const key = itemKey(insp.kind, insp.data);
  if (!key) return null;
  if (insp.kind === "alert" && (reason === "data:alerts" || reason === "data:overview")) {
    const pool = reason === "data:alerts" ? asList(st.data.alerts && st.data.alerts.alerts) : asList(st.data.overview && st.data.overview.recent_alerts);
    return pool.find((a) => a && (a.alert_id || a.id) === key) || null;
  }
  if (insp.kind === "session" && reason === "data:sessions") {
    return asList(st.data.sessions && st.data.sessions.sessions).find((s) => s && s.session_id === key) || null;
  }
  return null;
}

let syncQueued = false;
store.subscribe((st, reason) => {
  if (!reason || !reason.startsWith("data:") || syncQueued) return;
  const next = freshCopy(st, reason);
  if (!next) return;
  let same = false;
  try {
    same = JSON.stringify(next) === JSON.stringify(st.inspector.data);
  } catch {
    same = true;
  }
  if (same) return;
  syncQueued = true;
  queueMicrotask(() => {
    syncQueued = false;
    const cur = store.get().inspector;
    if (!cur.open || itemKey(cur.kind, cur.data) !== itemKey(cur.kind, next)) return;
    store.openInspector(cur.kind, next, cur.tab, false);
  });
});

/**
 * Defense page: the IPs worth blocking on a real server, why each one is on the list, ready-made firewall
 * rules, exports and suggested fixes. Nothing here is applied automatically: the user copies or downloads.
 *
 * Shell once per visit; the 4 s refresh only patches what changed (scroll and copy states survive).
 */

import { stepBars } from "../charts/funnel.js";
import { inspectAttacker } from "../components/inspector.js";
import { countUp } from "../core/chart.js";
import { agoCell, asList, badgeProtocol, copyText, escapeHtml, fmtNum, showToast } from "../core/escape.js";
import { store } from "../core/store.js";
import { copyButton, flashCopied, icon, mountRoot, patchHtml, patchText, sevDot, skeletonLines } from "./inv-common.js";

const FORMATS = [
  { id: "nftables", label: "nftables" },
  { id: "iptables", label: "iptables" },
  { id: "ufw", label: "ufw" },
  { id: "fail2ban", label: "fail2ban" },
  { id: "plain", label: "IP list" },
];

const SEVS = [
  ["CRITICAL", "Critical"],
  ["HIGH", "High"],
  ["MEDIUM", "Medium"],
  ["LOW", "Low"],
  ["NONE", "Info"],
];

const PAGE = 40;
let reasons = null;
let rowsRef = [];
let dataRef = null;
let reasonFilter = "";
let showAll = false;
let hostRef = null;

export function destroyDefense() {
  if (reasons) reasons.destroy();
  reasons = null;
}

function shell() {
  return `
  <div class="inv inv-defense" data-inv-view="defense">
    <section class="hero inv-hero">
      <div class="inv-hero-main">
        <div class="eyebrow">Defense · IPs worth blocking on your real servers</div>
        <div class="big"><span id="def-total">—</span><span class="chip flat" id="def-chip">IPs to block</span></div>
        <div class="subline" id="def-sub"><span class="skel-line" style="width:260px"></span></div>
      </div>
      <div class="actions inv-actions def-exports">
        <a class="btn pill" href="/api/v1/export/blocklist?fmt=iptables" download>${icon("dl")}iptables</a>
        <a class="btn pill" href="/api/v1/export/blocklist?fmt=ufw" download>${icon("dl")}ufw</a>
        <button class="btn pill" data-export="csv">${icon("dl")}CSV</button>
        <button class="btn pill" data-export="json">${icon("dl")}JSON</button>
        <button class="btn primary" id="def-copy-all" disabled>${icon("copy")}Copy all IPs</button>
      </div>
    </section>

    <div class="grid-asymmetric def-grid">
      <div class="panel def-table-panel" style="--i:1">
        <div class="panel-head">
          <span class="panel-title">Blocklist</span>
          <span class="panel-meta" id="def-meta"></span>
        </div>
        <div class="table-scroll bounded-lg" data-scroll-key="defense-table">
          <table class="soc-table def-table">
            <thead><tr>
              <th style="width:200px">IP address</th>
              <th>Why</th>
              <th style="width:104px">Severity</th>
              <th style="width:130px">Score</th>
              <th style="width:104px">Last seen</th>
            </tr></thead>
            <tbody id="def-tbody">
              ${Array.from({ length: 6 }, () => `<tr class="skel-row"><td colspan="5"><div class="skel-line w-80"></div></td></tr>`).join("")}
            </tbody>
          </table>
        </div>
        <div class="table-foot" id="def-foot" hidden></div>
      </div>

      <div class="def-side">
        <div class="card" style="--i:2">
          <div class="card-h">Why they are on the list<span class="right" id="def-reason-meta"></span></div>
          <div id="def-reasons">${skeletonLines(4)}</div>
          <div class="def-sev" id="def-sev"></div>
        </div>
        <div class="card def-rules-card" style="--i:3">
          <div class="card-h">Firewall rules
            <span class="right">
              <button class="btn sm ghost" id="def-copy-rules">${icon("copy")}Copy</button>
              <a class="btn sm" id="def-dl-rules" href="/api/v1/export/blocklist?fmt=nftables" download>${icon("dl")}Download</a>
            </span>
          </div>
          <div class="seg def-fmt" id="def-fmt" role="tablist" aria-label="Firewall format"></div>
          <pre class="code-block def-code" id="def-code" data-scroll-key="defense-rules"></pre>
          <p class="muted-note def-note">Review the list before applying it on a real firewall.</p>
        </div>
      </div>
    </div>

    <div class="grid-asymmetric">
      <div class="card" style="--i:4">
        <div class="card-h">Suggested fixes<span class="right cell-muted">most frequent first</span></div>
        <div id="def-recs">${skeletonLines(4)}</div>
      </div>
      <div class="card" style="--i:5">
        <div class="card-h">Other downloads</div>
        <div class="def-dl-list">
          <a class="def-dl" href="/api/v1/export/report.md" download><span>Incident report</span><span class="cell-muted">Markdown</span>${icon("dl")}</a>
          <a class="def-dl" href="/api/v1/export/alerts.csv" download><span>All alerts</span><span class="cell-muted">CSV</span>${icon("dl")}</a>
          <a class="def-dl" href="/api/v1/export/sessions.csv" download><span>All sessions</span><span class="cell-muted">CSV</span>${icon("dl")}</a>
          <a class="def-dl" href="/api/v1/export/navigator.json" download><span>ATT&amp;CK layer</span><span class="cell-muted">MITRE Navigator</span>${icon("dl")}</a>
        </div>
      </div>
    </div>
  </div>`;
}

/* ------------------------------------------------------------- exports */

function csvCell(v) {
  let s = String(v ?? "");
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; // no formula injection when opened in a spreadsheet
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function download(text, name, type) {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 4000);
}

function stamp() {
  return new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
}

function exportRows(kind) {
  const rows = rowsRef;
  if (!rows.length) {
    showToast("Nothing to export yet", true);
    return;
  }
  const clean = rows.map((r) => ({
    ip: String(r.ip || ""),
    severity: String(r.severity || ""),
    score: Number(r.score) || 0,
    alerts: Number(r.alerts) || 0,
    reason: String(r.reason || ""),
    detail: String(r.detail || ""),
    protocols: asList(r.protocols).join(" "),
    last_seen: String(r.last_seen || ""),
    country: String(r.country || ""),
  }));
  if (kind === "json") {
    download(JSON.stringify({ generated: new Date().toISOString(), total: clean.length, blocklist: clean }, null, 2), `honeypot-blocklist-${stamp()}.json`, "application/json");
  } else {
    const cols = Object.keys(clean[0]);
    const text = [cols.join(","), ...clean.map((r) => cols.map((c) => csvCell(r[c])).join(","))].join("\r\n");
    download(text, `honeypot-blocklist-${stamp()}.csv`, "text/csv");
  }
  showToast(`Exported ${clean.length} IP${clean.length === 1 ? "" : "s"} as ${kind.toUpperCase()}`);
}

/* -------------------------------------------------------------- events */

function bindOnce(root) {
  root.addEventListener("click", (ev) => {
    const t = ev.target;
    const cp = t.closest("[data-copy]");
    if (cp) {
      ev.stopPropagation();
      copyText(cp.dataset.copy, `Copied ${cp.dataset.copy}`);
      flashCopied(cp);
      return;
    }
    const ex = t.closest("[data-export]");
    if (ex) {
      exportRows(ex.dataset.export);
      return;
    }
    if (t.closest("#def-copy-all")) {
      const ips = asList(dataRef && dataRef.blocked_ips);
      copyText(ips.join("\n"), `Copied ${ips.length} IP address${ips.length === 1 ? "" : "es"}`);
      flashCopied(t.closest("#def-copy-all"));
      return;
    }
    if (t.closest("#def-copy-rules")) {
      const fmt = currentFormat(store.get());
      copyText(rulesText(fmt), `Copied ${fmt} rules`);
      flashCopied(t.closest("#def-copy-rules"));
      return;
    }
    const f = t.closest("[data-def-fmt]");
    if (f) {
      store.set({ defenseFormat: f.dataset.defFmt }, "defenseFormat");
      return;
    }
    if (t.closest("[data-reason-clear]")) {
      reasonFilter = "";
      redraw();
      return;
    }
    if (t.closest("[data-show-all]")) {
      showAll = true;
      redraw();
      return;
    }
    const tr = t.closest("tbody tr[data-ip]");
    if (tr) inspectAttacker(tr.dataset.ip);
  });
  root.addEventListener("keydown", (ev) => {
    if (ev.key !== "Enter") return;
    const tr = ev.target.closest && ev.target.closest("tbody tr[data-ip]");
    if (tr) tr.click();
  });
}

function redraw() {
  if (hostRef) renderDefense(hostRef, store.get());
}

function currentFormat(state) {
  return FORMATS.some((f) => f.id === state.defenseFormat) ? state.defenseFormat : "nftables";
}

function rulesText(fmt) {
  const formats = (dataRef && dataRef.formats) || {};
  const txt = formats[fmt];
  return typeof txt === "string" && txt.trim() ? txt : "# No IPs qualify for blocking yet";
}

/* -------------------------------------------------------------- render */

export function renderDefense(container, state) {
  hostRef = container;
  const { root, fresh } = mountRoot(container, "defense", shell());
  if (fresh) {
    destroyDefense();
    bindOnce(root);
    reasons = stepBars(root.querySelector("#def-reasons"), {
      pctOf: null,
      ariaLabel: "Why IPs are on the blocklist",
      onSelect: (i, item) => {
        reasonFilter = reasonFilter === item.key ? "" : item.key;
        showAll = false;
        redraw();
      },
    });
  }

  /* rules panel works even before data arrives (format toggle) */
  const fmt = currentFormat(state);
  patchHtml(
    root.querySelector("#def-fmt"),
    FORMATS.map((f) => `<button class="${fmt === f.id ? "active" : ""}" data-def-fmt="${f.id}" role="tab" aria-selected="${fmt === f.id}">${f.label}</button>`).join("")
  );
  root.querySelector("#def-dl-rules").setAttribute("href", `/api/v1/export/blocklist?fmt=${encodeURIComponent(fmt)}`);

  const data = state.data.defense;
  if (!data) return;
  dataRef = data;

  patchText(root.querySelector("#def-code"), rulesText(fmt));

  const blocked = asList(data.blocked).filter((r) => r && typeof r === "object" && r.ip);
  // older backends: only the IP list
  const rows = blocked.length ? blocked : asList(data.blocked_ips).map((ip) => ({ ip, severity: "NONE", score: 0, reason: "", reason_code: "other" }));
  rowsRef = rows;
  const total = Number(data.blocked_ip_count) || rows.length;

  /* header */
  countUp(root.querySelector("#def-total"), total, { key: "def-total" });
  patchText(root.querySelector("#def-chip"), `IP${total === 1 ? "" : "s"} to block`);
  const bySev = data.by_severity && typeof data.by_severity === "object" ? data.by_severity : {};
  patchHtml(
    root.querySelector("#def-sub"),
    SEVS.filter(([k]) => Number(bySev[k]) > 0)
      .map(([k, label]) => `<span${k === "CRITICAL" ? ' class="hot"' : ""}>${label} <b>${fmtNum(bySev[k])}</b></span>`)
      .join("") || `<span>Rules are generated here; nothing is applied automatically.</span>`
  );
  root.querySelector("#def-copy-all").disabled = !rows.length;

  /* reasons chart + severity capsule */
  const byReason = asList(data.by_reason).filter((r) => r && typeof r === "object" && Number(r.count) > 0);
  const reasonEl = root.querySelector("#def-reasons");
  reasonEl.querySelectorAll(".skel-line").forEach((n) => n.remove());
  reasons.update(
    byReason.map((r) => ({
      key: r.code,
      label: r.label,
      value: Number(r.count) || 0,
      crit: r.code === reasonFilter,
      tip: r.code === reasonFilter ? "Click again to show every IP" : "Click to list only these IPs",
    }))
  );
  if (!byReason.length && !reasonEl.querySelector(".empty-state")) {
    reasonEl.insertAdjacentHTML("afterbegin", `<div class="empty-state">No IPs qualify yet. An IP is listed once its alerts add up to a score of 25.</div>`);
  } else if (byReason.length) {
    reasonEl.querySelector(".empty-state")?.remove();
  }
  const sevTotal = SEVS.reduce((n, [k]) => n + (Number(bySev[k]) || 0), 0);
  patchHtml(
    root.querySelector("#def-sev"),
    sevTotal
      ? `<div class="def-sev-bar" role="img" aria-label="Blocked IPs by severity">${SEVS.filter(([k]) => Number(bySev[k]) > 0)
          .map(([k, label]) => `<i class="s-${k}" style="flex:${Number(bySev[k])}" title="${label}: ${fmtNum(bySev[k])}"></i>`)
          .join("")}</div>
        <div class="def-sev-key">${SEVS.filter(([k]) => Number(bySev[k]) > 0)
          .map(([k, label]) => `<span class="inv-sev s-${k}"><i></i>${label} <b>${fmtNum(bySev[k])}</b></span>`)
          .join("")}</div>`
      : ""
  );
  const rLabel = (byReason.find((r) => r.code === reasonFilter) || {}).label;
  patchHtml(
    root.querySelector("#def-reason-meta"),
    reasonFilter && rLabel ? `<button class="chip on sm" data-reason-clear>${escapeHtml(rLabel)} ×</button>` : `<span class="cell-muted">click a bar to filter</span>`
  );

  /* table */
  const filtered = reasonFilter ? rows.filter((r) => r.reason_code === reasonFilter) : rows;
  const page = window.matchMedia("(max-width: 820px)").matches ? 12 : PAGE;
  const visible = showAll ? filtered : filtered.slice(0, page);
  const maxScore = Math.max(1, ...rows.map((r) => Number(r.score) || 0));
  const top = [...rows].map((r) => Number(r.score) || 0).sort((a, b) => b - a);
  const hotMin = Math.max(1, top[Math.min(2, top.length - 1)] || 1);
  patchHtml(
    root.querySelector("#def-tbody"),
    visible.length
      ? visible
          .map((r) => {
            const score = Number(r.score) || 0;
            return `
            <tr class="sev-row-${escapeHtml(r.severity)}" data-ip="${escapeHtml(r.ip)}" tabindex="0">
              <td class="cell-primary def-ipcell">
                <span class="ip-link">${escapeHtml(r.ip)}</span>${copyButton(r.ip, `Copy ${r.ip}`)}
                ${r.country ? `<span class="atk-country">${escapeHtml(r.country)}</span>` : ""}
              </td>
              <td class="def-why">
                <span class="def-reason">${escapeHtml(r.reason || "On the engine's list")}</span>
                ${r.detail ? `<span class="def-detail">${escapeHtml(r.detail)}</span>` : ""}
              </td>
              <td data-label="Severity">${sevDot(r.severity)}</td>
              <td data-label="Score"><span class="atk-score${score >= hotMin ? " hot" : ""}"><span class="atk-bar"><i style="transform:scaleX(${Math.max(0.02, score / maxScore).toFixed(3)})"></i></span><b>${fmtNum(score)}</b></span></td>
              <td class="cell-end">${r.last_seen ? agoCell(r.last_seen) : `<span class="cell-muted">—</span>`}</td>
            </tr>`;
          })
          .join("")
      : `<tr><td colspan="5" class="empty-state">${reasonFilter ? "No IPs for this reason" : "No IPs qualify for blocking yet. An IP is listed once its alerts add up to a score of 25."}</td></tr>`
  );
  const foot = root.querySelector("#def-foot");
  const more = filtered.length - visible.length;
  foot.hidden = more <= 0;
  patchHtml(foot, more > 0 ? `<span class="cell-muted">Showing ${fmtNum(visible.length)} of ${fmtNum(filtered.length)}</span><button class="btn" data-show-all>Show all ${fmtNum(filtered.length)}</button>` : "");
  patchText(root.querySelector("#def-meta"), `${fmtNum(filtered.length)} IP${filtered.length === 1 ? "" : "s"}${reasonFilter ? " (filtered)" : ""} · click a row for details`);

  /* suggested fixes */
  const recs = asList(data.recommendations).filter((r) => r && typeof r === "object" && r.text);
  const maxRec = Math.max(1, ...recs.map((r) => Number(r.count) || 0));
  patchHtml(
    root.querySelector("#def-recs"),
    recs.length
      ? `<ol class="def-recs">${recs
          .slice(0, 10)
          .map(
            (r, i) => `
          <li>
            <span class="def-rec-n mono">${String(i + 1).padStart(2, "0")}</span>
            <span class="def-rec-body">
              <span class="def-rec-text">${escapeHtml(r.text)}</span>
              <span class="def-rec-meta">${asList(r.protocols).slice(0, 3).map(badgeProtocol).join("")}<span class="inv-meter sm"><i style="transform:scaleX(${Math.max(0.03, (Number(r.count) || 0) / maxRec).toFixed(3)})"></i></span><span class="cell-muted mono">${fmtNum(r.count)}×</span></span>
            </span>
          </li>`
          )
          .join("")}</ol>`
      : `<div class="empty-state">No suggestions yet</div>`
  );
}

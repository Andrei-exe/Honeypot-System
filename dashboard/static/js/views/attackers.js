/**
 * Attackers page: one row per source IP, worst first.
 *
 * Shell is built once per visit; the 4 s refresh only patches the parts whose data changed
 * (header numbers, the two summary charts, the table body), so nothing re-animates or jumps.
 */

import { stepBars } from "../charts/funnel.js";
import { inspectAttacker } from "../components/inspector.js";
import { countUp } from "../core/chart.js";
import { agoCell, asList, copyText, escapeHtml, fmtNum } from "../core/escape.js";
import { findNewKeys } from "../core/fresh.js";
import { filterItems } from "../core/query.js";
import { rowKey } from "../core/selection.js";
import { store } from "../core/store.js";
import { mountRoot, patchHtml, patchText, skeletonLines } from "./inv-common.js";

let lastRows = [];
let charts = null; // { wanted, protos }
let wantFilter = ""; // journey type picked in "What they wanted"
let showAll = false;
const PAGE = 60;

const TABS = [
  { label: "All", dsl: "" },
  { label: "High & up", dsl: "sev:high+" },
  { label: "Logged in", dsl: "has:login" },
  { label: "Ran commands", dsl: "has:commands" },
  { label: "Downloaded", dsl: "has:downloads" },
];

const PROTO_TEXT = { SSH: "SSH", TELNET: "Telnet", FTP: "FTP", HTTP: "Web (HTTP)", TCP_RAW: "Tarpit" };

export function getAttackersRows() {
  return lastRows;
}

export function destroyAttackers() {
  if (charts) {
    charts.wanted.destroy();
    charts.protos.destroy();
    charts = null;
  }
}

function sortAttackers(list, sortCfg) {
  const { key, dir } = sortCfg || { key: "score", dir: "desc" };
  const mult = dir === "asc" ? 1 : -1;
  return [...list].sort((a, b) => {
    const va = a[key] ?? "";
    const vb = b[key] ?? "";
    if (typeof va === "number" && typeof vb === "number") return (va - vb) * mult;
    return String(va).localeCompare(String(vb)) * mult;
  });
}

function hasFamily(a) {
  return asList(a.families).some((f) => typeof f === "string" && f && !/unknown/i.test(f));
}

function familyChips(a) {
  const fams = asList(a.families).filter((f) => typeof f === "string" && f && !/unknown/i.test(f));
  if (!fams.length) return `<span class="cell-muted">—</span>`;
  return `<span class="atk-fams">${fams
    .slice(0, 2)
    .map((f) => `<span class="atk-chip">${escapeHtml(f)}</span>`)
    .join("")}${fams.length > 2 ? `<span class="atk-chip more">+${fams.length - 2}</span>` : ""}</span>`;
}

function wantedCell(a) {
  const j = a.journey && typeof a.journey === "object" ? a.journey : null;
  if (!j || !j.type_label) {
    const guess = a.commands > 0 ? "Ran commands" : a.successful_logins > 0 ? "Logged in" : asList(a.protocols).includes("HTTP") ? "Probed the website" : "Knocked on the door";
    return `<span class="atk-want muted">${escapeHtml(guess)}</span>`;
  }
  const moves = asList(j.move_labels).slice(0, 4);
  return `<span class="atk-want">${escapeHtml(j.type_label)}</span>${
    moves.length ? `<span class="atk-moves">${moves.map((m) => escapeHtml(m)).join('<i aria-hidden="true">→</i>')}</span>` : ""
  }`;
}

function shell() {
  return `
  <div class="inv inv-attackers" data-inv-view="attackers">
    <section class="hero inv-hero">
      <div class="inv-hero-main">
        <div class="eyebrow">Attackers · every IP that touched the honeypot</div>
        <div class="big"><span id="atk-total">—</span><span class="chip flat" id="atk-chip">unique IPs</span></div>
        <div class="subline" id="atk-sub"><span class="skel-line w-60" style="width:260px"></span></div>
      </div>
      <div class="actions inv-actions">
        <div class="seg" id="atk-presets" role="group" aria-label="Quick filters"></div>
        <button class="btn" id="btn-copy-ips" disabled>Copy IPs</button>
      </div>
    </section>

    <div class="grid-4 snap-row inv-stats" id="atk-stats">
      ${["Logged in", "Ran commands", "Fetched malware", "Read a decoy file"]
        .map(
          (t, i) => `
        <div class="card inv-stat" style="--i:${i + 1}" data-stat="${i}">
          <div class="card-h">${t}</div>
          <div class="card-v">—</div>
          <div class="inv-meter"><i></i></div>
          <div class="card-sub">&nbsp;</div>
        </div>`
        )
        .join("")}
    </div>

    <div class="grid-2 inv-two">
      <div class="card" style="--i:5">
        <div class="card-h">What they wanted<span class="right" id="atk-want-meta"></span></div>
        <div class="atk-chart" id="atk-wanted">${skeletonLines(4)}</div>
      </div>
      <div class="card" style="--i:6">
        <div class="card-h">How they came in<span class="right cell-muted" id="atk-proto-meta">IPs per service</span></div>
        <div class="atk-chart" id="atk-protos">${skeletonLines(4)}</div>
      </div>
    </div>

    <div class="panel inv-table-panel" style="--i:7">
      <div class="panel-head">
        <span class="panel-title">Most dangerous first</span>
        <span class="panel-meta" id="atk-count"></span>
      </div>
      <div class="table-scroll bounded-lg" data-scroll-key="attackers-table">
        <table class="soc-table atk-table">
          <thead id="atk-thead"></thead>
          <tbody id="atk-tbody">
            ${Array.from({ length: 6 }, () => `<tr class="skel-row"><td colspan="7"><div class="skel-line w-80"></div></td></tr>`).join("")}
          </tbody>
        </table>
      </div>
      <div class="table-foot" id="atk-foot" hidden></div>
    </div>
  </div>`;
}

function bindOnce(root) {
  root.addEventListener("click", (ev) => {
    const t = ev.target;
    const preset = t.closest("[data-preset]");
    if (preset) {
      const expr = preset.dataset.preset;
      store.setQuery(expr);
      const qInput = document.getElementById("dsl-query-input");
      if (qInput) qInput.value = expr;
      return;
    }
    if (t.closest("#btn-copy-ips")) {
      const rows = lastRows;
      copyText(rows.map((a) => a.ip).join("\n"), `Copied ${rows.length} IP address${rows.length === 1 ? "" : "es"}`);
      return;
    }
    const sortTh = t.closest("th[data-sort]");
    if (sortTh) {
      store.setSort("attackers", sortTh.dataset.sort);
      return;
    }
    if (t.closest("[data-want-clear]")) {
      wantFilter = "";
      redraw();
      return;
    }
    if (t.closest("[data-show-all]")) {
      showAll = true;
      redraw();
      return;
    }
    const tr = t.closest("tbody tr[data-row-idx]");
    if (tr) {
      const item = lastRows[Number(tr.dataset.rowIdx)];
      if (!item) return;
      store.set({ selectedKey: rowKey("attackers", item) }, "selection");
      inspectAttacker(item.ip);
    }
  });
  root.addEventListener("keydown", (ev) => {
    if (ev.key !== "Enter" && ev.key !== " ") return;
    const tr = ev.target.closest && ev.target.closest("tbody tr[data-row-idx]");
    if (!tr) return;
    ev.preventDefault();
    tr.click();
  });
}

let hostRef = null;
function redraw() {
  if (hostRef) renderAttackers(hostRef, store.get());
}

export function renderAttackers(container, state) {
  hostRef = container;
  const { root, fresh } = mountRoot(container, "attackers", shell());
  if (fresh) {
    destroyAttackers();
    bindOnce(root);
    charts = {
      wanted: stepBars(root.querySelector("#atk-wanted"), {
        pctOf: "sum",
        ariaLabel: "What attackers wanted",
        onSelect: (i, item) => {
          wantFilter = wantFilter === item.key ? "" : item.key;
          redraw();
        },
      }),
      protos: stepBars(root.querySelector("#atk-protos"), {
        pctOf: null,
        ariaLabel: "Attacker IPs per service",
        onSelect: (i, item) => {
          const expr = `proto:${String(item.key).toLowerCase()}`;
          store.setQuery(expr);
          const qInput = document.getElementById("dsl-query-input");
          if (qInput) qInput.value = expr;
        },
      }),
    };
  }

  const q = state.query.trim();
  patchHtml(
    root.querySelector("#atk-presets"),
    TABS.map((t) => `<button class="${q === t.dsl ? "active" : ""}" data-preset="${escapeHtml(t.dsl)}">${t.label}</button>`).join("")
  );

  const data = state.data.attackers;
  if (!data) {
    lastRows = [];
    return;
  }

  const all = asList(data.attackers).filter((a) => a && typeof a === "object" && a.ip);
  const fresh2 = findNewKeys("attackers", all.map((a) => rowKey("attackers", a)));
  const { items: filtered } = filterItems(all, state.query, "attacker");
  const wanted = wantFilter ? filtered.filter((a) => a.journey && a.journey.type === wantFilter) : filtered;
  const sorted = sortAttackers(wanted, state.sort.attackers);
  lastRows = sorted;

  /* ---- header ---- */
  const total = Number(data.total) || all.length;
  countUp(root.querySelector("#atk-total"), total, { key: "atk-total" });
  patchText(root.querySelector("#atk-chip"), `unique IP${total === 1 ? "" : "s"}`);
  const countries = new Set(all.map((a) => a.country).filter(Boolean));
  const critical = all.filter((a) => a.max_severity === "CRITICAL").length;
  const repeat = all.filter((a) => (a.sessions || 0) > 1).length;
  patchHtml(
    root.querySelector("#atk-sub"),
    `<span>Critical <b>${fmtNum(critical)}</b></span>
     <span>Came back more than once <b>${fmtNum(repeat)}</b></span>
     ${countries.size ? `<span>Countries <b>${fmtNum(countries.size)}</b></span>` : ""}
     ${q || wantFilter ? `<span>Showing <b>${fmtNum(sorted.length)}</b></span>` : ""}`
  );
  const copyBtn = root.querySelector("#btn-copy-ips");
  copyBtn.disabled = !sorted.length;
  patchText(copyBtn, `Copy ${fmtNum(sorted.length)} IP${sorted.length === 1 ? "" : "s"}`);

  /* ---- stat cards ---- */
  const stats = [
    { n: all.filter((a) => (a.successful_logins || 0) > 0).length, sub: "got a working password" },
    { n: all.filter((a) => (a.commands || 0) > 0).length, sub: "typed something in the shell" },
    { n: all.filter((a) => (a.downloads || 0) > 0).length, sub: "pulled a file onto the box" },
    { n: all.filter((a) => a.honeytoken_hit).length, sub: "opened a decoy secret", crit: true },
  ];
  root.querySelectorAll("[data-stat]").forEach((card, i) => {
    const s = stats[i];
    const pct = all.length ? s.n / all.length : 0;
    countUp(card.querySelector(".card-v"), s.n, { key: `atk-stat-${i}` });
    card.classList.toggle("hot", Boolean(s.crit && s.n > 0));
    card.querySelector(".inv-meter i").style.transform = `scaleX(${Math.max(pct, s.n ? 0.02 : 0)})`;
    patchText(card.querySelector(".card-sub"), `${Math.round(pct * 100)}% · ${s.sub}`);
  });

  /* ---- what they wanted (journeys) ---- */
  const byType = new Map();
  all.forEach((a) => {
    const j = a.journey;
    if (!j || !j.type) return;
    const cur = byType.get(j.type) || { key: j.type, label: j.type_label || j.type, value: 0 };
    cur.value += 1;
    byType.set(j.type, cur);
  });
  const types = [...byType.values()].sort((a, b) => b.value - a.value).slice(0, 6);
  const wantEl = root.querySelector("#atk-wanted");
  if (types.length) {
    wantEl.querySelectorAll(".skel-line, .empty-state").forEach((n) => n.remove());
    charts.wanted.update(
      types.map((t) => ({ ...t, crit: t.key === wantFilter, tip: t.key === wantFilter ? "Click again to show everyone" : "Click to list only these IPs" }))
    );
  } else {
    charts.wanted.update([]);
    if (!wantEl.querySelector(".empty-state")) {
      wantEl.querySelectorAll(".skel-line").forEach((n) => n.remove());
      wantEl.insertAdjacentHTML("afterbegin", `<div class="empty-state">Nobody has run commands yet, so there is no goal to read.</div>`);
    }
  }
  patchHtml(
    root.querySelector("#atk-want-meta"),
    wantFilter
      ? `<button class="chip on sm" data-want-clear>${escapeHtml((byType.get(wantFilter) || {}).label || wantFilter)} ×</button>`
      : `<span class="cell-muted">${fmtNum([...byType.values()].reduce((n, t) => n + t.value, 0))} IPs ran commands</span>`
  );

  /* ---- protocols ---- */
  const protoCount = new Map();
  all.forEach((a) => asList(a.protocols).forEach((p) => protoCount.set(p, (protoCount.get(p) || 0) + 1)));
  const protos = [...protoCount.entries()]
    .sort((a, b) => b[1] - a[1])
    .map(([p, n]) => ({ key: p, label: PROTO_TEXT[p] || p, value: n, tip: `${fmtNum(n)} IPs · click to filter` }));
  const protoEl = root.querySelector("#atk-protos");
  protoEl.querySelectorAll(".skel-line").forEach((n) => n.remove());
  charts.protos.update(protos);
  if (!protos.length && !protoEl.querySelector(".empty-state")) {
    protoEl.insertAdjacentHTML("afterbegin", `<div class="empty-state">No attackers yet</div>`);
  } else if (protos.length) {
    protoEl.querySelector(".empty-state")?.remove();
  }

  /* ---- table ---- */
  const sortCfg = state.sort.attackers || { key: "score", dir: "desc" };
  const th = (k, label, width, extra = "") =>
    `<th style="width:${width}" class="sortable ${extra} ${sortCfg.key === k ? (sortCfg.dir === "asc" ? "sort-asc" : "sort-desc") : ""}" data-sort="${k}">${label}</th>`;
  patchHtml(
    root.querySelector("#atk-thead"),
    `<tr>
      ${th("ip", "IP address", "190px")}
      <th>What they wanted</th>
      ${th("score", "Score", "150px")}
      ${th("sessions", "Sessions", "96px", "num")}
      ${th("successful_logins", "Logins", "84px", "num")}
      <th style="width:190px" class="c-fam">Family</th>
      ${th("last_seen", "Last seen", "110px")}
    </tr>`
  );

  const maxScore = Math.max(1, ...all.map((a) => Number(a.score) || 0));
  const topScores = [...sorted].map((a) => Number(a.score) || 0).sort((a, b) => b - a);
  const hotMin = topScores.length >= 3 ? Math.max(1, topScores[2]) : Math.max(1, topScores[0] || 1);
  const page = window.matchMedia("(max-width: 820px)").matches ? 15 : PAGE;
  const visible = showAll ? sorted : sorted.slice(0, page);

  const body = visible.length
    ? visible
        .map((a, idx) => {
          const key = rowKey("attackers", a);
          const score = Number(a.score) || 0;
          const hot = score >= hotMin;
          const sel = key === state.selectedKey ? "selected" : "";
          return `
          <tr class="sev-row-${escapeHtml(a.max_severity)} ${sel} ${fresh2.has(key) ? "is-new" : ""}" data-row-idx="${idx}" data-row-key="${escapeHtml(key || "")}" tabindex="0">
            <td class="cell-primary atk-ipcell">
              <span class="ip-link">${escapeHtml(a.ip)}</span>
              ${a.honeytoken_hit ? `<span class="atk-flag" title="Read a decoy secret">decoy</span>` : ""}
              ${a.country ? `<span class="atk-country">${escapeHtml(a.country)}</span>` : ""}
            </td>
            <td class="atk-wantcell">${wantedCell(a)}</td>
            <td class="atk-scorecell" data-label="Score">
              <span class="atk-score${hot ? " hot" : ""}"><span class="atk-bar"><i style="transform:scaleX(${Math.max(0.02, score / maxScore).toFixed(3)})"></i></span><b>${fmtNum(score)}</b></span>
            </td>
            <td class="num" data-label="Sessions">${fmtNum(a.sessions)}</td>
            <td class="num cell-hide-sm ${a.successful_logins > 0 ? "cell-strong" : "cell-muted"}">${a.successful_logins ? fmtNum(a.successful_logins) : "—"}</td>
            ${hasFamily(a) ? `<td class="atk-famcell">${familyChips(a)}</td>` : `<td class="atk-famcell cell-hide-sm"><span class="cell-muted">—</span></td>`}
            <td class="cell-end atk-seen">${agoCell(a.last_seen)}</td>
          </tr>`;
        })
        .join("")
    : `<tr><td colspan="7" class="empty-state">${
        q || wantFilter ? "No attackers match this filter" : "No attackers yet. They show up here after the first connection to the honeypot."
      }</td></tr>`;
  patchHtml(root.querySelector("#atk-tbody"), body);

  const foot = root.querySelector("#atk-foot");
  const hidden = sorted.length - visible.length;
  foot.hidden = hidden <= 0;
  patchHtml(foot, hidden > 0 ? `<span class="cell-muted">Showing ${fmtNum(visible.length)} of ${fmtNum(sorted.length)}</span><button class="btn" data-show-all>Show all ${fmtNum(sorted.length)}</button>` : "");
  patchText(root.querySelector("#atk-count"), `${fmtNum(sorted.length)} IP${sorted.length === 1 ? "" : "s"} · click a row for the full story`);
}

/**
 * Attack techniques page: how far attackers got, which MITRE ATT&CK techniques were seen (as a matrix by
 * tactic), the decoy secret trail (honeytokens) and the known bot signatures (Mirai, crypto-miners).
 *
 * Shell once per visit, then only the parts whose data changed are patched (no re-animation on refresh).
 */

import { KillChainFunnel, STAGE_TEXT } from "../charts/funnel.js";
import { honeytrailMarkup, trailTipHtml } from "../components/honeytrail.js";
import { inspectAttacker } from "../components/inspector.js";
import { countUp, createTooltip } from "../core/chart.js";
import { asList, badgeProtocol, escapeHtml, fmtNum, timeAgo, timeCell } from "../core/escape.js";
import { store } from "../core/store.js";
import { icon, isTouch, mountRoot, patchHtml, patchText, pivot, skeletonLines } from "./inv-common.js";

const TACTICS = [
  "Initial Access",
  "Credential Access",
  "Execution",
  "Persistence",
  "Defense Evasion",
  "Discovery",
  "Lateral Movement",
  "Collection",
  "Command & Control",
  "Impact",
  "Other",
];

let funnel = null;
let mxTip = null;
let htTip = null;
let honeyMode = "trail"; // "trail" or "list", kept while the page is redrawn
let techIndex = []; // [{ id, name, score, tactic }] by data-mx index
let trailRef = { items: [], points: [] };
let honeyRef = [];
let botRef = [];
let tapped = null; // touch: element whose tooltip is showing
let honeySig = "";

export function destroyKillchain() {
  if (funnel) funnel.destroy();
  if (mxTip) mxTip.destroy();
  if (htTip) htTip.destroy();
  funnel = null;
  mxTip = null;
  htTip = null;
  tapped = null;
  honeySig = "";
}

function shell() {
  return `
  <div class="inv inv-killchain" data-inv-view="killchain">
    <section class="hero inv-hero">
      <div class="inv-hero-main">
        <div class="eyebrow">Attack techniques · mapped to MITRE ATT&amp;CK</div>
        <div class="big"><span id="kc-total">—</span><span class="chip flat" id="kc-chip">techniques seen</span></div>
        <div class="subline" id="kc-sub"><span class="skel-line" style="width:280px"></span></div>
      </div>
      <div class="actions inv-actions">
        <a class="btn" href="/api/v1/export/navigator.json" title="Import this file in the MITRE ATT&amp;CK Navigator">${icon("dl")}ATT&amp;CK layer</a>
      </div>
    </section>

    <div class="grid-asymmetric">
      <div class="card" style="--i:1">
        <div class="card-h">How far attackers got<span class="right cell-muted" id="kc-funnel-meta"></span></div>
        <div class="kc-funnel" id="kc-funnel"></div>
        <div class="kc-funnel-note" id="kc-funnel-note"></div>
      </div>
      <div class="card kc-bots" style="--i:2">
        <div class="card-h">Known bots<span class="right cell-muted">alerts that match a signature</span></div>
        <div id="kc-bots">${skeletonLines(4)}</div>
      </div>
    </div>

    <div class="card kc-matrix-card" style="--i:3">
      <div class="card-h">ATT&amp;CK matrix<span class="right cell-muted" id="kc-mx-meta">${isTouch() ? "tap a technique" : "click a technique to see its alerts"}</span></div>
      <div class="mx-wrap" id="kc-matrix" data-scroll-key="kc-matrix">${skeletonLines(5)}</div>
      <div class="mx-foot" id="kc-mx-foot"></div>
    </div>

    <div class="card kc-honey-card" style="--i:4">
      <div class="card-h">Decoy secrets
        <span class="right">
          <span class="cell-muted kc-honey-hint">who read a decoy file, and who logged in with its secret</span>
          <span class="seg" role="tablist" aria-label="Decoy secrets view">
            <button data-honey-mode="trail">Trail</button>
            <button data-honey-mode="list">List</button>
          </span>
        </span>
      </div>
      <div class="kc-honey" id="kc-honey">${skeletonLines(3)}</div>
    </div>
  </div>`;
}

/* ------------------------------------------------------------------ matrix */

function matrixHtml(matrix) {
  const byTactic = new Map();
  asList(matrix).forEach((col) => {
    if (!col || typeof col !== "object") return;
    const list = asList(col.techniques).filter((t) => t && typeof t === "object");
    if (list.length) byTactic.set(String(col.tactic || "Other"), list);
  });
  const order = [...TACTICS.filter((t) => byTactic.has(t)), ...[...byTactic.keys()].filter((t) => !TACTICS.includes(t))];
  const missing = TACTICS.filter((t) => !byTactic.has(t) && t !== "Other");
  techIndex = [];
  const all = order.flatMap((t) => byTactic.get(t));
  const total = all.reduce((n, t) => n + (Number(t.score) || 0), 0);
  const max = Math.max(1, ...all.map((t) => Number(t.score) || 0));
  const top = Math.max(...all.map((t) => Number(t.score) || 0), 0);

  if (!order.length) {
    return {
      html: `<div class="empty-state"><b>No techniques mapped yet</b>Each alert is matched to an ATT&amp;CK technique; they show up here as soon as attackers do something.</div>`,
      foot: "",
      count: 0,
      tactics: 0,
      total: 0,
    };
  }

  const cols = order
    .map((tactic) => {
      const techs = [...byTactic.get(tactic)].sort((a, b) => (Number(b.score) || 0) - (Number(a.score) || 0));
      const hits = techs.reduce((n, t) => n + (Number(t.score) || 0), 0);
      return `
      <div class="mx-col">
        <div class="mx-head"><span>${escapeHtml(tactic)}</span><b>${fmtNum(hits)}</b></div>
        ${techs
          .map((t) => {
            const score = Number(t.score) || 0;
            const h = score / max;
            const i = techIndex.push({ id: String(t.id || ""), name: String(t.name || t.id || ""), score, tactic, share: total ? score / total : 0 }) - 1;
            return `
            <button type="button" class="mx-tile${score === top && top > 0 ? " hot" : ""}" data-mx="${i}" style="--h:${h.toFixed(3)}" aria-label="${escapeHtml(`${t.id} ${t.name}: ${score} hits`)}">
              <span class="mx-id">${escapeHtml(t.id)}</span>
              <span class="mx-name">${escapeHtml(t.name || t.id)}</span>
              <span class="mx-hits">${fmtNum(score)}</span>
              <span class="mx-heat"><i style="transform:scaleX(${Math.max(0.03, h).toFixed(3)})"></i></span>
            </button>`;
          })
          .join("")}
      </div>`;
    })
    .join("");

  return {
    html: `<div class="mx" style="--cols:${order.length}">${cols}</div>`,
    foot: missing.length ? `<span class="cell-muted">Not seen yet:</span> ${missing.map((m) => `<span class="mx-miss">${escapeHtml(m)}</span>`).join("")}` : "",
    count: techIndex.length,
    tactics: order.filter((t) => t !== "Other").length,
    total,
  };
}

function techTip(t) {
  return `<div class="t">${escapeHtml(t.tactic)} · ${escapeHtml(t.id)}</div>
    <div class="v"><b>${escapeHtml(t.name)}</b></div>
    <div class="v">${fmtNum(t.score)} hit${t.score === 1 ? "" : "s"} · ${Math.round(t.share * 100)}% of all</div>
    <div class="t">${isTouch() ? "Tap again to see the alerts" : "Click to see the alerts"}</div>`;
}

function showTileTip(root, tile) {
  const t = techIndex[Number(tile.dataset.mx)];
  if (!t || !mxTip) return;
  const card = root.querySelector(".kc-matrix-card");
  const cr = card.getBoundingClientRect();
  const r = tile.getBoundingClientRect();
  mxTip.show(r.left - cr.left + r.width / 2, r.top - cr.top, techTip(t));
}

/* ------------------------------------------------------------------- bots */

function botsHtml(bots, alertsTotal) {
  const mirai = Number(bots.mirai_count) || 0;
  const miner = Number(bots.miner_count) || 0;
  const samples = [
    ...asList(bots.mirai_samples).map((a) => ({ ...a, _bot: "Mirai" })),
    ...asList(bots.miner_samples).map((a) => ({ ...a, _bot: "Miner" })),
  ]
    .filter((a) => a && typeof a === "object")
    .sort((a, b) => String(b.timestamp || "").localeCompare(String(a.timestamp || "")))
    .slice(0, 5);
  botRef = samples;
  const max = Math.max(1, mirai, miner);
  const row = (label, n, sub, expr) => `
    <button type="button" class="kc-bot" data-pivot="${expr}">
      <span class="kc-bot-top"><span>${label}</span><b>${fmtNum(n)}</b></span>
      <span class="inv-meter"><i style="transform:scaleX(${n ? Math.max(0.03, n / max).toFixed(3) : 0})"></i></span>
      <span class="kc-bot-sub">${sub} ${icon("chev")}</span>
    </button>`;
  return `
    <div class="kc-bot-pair">
      ${row("Mirai-style bots", mirai, "busybox probes and router malware", "tag:mirai")}
      ${row("Crypto-miners", miner, "xmrig and friends using the CPU", "tag:cryptominer")}
    </div>
    ${
      samples.length
        ? `<div class="kc-samples">
            <div class="kc-samples-h">Latest</div>
            ${samples
              .map(
                (b, i) => `
              <button type="button" class="kc-sample" data-bot-idx="${i}">
                <span class="kc-sample-cmd mono">${escapeHtml((b.payload_details && b.payload_details.command) || b.alert_reason || "")}</span>
                <span class="kc-sample-meta"><span class="atk-chip">${escapeHtml(b._bot)}</span><span class="mono">${escapeHtml(b.source_ip || "")}</span><span>${escapeHtml(timeAgo(b.timestamp))}</span></span>
              </button>`
              )
              .join("")}
          </div>`
        : `<div class="empty-state">No Mirai or crypto-miner activity seen${alertsTotal ? "" : " yet"}</div>`
    }`;
}

/* ------------------------------------------------------------- honeytokens */

function honeyHtml(honeytokens) {
  if (honeyMode === "trail") {
    let trail;
    try {
      trail = honeytrailMarkup(honeytokens);
    } catch (err) {
      console.error("[honeytrail]", err);
      honeyMode = "list";
      return honeyHtml(honeytokens);
    }
    trailRef = trail;
    return trail.html;
  }
  if (!honeytokens.length) return `<div class="empty-state ht-empty">Nobody has opened the decoy files yet</div>`;
  return `<div class="table-scroll bounded-md" data-scroll-key="kc-honey">
    <table class="soc-table kc-honey-table">
      <thead><tr><th style="width:120px;">Time</th><th style="width:160px;">Source IP</th><th style="width:96px;">Service</th><th>What happened</th></tr></thead>
      <tbody>
        ${honeytokens
          .map(
            (h, idx) => `
          <tr class="sev-row-CRITICAL" data-honey-idx="${idx}" tabindex="0">
            <td class="cell-end">${timeCell(h.timestamp)}</td>
            <td class="cell-primary"><span class="ip-link" data-inspect-ip="${escapeHtml(h.source_ip)}">${escapeHtml(h.source_ip)}</span></td>
            <td>${badgeProtocol(h.protocol)}</td>
            <td title="${escapeHtml(h.alert_reason)}">${escapeHtml(h.alert_reason)}</td>
          </tr>`
          )
          .join("")}
      </tbody>
    </table>
  </div>`;
}

function drawHoney(root, honeytokens, force) {
  const sig = JSON.stringify([honeyMode, honeytokens.map((h) => [h.id || h.alert_id, h.timestamp, h.source_ip])]);
  if (!force && sig === honeySig) return;
  honeySig = sig;
  honeyRef = honeytokens;
  if (htTip) htTip.hide();
  patchHtml(root.querySelector("#kc-honey"), honeyHtml(honeytokens));
  root.querySelectorAll("[data-honey-mode]").forEach((b) => b.classList.toggle("active", b.dataset.honeyMode === honeyMode));
}

/* ------------------------------------------------------------------- events */

function bindOnce(root) {
  let lastPointer = "mouse";
  root.addEventListener("pointerdown", (ev) => {
    lastPointer = ev.pointerType || "mouse";
  });

  root.addEventListener("click", (ev) => {
    const t = ev.target;
    const ip = t.closest("[data-inspect-ip]");
    if (ip) {
      ev.stopPropagation();
      inspectAttacker(ip.dataset.inspectIp);
      return;
    }
    const tile = t.closest("[data-mx]");
    if (tile) {
      const tech = techIndex[Number(tile.dataset.mx)];
      if (!tech) return;
      if (lastPointer !== "mouse" && tapped !== tile) {
        tapped = tile;
        root.querySelectorAll(".mx-tile.on").forEach((x) => x.classList.remove("on"));
        tile.classList.add("on");
        showTileTip(root, tile);
        return;
      }
      tapped = null;
      if (mxTip) mxTip.hide();
      pivot(`tech:${tech.id}`, "alerts");
      return;
    }
    const pv = t.closest("[data-pivot]");
    if (pv) {
      pivot(pv.dataset.pivot, "alerts");
      return;
    }
    const mode = t.closest("[data-honey-mode]");
    if (mode) {
      if (honeyMode !== mode.dataset.honeyMode) {
        honeyMode = mode.dataset.honeyMode;
        drawHoney(root, honeyRef, true);
      }
      return;
    }
    const dot = t.closest("[data-ht-idx]");
    if (dot) {
      const item = trailRef.items[Number(dot.dataset.htIdx)];
      if (item) store.openInspector("alert", item, "summary");
      return;
    }
    const hr = t.closest("tr[data-honey-idx]");
    if (hr) {
      const item = honeyRef[Number(hr.dataset.honeyIdx)];
      if (item) store.openInspector("alert", item, "summary");
      return;
    }
    const bot = t.closest("[data-bot-idx]");
    if (bot) {
      const item = botRef[Number(bot.dataset.botIdx)];
      if (item) store.openInspector("alert", item, "summary");
      return;
    }
    // tap elsewhere: drop a touch tooltip
    if (tapped) {
      tapped.classList.remove("on");
      tapped = null;
      if (mxTip) mxTip.hide();
    }
  });

  const matrixCard = root.querySelector(".kc-matrix-card");
  matrixCard.addEventListener("pointerover", (ev) => {
    if (ev.pointerType !== "mouse") return;
    const tile = ev.target.closest("[data-mx]");
    if (tile) showTileTip(root, tile);
    else if (mxTip) mxTip.hide();
  });
  matrixCard.addEventListener("pointerleave", () => mxTip && mxTip.hide());
  matrixCard.addEventListener("focusin", (ev) => {
    const tile = ev.target.closest("[data-mx]");
    if (tile && tile.matches(":focus-visible")) showTileTip(root, tile);
  });
  matrixCard.addEventListener("focusout", () => mxTip && mxTip.hide());
  root.querySelector("#kc-matrix").addEventListener("scroll", () => mxTip && mxTip.hide(), { passive: true });

  const honeyCard = root.querySelector(".kc-honey-card");
  const showDot = (dot) => {
    const p = trailRef.points && trailRef.points[Number(dot.dataset.htIdx)];
    if (!p || !htTip) return;
    const cr = honeyCard.getBoundingClientRect();
    const r = dot.getBoundingClientRect();
    htTip.show(r.left - cr.left + r.width / 2, r.top - cr.top, trailTipHtml(p));
  };
  honeyCard.addEventListener("pointerover", (ev) => {
    if (ev.pointerType !== "mouse") return;
    const dot = ev.target.closest("[data-ht-idx]");
    if (dot) showDot(dot);
    else if (htTip) htTip.hide();
  });
  honeyCard.addEventListener("pointerleave", () => htTip && htTip.hide());
  honeyCard.addEventListener("focusin", (ev) => {
    const dot = ev.target.closest("[data-ht-idx]");
    if (dot && dot.matches(":focus-visible")) showDot(dot);
  });
  honeyCard.addEventListener("focusout", () => htTip && htTip.hide());

  root.addEventListener("keydown", (ev) => {
    if (ev.key !== "Enter" && ev.key !== " ") return;
    const tr = ev.target.closest && ev.target.closest("tr[data-honey-idx]");
    if (tr) {
      ev.preventDefault();
      tr.click();
    }
  });
}

/* ------------------------------------------------------------------- render */

export function renderKillchain(container, state) {
  const { root, fresh } = mountRoot(container, "killchain", shell());
  if (fresh) {
    destroyKillchain();
    bindOnce(root);
    funnel = new KillChainFunnel(root.querySelector("#kc-funnel"), {
      onStageClick: (stage) => pivot(`stage:"${stage}"`, "sessions"),
    });
    mxTip = createTooltip(root.querySelector(".kc-matrix-card"));
    htTip = createTooltip(root.querySelector(".kc-honey-card"));
    root.querySelectorAll("[data-honey-mode]").forEach((b) => b.classList.toggle("active", b.dataset.honeyMode === honeyMode));
  }

  const data = state.data.killchain;
  if (!data) return;

  const honeytokens = asList(data.honeytokens).filter((h) => h && typeof h === "object");
  const bots = data.bot_signatures && typeof data.bot_signatures === "object" ? data.bot_signatures : {};
  const funnelData = asList(data.funnel);

  /* matrix */
  const mxSig = JSON.stringify(data.matrix || []);
  const mxEl = root.querySelector("#kc-matrix");
  let mx = mxEl._mx;
  if (mxEl._sig !== mxSig) {
    mx = matrixHtml(data.matrix);
    mxEl._sig = mxSig;
    mxEl._mx = mx;
    tapped = null;
    if (mxTip) mxTip.hide();
    patchHtml(mxEl, mx.html);
    patchHtml(root.querySelector("#kc-mx-foot"), mx.foot);
  }

  /* header */
  let passedOn = 0;
  try {
    passedOn = honeytrailMarkup(honeytokens).trail.passedOn || 0;
  } catch (_) {
    passedOn = 0;
  }
  countUp(root.querySelector("#kc-total"), mx.count, { key: "kc-total" });
  patchText(root.querySelector("#kc-chip"), `technique${mx.count === 1 ? "" : "s"} · ${mx.tactics} tactic${mx.tactics === 1 ? "" : "s"}`);
  patchHtml(
    root.querySelector("#kc-sub"),
    `<span>Sessions <b>${fmtNum(data.total_sessions || 0)}</b></span>
     <span>Technique hits <b>${fmtNum(mx.total)}</b></span>
     <span${honeytokens.length ? ' class="hot"' : ""}>Decoy hits <b>${fmtNum(honeytokens.length)}</b></span>
     ${passedOn ? `<span class="hot">Secrets passed on <b>${fmtNum(passedOn)}</b></span>` : ""}`
  );

  /* funnel */
  funnel.setData(funnelData);
  const fEl = root.querySelector("#kc-funnel");
  if (!funnelData.length) {
    if (!fEl.querySelector(".empty-state")) fEl.insertAdjacentHTML("afterbegin", `<div class="empty-state">No sessions yet</div>`);
  } else {
    fEl.querySelector(".empty-state")?.remove();
  }
  let drop = null;
  for (let i = 1; i < funnelData.length; i++) {
    const a = Number(funnelData[i - 1] && funnelData[i - 1].sessions) || 0;
    const b = Number(funnelData[i] && funnelData[i].sessions) || 0;
    if (a - b > 0 && (!drop || a - b > drop.n)) drop = { n: a - b, i };
  }
  const stageName = (st) => STAGE_TEXT[st && st.code] || STAGE_TEXT[st && st.stage] || String((st && (st.stage || st.code)) || "");
  const first = Number(funnelData[0] && funnelData[0].sessions) || 0;
  const last = funnelData.length ? Number(funnelData[funnelData.length - 1].sessions) || 0 : 0;
  patchHtml(
    root.querySelector("#kc-funnel-note"),
    drop && first
      ? `<span><span class="cell-muted">Biggest drop</span> ${escapeHtml(stageName(funnelData[drop.i - 1]))} → ${escapeHtml(stageName(funnelData[drop.i]))} <b>−${fmtNum(drop.n)}</b></span>
         <span><span class="cell-muted">Went all the way</span> <b class="${last ? "hot" : ""}">${Math.round((last / first) * 100)}%</b></span>`
      : ""
  );
  patchText(root.querySelector("#kc-funnel-meta"), funnelData.length ? `${fmtNum(data.total_sessions || 0)} sessions · click a step to list them` : "");

  /* bots */
  patchHtml(root.querySelector("#kc-bots"), botsHtml(bots, mx.total));

  /* decoy secrets */
  drawHoney(root, honeytokens, false);
}

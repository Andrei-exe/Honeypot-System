/**
 * Campaigns page: attackers that are linked to each other.
 * A campaign = IPs that share a malware server, a script, a decoy secret or most of their password list.
 * A family = IPs that behave alike (same protocols and commands).
 *
 * The force graph is created once per visit and only receives new data when the groups change, so it keeps
 * its layout across the 4 s refresh. Hovering a card lights its nodes; clicking selects it (accent).
 */

import { ForceGraph } from "../charts/graph.js";
import { inspectAttacker } from "../components/inspector.js";
import { countUp } from "../core/chart.js";
import { asList, escapeHtml, fmtNum } from "../core/escape.js";
import { store } from "../core/store.js";
import { icon, isTouch, mountRoot, patchHtml, patchText, pivot, sentenceList, skeletonLines } from "./inv-common.js";

let graph = null;
let lastSig = "";
let selected = null; // "camp:0" / "fam:1"
let campaignsRef = [];
let familiesRef = [];

export function destroyCampaigns() {
  lastSig = "";
  if (graph) {
    graph.destroy();
    graph = null;
  }
}

function campaignName(idx) {
  return `Campaign ${idx + 1}`;
}

function cap(s) {
  const t = String(s || "");
  return t ? t[0].toUpperCase() + t.slice(1) : t;
}

function behaviourText(b) {
  const s = String(b || "");
  const [k, v] = s.includes(":") ? s.split(/:(.*)/s) : ["", s];
  if (k === "proto") return `uses ${v}`;
  if (k === "stage") return v;
  if (k === "cmd") return `runs ${v}`;
  return s.replace(/_/g, " ");
}

function shell() {
  const touch = isTouch();
  return `
  <div class="inv inv-campaigns" data-inv-view="campaigns">
    <section class="hero inv-hero">
      <div class="inv-hero-main">
        <div class="eyebrow">Campaigns · attackers that work together or run the same tool</div>
        <div class="big"><span id="cmp-total">—</span><span class="chip flat" id="cmp-chip">campaigns</span></div>
        <div class="subline" id="cmp-sub"><span class="skel-line" style="width:260px"></span></div>
      </div>
    </section>

    <div class="grid-asymmetric cmp-grid">
      <div class="card cmp-graph-card" style="--i:1">
        <div class="card-h">How attackers are linked
          <span class="right">
            <button class="icon-btn sm" data-zoom="out" aria-label="Zoom out" title="Zoom out"><span aria-hidden="true">−</span></button>
            <button class="icon-btn sm" data-zoom="in" aria-label="Zoom in" title="Zoom in">${icon("plus")}</button>
            <button class="btn sm ghost" data-zoom="fit">Fit</button>
          </span>
        </div>
        <div class="cg-host" id="cmp-graph"><div class="cg-skel skeleton"></div></div>
        <div class="cmp-graph-foot">
          <span class="cg-legend">
            <span><i class="lg lg-camp"></i>Campaign</span>
            <span><i class="lg lg-fam"></i>Family</span>
            <span><i class="lg lg-srv"></i>Malware server</span>
            <span><i class="lg lg-ip"></i>Attacker IP</span>
          </span>
          <span class="cg-hint">${touch ? "Tap a node to see who it is · pinch to zoom" : "Hover a node to see who it is · drag to move · Ctrl + scroll to zoom"}</span>
        </div>
      </div>

      <div class="cmp-side">
        <div class="card cmp-list-card" style="--i:2">
          <div class="card-h">Campaigns<span class="right cell-muted" id="cmp-camp-meta"></span></div>
          <div class="cmp-list" id="cmp-camps" data-scroll-key="cmp-camps">${skeletonLines(4)}</div>
        </div>
        <div class="card cmp-list-card" style="--i:3">
          <div class="card-h">Behaviour families<span class="right cell-muted">same protocols and commands</span></div>
          <div class="cmp-list" id="cmp-fams" data-scroll-key="cmp-fams">${skeletonLines(3)}</div>
        </div>
      </div>
    </div>
  </div>`;
}

function campaignCard(c, idx) {
  const id = `camp:${idx}`;
  const ips = asList(c.ips);
  const servers = asList(c.servers);
  const reasons = asList(c.reasons).map(String);
  const why = reasons.length ? `${cap(sentenceList(reasons))}.` : "Linked activity.";
  return `
    <article class="cmp-card ${selected === id ? "sel" : ""}" data-group="${id}" tabindex="0" aria-label="${escapeHtml(campaignName(idx))}">
      <header>
        <span class="cmp-name">${escapeHtml(campaignName(idx))}</span>
        <span class="cmp-size"><b>${fmtNum(c.size || ips.length)}</b> IPs</span>
      </header>
      <p class="cmp-why">${escapeHtml(why)}</p>
      ${servers.length ? `<div class="cmp-servers">Malware from ${servers.slice(0, 3).map((s) => `<span class="mono">${escapeHtml(s)}</span>`).join(", ")}${servers.length > 3 ? ` +${servers.length - 3}` : ""}</div>` : ""}
      <div class="cmp-ips">
        ${ips.slice(0, 6).map((ip) => `<button type="button" class="cmp-ip" data-inspect-ip="${escapeHtml(ip)}">${escapeHtml(ip)}</button>`).join("")}
        ${ips.length > 6 ? `<span class="cmp-more">+${fmtNum(ips.length - 6)} more</span>` : ""}
      </div>
      <footer><button type="button" class="btn sm ghost" data-details="${idx}">Details</button></footer>
    </article>`;
}

function familyCard(f, idx) {
  const id = `fam:${idx}`;
  const traits = asList(f.common_behavior).slice(0, 4).map(behaviourText);
  return `
    <article class="cmp-card fam ${selected === id ? "sel" : ""}" data-group="${id}" tabindex="0" aria-label="${escapeHtml(f.label || "Family")}">
      <header>
        <span class="cmp-name">${escapeHtml(cap(f.label || "Unnamed family"))}</span>
        <span class="cmp-size"><b>${fmtNum(f.size || asList(f.ips).length)}</b> IPs</span>
      </header>
      ${traits.length ? `<div class="cmp-traits">${traits.map((t) => `<span class="atk-chip">${escapeHtml(t)}</span>`).join("")}</div>` : ""}
      <footer>
        <button type="button" class="btn sm ghost" data-fam-details="${idx}">Details</button>
        <button type="button" class="btn sm ghost" data-fam-filter="${escapeHtml(f.label || "")}">Their sessions</button>
      </footer>
    </article>`;
}

function applySelection(root) {
  root.querySelectorAll("[data-group]").forEach((el) => el.classList.toggle("sel", el.dataset.group === selected));
  if (graph) graph.select(selected);
}

function bindOnce(root) {
  root.addEventListener("click", (ev) => {
    const t = ev.target;
    const zoom = t.closest("[data-zoom]");
    if (zoom && graph) {
      if (zoom.dataset.zoom === "in") graph.zoomBy(1.3);
      else if (zoom.dataset.zoom === "out") graph.zoomBy(1 / 1.3);
      else graph.resetView();
      return;
    }
    const ip = t.closest("[data-inspect-ip]");
    if (ip) {
      inspectAttacker(ip.dataset.inspectIp);
      return;
    }
    const det = t.closest("[data-details]");
    if (det) {
      const idx = Number(det.dataset.details);
      const c = campaignsRef[idx];
      if (c) store.openInspector("campaign", { ...c, name: campaignName(idx) }, "summary");
      return;
    }
    const famDet = t.closest("[data-fam-details]");
    if (famDet) {
      const f = familiesRef[Number(famDet.dataset.famDetails)];
      if (f) store.openInspector("family", f, "summary");
      return;
    }
    const famFilter = t.closest("[data-fam-filter]");
    if (famFilter) {
      pivot(`family:"${famFilter.dataset.famFilter}"`, "sessions");
      return;
    }
    const card = t.closest("[data-group]");
    if (card) {
      selected = selected === card.dataset.group ? null : card.dataset.group;
      applySelection(root);
      if (selected && window.matchMedia("(max-width: 820px)").matches) {
        root.querySelector(".cmp-graph-card")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }
    }
  });
  root.addEventListener("keydown", (ev) => {
    if ((ev.key === "Enter" || ev.key === " ") && ev.target.matches && ev.target.matches("[data-group]")) {
      ev.preventDefault();
      ev.target.click();
    }
  });
  // hover / focus a card -> light its nodes in the graph
  const lit = (ev) => {
    if (ev.pointerType && ev.pointerType !== "mouse") return;
    const card = ev.target.closest && ev.target.closest("[data-group]");
    if (graph) graph.highlight(card ? card.dataset.group : null);
  };
  root.querySelector(".cmp-side").addEventListener("pointerover", lit);
  root.querySelector(".cmp-side").addEventListener("pointerleave", () => graph && graph.highlight(null));
  root.querySelector(".cmp-side").addEventListener("focusin", (ev) => {
    const card = ev.target.closest("[data-group]");
    if (graph && card) graph.highlight(card.dataset.group);
  });
  root.querySelector(".cmp-side").addEventListener("focusout", () => graph && graph.highlight(null));
}

export function renderCampaigns(container, state) {
  const { root, fresh } = mountRoot(container, "campaigns", shell());
  if (fresh) {
    destroyCampaigns();
    bindOnce(root);
  }

  const data = state.data.campaigns;
  if (!data) return;

  const sig = JSON.stringify([data.campaigns, data.families, data.graph, data.total_campaigns, data.total_families]);
  if (sig === lastSig && graph) return; // same groups: leave the graph and the cards alone
  lastSig = sig;

  const campaigns = asList(data.campaigns).filter((c) => c && typeof c === "object");
  const families = asList(data.families).filter((f) => f && typeof f === "object");
  campaignsRef = campaigns;
  familiesRef = families;
  const g = { nodes: asList(data.graph && data.graph.nodes), edges: asList(data.graph && data.graph.edges) };

  /* header */
  const totalC = Number(data.total_campaigns) || campaigns.length;
  const totalF = Number(data.total_families) || families.length;
  countUp(root.querySelector("#cmp-total"), totalC, { key: "cmp-total" });
  patchText(root.querySelector("#cmp-chip"), `campaign${totalC === 1 ? "" : "s"}`);
  const linked = new Set(campaigns.flatMap((c) => asList(c.ips)));
  const servers = new Set(campaigns.flatMap((c) => asList(c.servers)));
  const biggest = Math.max(0, ...campaigns.map((c) => Number(c.size) || asList(c.ips).length));
  patchHtml(
    root.querySelector("#cmp-sub"),
    `<span>Behaviour families <b>${fmtNum(totalF)}</b></span>
     <span>IPs in a campaign <b>${fmtNum(linked.size)}</b></span>
     ${biggest ? `<span>Biggest <b>${fmtNum(biggest)} IPs</b></span>` : ""}
     ${servers.size ? `<span>Malware servers <b>${fmtNum(servers.size)}</b></span>` : ""}`
  );

  /* graph */
  const host = root.querySelector("#cmp-graph");
  if (!graph) {
    host.querySelector(".cg-skel")?.remove();
    graph = new ForceGraph(host, {
      onNodeClick: (node) => {
        if (node.kind === "ip" && node.meta && node.meta.ip) {
          inspectAttacker(node.meta.ip);
        } else if (node.kind === "campaign" || node.kind === "family") {
          selected = selected === node.id ? null : node.id;
          applySelection(root);
          root.querySelector(`[data-group="${node.id}"]`)?.scrollIntoView({ behavior: "smooth", block: "nearest" });
        } else if (node.kind === "server") {
          pivot(`${node.label}`, "alerts");
        }
      },
      onBackground: () => {
        if (!selected) return;
        selected = null;
        applySelection(root);
      },
    });
  }
  graph.setData(g);
  if (selected && !g.nodes.some((n) => n && n.id === selected)) selected = null;
  graph.select(selected);
  root.querySelector(".cmp-graph-card").classList.toggle("is-empty", !g.nodes.length);

  /* lists */
  patchText(root.querySelector("#cmp-camp-meta"), campaigns.length ? (isTouch() ? "tap a card to light it up" : "hover to light up · click to pin") : "");
  patchHtml(
    root.querySelector("#cmp-camps"),
    campaigns.length
      ? campaigns.map(campaignCard).join("")
      : `<div class="empty-state"><b>No campaigns yet</b>They appear when 2 or more IPs share a malware server, a script, a decoy secret or most of their passwords.</div>`
  );
  patchHtml(
    root.querySelector("#cmp-fams"),
    families.length
      ? families.map(familyCard).join("")
      : `<div class="empty-state"><b>No families yet</b>They appear when 2 or more IPs behave alike.</div>`
  );
  applySelection(root);
}

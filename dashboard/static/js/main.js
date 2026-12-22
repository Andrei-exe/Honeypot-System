/**
 * Dashboard entry point.
 * Loads data from the API, switches between the 7 pages, keeps the top bar
 * and side menu up to date, and wires up search, shortcuts and the details panel.
 *
 * Safety nets:
 *  - a page that throws while rendering shows an error box instead of a blank screen
 *  - if the threat engine is unreachable, the last data stays visible with a banner
 *  - table scroll position survives the 4-second live refresh
 */

import { inspectAttacker, initInspectorResizer, renderInspector } from "./components/inspector.js";
import { initCopilot } from "./components/copilot.js";
import { initCommandPalette } from "./components/palette.js";
import { api } from "./core/api.js";
import { escapeHtml, fmtNum, fmtShort, showToast } from "./core/escape.js";
import { parseQuery } from "./core/query.js";
import { rowKey } from "./core/selection.js";
import { initShortcuts } from "./core/shortcuts.js";
import { store } from "./core/store.js";
import { threatLevel } from "./core/threat.js";
import { destroyAlerts, getAlertsRows, renderAlerts } from "./views/alerts.js";
import { getAttackersRows, renderAttackers } from "./views/attackers.js";
import { destroyCampaigns, renderCampaigns } from "./views/campaigns.js";
import { renderDefense } from "./views/defense.js";
import { destroyKillchain, renderKillchain } from "./views/killchain.js";
import { destroyOverview, getOverviewRows, OVERVIEW_ROW_LIMIT, renderOverview } from "./views/overview.js";
import { getSessionsRows, renderSessions } from "./views/sessions.js";

const RENDERERS = {
  overview: renderOverview,
  alerts: renderAlerts,
  sessions: renderSessions,
  campaigns: renderCampaigns,
  attackers: renderAttackers,
  killchain: renderKillchain,
  defense: renderDefense,
};

const FETCHERS = {
  overview: (force) => api.getOverview(force),
  alerts: (force) => api.getAlerts(force),
  sessions: (force) => api.getSessions(500, force),
  campaigns: (force) => api.getCampaigns(force),
  attackers: (force) => api.getAttackers(force),
  killchain: (force) => api.getKillchain(force),
  defense: (force) => api.getDefense(force),
};

let pollTimer = null;
let activeRenderedView = null;

function destroyCurrentCanvasViews() {
  for (const destroy of [destroyOverview, destroyAlerts, destroyCampaigns, destroyKillchain]) {
    try {
      destroy();
    } catch (err) {
      console.error("[dashboard] cleanup failed", err);
    }
  }
}

async function fetchForView(view, force = false) {
  const fetcher = FETCHERS[view];
  if (!fetcher) return;
  try {
    const res = await fetcher(force);
    store.setData(view, res);
  } catch (err) {
    if (err && err.name === "AbortError") return;
    store.setError(err.message || "threat-engine unreachable");
  }
}

async function backgroundOverviewRefresh() {
  if (store.get().view === "overview") return;
  try {
    store.setData("overview", await api.getOverview(false));
  } catch {
    // The active page already shows the error
  }
}

function schedulePolling() {
  if (pollTimer) {
    window.clearInterval(pollTimer);
    pollTimer = null;
  }
  const st = store.get();
  if (!st.live) return;
  let tick = 0;
  pollTimer = window.setInterval(() => {
    const cur = store.get();
    if (!cur.live || document.hidden) return;
    fetchForView(cur.view, false);
    tick += 1;
    if (tick % 4 === 0) backgroundOverviewRefresh();
  }, st.refreshMs || 4000);
}

/* ---------- Top bar, side menu, tab bar, offline banner ---------- */

const PAGE_NAMES = {
  overview: "Overview",
  alerts: "Alerts",
  sessions: "Sessions",
  campaigns: "Campaigns",
  attackers: "Attackers",
  killchain: "Attack techniques",
  defense: "Defense",
};
const TABBAR_VIEWS = new Set(["overview", "alerts", "sessions", "attackers"]);

/** Writes text / classes only when they changed, so the 4 s poll does not touch the DOM needlessly. */
function setText(el, text) {
  if (el && el.textContent !== text) el.textContent = text;
}

function setClass(el, cls) {
  if (el && el.className !== cls) el.className = cls;
}

/** Quiet / Active / Under attack, in the top bar. Never breaks the page. */
function updateThreatPill(st) {
  try {
    const el = document.getElementById("threat-pill");
    if (!el) return;
    const ov = st.data.overview;
    if (!ov || !st.telemetry.online) {
      el.classList.add("hidden");
      return;
    }
    const t = threatLevel(ov.recent_alerts);
    setClass(el, `threat-pill threat ${t.level}`);
    setText(el.querySelector(".threat-label"), t.label);
    setText(el.querySelector(".threat-reason"), t.reason);
    const tip = `${t.label}: ${t.reason}. Click to see the alerts.`;
    if (el.title !== tip) el.title = tip;
    el.dataset.level = t.level;
  } catch (err) {
    console.error("[dashboard] threat level", err);
  }
}

function updateChrome(st) {
  const led = document.getElementById("tel-status-led");
  const stText = document.getElementById("tel-status-text");
  const pill = document.getElementById("tel-status");
  const syncEl = document.getElementById("tel-sync");
  const liveBtn = document.getElementById("btn-live");
  const shell = document.getElementById("soc-shell");
  const tel = st.telemetry;
  const connecting = !tel.lastSync && tel.online;

  setClass(led, `led pulse ${connecting ? "warn" : tel.online ? "ok" : "crit"}`);
  setText(stText, connecting ? "Connecting…" : tel.online ? "Agent online" : "Engine offline");
  if (pill) pill.classList.toggle("offline", !tel.online);

  if (pill) {
    const h = (st.data.overview && st.data.overview.session_health) || {};
    const title = [
      tel.error ? `Error: ${tel.error}` : "Connected to threat-engine",
      `API response: ${Number(tel.latencyMs || 0).toFixed(0)} ms`,
      `Sessions stored: ${fmtNum(h.total_stored || 0)} of ${fmtNum(h.capacity || 2000)}`,
      `GeoIP: ${tel.geoip ? "on" : "off"}`,
    ].join("\n");
    if (pill.title !== title) pill.title = title;
  }

  const syncText = tel.lastSync ? `Updated ${fmtShort(tel.lastSync)}` : "";
  setText(syncEl, syncText);
  setText(
    document.getElementById("sheet-status"),
    `${tel.online ? "Agent online" : "Engine offline"}${syncText ? ` · ${syncText}` : ""}${st.live ? "" : " · live updates paused"}`
  );

  updateThreatPill(st);

  if (liveBtn) {
    setClass(liveBtn, `icon-btn ${st.live ? "live-on" : "live-paused"}`);
    liveBtn.setAttribute("aria-pressed", st.live ? "true" : "false");
    const tip = st.live ? "Live · Space to pause" : "Paused · Space to resume";
    if (liveBtn.dataset.tip !== tip) liveBtn.dataset.tip = tip;
  }
  setText(document.getElementById("sheet-live-label"), st.live ? "Pause live updates" : "Resume live updates");

  const banner = document.getElementById("offline-banner");
  if (banner) {
    banner.classList.toggle("hidden", tel.online);
    if (!tel.online) {
      setText(
        banner,
        tel.lastSync
          ? `Can't reach the threat engine. Showing data from ${fmtShort(tel.lastSync)}. Retrying automatically…`
          : "Can't reach the threat engine. Retrying automatically…"
      );
    }
  }

  // Active page: sidebar, tab bar, More sheet, breadcrumb, tab title
  document.querySelectorAll(".nav-item[data-view], .tab[data-view], .sheet-item[data-view]").forEach((btn) => {
    const on = btn.dataset.view === st.view;
    btn.classList.toggle("active", on);
    if (on) btn.setAttribute("aria-current", "page");
    else btn.removeAttribute("aria-current");
  });
  document.getElementById("tab-more")?.classList.toggle("active", !TABBAR_VIEWS.has(st.view));
  const pageName = PAGE_NAMES[st.view] || "Overview";
  setText(document.getElementById("crumb-page"), pageName);
  const docTitle = `${pageName} · Honeypot`;
  if (document.title !== docTitle) document.title = docTitle;

  const ov = st.data.overview;
  if (ov) {
    const setCnt = (id, val, isAlert = false) => {
      const el = document.getElementById(id);
      if (!el) return;
      const text = fmtNum(val || 0);
      setText(el, text);
      el.classList.toggle("alert", Boolean(isAlert && val > 0));
      const disp = val > 0 ? "" : "none";
      if (el.style.display !== disp) el.style.display = disp;
      document.querySelectorAll(`[data-count-for="${id}"]`).forEach((m) => setText(m, val > 0 ? text : ""));
    };
    const stats = ov.stats || {};
    const c = ov.counters || {};
    const h = ov.session_health || {};
    const critical = Number((stats.alerts_by_severity || {}).CRITICAL || 0);
    setCnt("nav-cnt-alerts", stats.total_alerts, critical > 0);
    document.getElementById("tab-dot-alerts")?.classList.toggle("on", critical > 0);
    setCnt("nav-cnt-sessions", h.total_stored);
    const campData = st.data.campaigns;
    if (campData) setCnt("nav-cnt-campaigns", (campData.total_campaigns || 0) + (campData.total_families || 0));
    setCnt("nav-cnt-attackers", stats.unique_attacker_ips);
    setCnt("nav-cnt-honeytokens", c.honeytokens, true);
  }

  const qStatus = document.getElementById("dsl-query-status");
  const parsed = parseQuery(st.query);
  setText(qStatus, parsed.empty ? "" : `${parsed.clauses.length} filter${parsed.clauses.length === 1 ? "" : "s"}`);
  if (shell) {
    shell.classList.toggle("has-query", !parsed.empty);
    shell.classList.toggle("insp-open", Boolean(st.inspector && st.inspector.open));
  }
  document.querySelectorAll("[data-dsl-append]").forEach((chip) => {
    chip.classList.toggle("active", st.query.trim() === chip.dataset.dslAppend);
  });
}

/* ---------- Page rendering ---------- */

function renderWorkspace(st) {
  const host = document.getElementById("workspace-main");
  if (!host) return;

  const sameView = activeRenderedView === st.view;
  const pageScroll = host.scrollTop;
  const innerScroll = {};
  if (sameView) {
    host.querySelectorAll("[data-scroll-key]").forEach((el) => {
      innerScroll[el.dataset.scrollKey] = el.scrollTop;
    });
  } else {
    destroyCurrentCanvasViews();
    activeRenderedView = st.view;
    enteredView = null;
    host.classList.remove("is-entering");
  }

  const render = RENDERERS[st.view];
  try {
    if (render) render(host, st);
  } catch (err) {
    console.error(`[dashboard] page "${st.view}" failed to render`, err);
    destroyCurrentCanvasViews();
    host.innerHTML = `
      <div class="error-panel">
        <h3>This page could not be displayed</h3>
        <p>The rest of the dashboard still works. The data probably has a format this page did not expect.</p>
        <code>${escapeHtml(err && err.message ? err.message : String(err))}</code>
        <button class="btn" id="btn-retry-render">Try again</button>
      </div>`;
    host.querySelector("#btn-retry-render")?.addEventListener("click", () => {
      activeRenderedView = null;
      fetchForView(st.view, true);
      renderWorkspace(store.get());
    });
    return;
  }

  if (sameView) {
    host.querySelectorAll("[data-scroll-key]").forEach((el) => {
      const top = innerScroll[el.dataset.scrollKey];
      if (top) el.scrollTop = top;
    });
    host.scrollTop = pageScroll;
  } else {
    host.scrollTop = 0;
  }
  markPageEntering(host, st.view);
}

/**
 * Cards rise in once, the first time a page is drawn with real content
 * (not on every 4 s refresh). CSS: .is-entering .card / .panel.
 */
let enteredView = null;
let enteringTimer = 0;
function markPageEntering(host, view) {
  if (enteredView === view) return;
  if (!host.querySelector(".card, .panel, .kpi-cell")) return; // still "Loading…"
  enteredView = view;
  host.classList.add("is-entering");
  window.clearTimeout(enteringTimer);
  enteringTimer = window.setTimeout(() => host.classList.remove("is-entering"), 1400);
}

function safeRenderInspector() {
  try {
    renderInspector();
  } catch (err) {
    console.error("[dashboard] details panel failed", err);
  }
}

/* ---------- Row selection (by key, not by position) ---------- */

function updateSelectedRowHighlight(key) {
  const host = document.getElementById("workspace-main");
  if (!host) return;
  host.querySelectorAll("tbody tr[data-row-key]").forEach((tr) => {
    const isSel = key !== null && tr.dataset.rowKey === key;
    tr.classList.toggle("selected", isSel);
    if (isSel) tr.scrollIntoView({ block: "nearest" });
  });
}

function getActiveTableRows(view) {
  if (view === "overview") return getOverviewRows();
  if (view === "alerts") return getAlertsRows();
  if (view === "sessions") return getSessionsRows();
  if (view === "attackers") return getAttackersRows();
  return [];
}

function findSelectedIndex(st, rows) {
  if (st.selectedKey === null || st.selectedKey === undefined) return -1;
  return rows.findIndex((r) => rowKey(st.view, r) === st.selectedKey);
}

function moveRowSelection(delta) {
  const st = store.get();
  const rows = getActiveTableRows(st.view);
  if (!rows.length) return false;
  const maxIdx = st.view === "overview" ? Math.min(OVERVIEW_ROW_LIMIT - 1, rows.length - 1) : rows.length - 1;
  const cur = findSelectedIndex(st, rows);
  let next = cur < 0 ? (delta > 0 ? 0 : maxIdx) : cur + delta;
  next = Math.max(0, Math.min(maxIdx, next));
  store.set({ selectedKey: rowKey(st.view, rows[next]) }, "selection");
  return true;
}

function openSelectedRow() {
  const st = store.get();
  const rows = getActiveTableRows(st.view);
  const idx = findSelectedIndex(st, rows);
  if (idx < 0) return false;
  const item = rows[idx];

  if (st.view === "overview" || st.view === "alerts") {
    store.openInspector("alert", item, "summary");
    return true;
  }
  if (st.view === "sessions") {
    store.openInspector("session", item, "summary");
    return true;
  }
  if (st.view === "attackers") {
    inspectAttacker(item.ip);
    return true;
  }
  return false;
}

/* ---------- Page in the URL (#alerts), so refresh and Back work ---------- */

function viewFromHash() {
  const v = decodeURIComponent(window.location.hash.replace(/^#\/?/, ""));
  return RENDERERS[v] ? v : null;
}

function syncHash(view) {
  if (viewFromHash() !== view) window.location.hash = view;
}

/* ---------- Static controls ---------- */

function bindHelpPopover() {
  const btn = document.getElementById("btn-help");
  const pop = document.getElementById("help-pop");
  if (!btn || !pop) return;
  btn.addEventListener("click", (ev) => {
    ev.stopPropagation();
    pop.classList.toggle("hidden");
  });
  document.addEventListener("click", (ev) => {
    if (!pop.contains(ev.target)) pop.classList.add("hidden");
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") pop.classList.add("hidden");
  });
}

/* ---------- Sheets (More / Export), tablet rail, mobile search ---------- */

const SHEET_MS = 380;
let openSheetName = null;

function shellEl() {
  return document.getElementById("soc-shell");
}

function openSheet(name) {
  const sheet = document.getElementById(`sheet-${name}`);
  const backdrop = document.getElementById("sheet-backdrop");
  if (!sheet || !backdrop) return;
  if (openSheetName && openSheetName !== name) closeSheets(true);
  openSheetName = name;
  sheet.hidden = false;
  sheet.style.transform = "";
  void sheet.offsetWidth; // start the transition from the closed position
  sheet.classList.add("open");
  backdrop.classList.add("open");
  window.setTimeout(() => sheet.querySelector(".sheet-item")?.focus({ preventScroll: true }), 60);
}

function closeSheets(instant = false) {
  const backdrop = document.getElementById("sheet-backdrop");
  backdrop?.classList.remove("open");
  document.querySelectorAll(".sheet.open, .sheet:not([hidden])").forEach((sheet) => {
    sheet.classList.remove("open");
    sheet.style.transform = "";
    const hide = () => {
      if (!sheet.classList.contains("open")) sheet.hidden = true;
    };
    if (instant) hide();
    else window.setTimeout(hide, SHEET_MS);
  });
  openSheetName = null;
}

const RAIL_KEY = "honeypot.menu";
const RAIL_MS = 260;
const isDesktop = () => window.matchMedia("(min-width: 1181px)").matches;
let railTimer = null;

/** Tablet: opens / closes the full menu over the page. */
function setRail(open) {
  shellEl()?.classList.toggle("rail-open", Boolean(open));
  syncRailButton();
}

/** Desktop: full menu or icons only. The choice is remembered in this browser. */
function setRailMini(mini, { animate = true, save = true } = {}) {
  const shell = shellEl();
  if (!shell) return;
  if (animate) {
    shell.classList.add("rail-anim");
    window.clearTimeout(railTimer);
    railTimer = window.setTimeout(() => shell.classList.remove("rail-anim"), RAIL_MS);
  }
  shell.classList.toggle("rail-mini", Boolean(mini));
  if (save) {
    try {
      window.localStorage.setItem(RAIL_KEY, mini ? "mini" : "full");
    } catch {
      // storage blocked: the menu still works, it is just not remembered
    }
  }
  syncRailButton();
}

function savedRailMini() {
  try {
    return window.localStorage.getItem(RAIL_KEY) === "mini";
  } catch {
    return false;
  }
}

function syncRailButton() {
  const shell = shellEl();
  const btn = document.getElementById("btn-rail");
  if (!shell || !btn) return;
  const expanded = isDesktop() ? !shell.classList.contains("rail-mini") : shell.classList.contains("rail-open");
  btn.setAttribute("aria-expanded", String(expanded));
  btn.setAttribute("aria-label", expanded ? "Collapse the menu" : "Expand the menu");
  btn.dataset.tip = expanded ? "Collapse" : "Expand";
  // icons only: the browser tooltip names each page
  btn.title = btn.dataset.tip;
  document.querySelectorAll(".nav-rail .nav-item[data-tip]").forEach((el) => {
    if (expanded) el.removeAttribute("title");
    else el.title = el.dataset.tip;
  });
}

function toggleRail() {
  if (isDesktop()) setRailMini(!shellEl()?.classList.contains("rail-mini"));
  else setRail(!shellEl()?.classList.contains("rail-open"));
}

function refreshNow() {
  fetchForView(store.get().view, true);
  backgroundOverviewRefresh();
  showToast("Refreshed");
  const btn = document.getElementById("btn-refresh");
  if (btn) {
    btn.classList.remove("spin");
    void btn.offsetWidth;
    btn.classList.add("spin");
    window.setTimeout(() => btn.classList.remove("spin"), 800);
  }
}

/**
 * Drag a bottom sheet down to close it (phones). Starts only on the handle /
 * header area (canStart), never inside scrolling content.
 */
function bindDragToClose(el, { canStart, onClose, enabled }) {
  if (!el) return;
  let startY = 0;
  let lastY = 0;
  let lastT = 0;
  let vel = 0;
  let dy = 0;
  let active = false;
  let pid = null;

  el.addEventListener("pointerdown", (ev) => {
    if (!enabled() || ev.button > 0 || !canStart(ev)) return;
    active = true;
    pid = ev.pointerId;
    startY = lastY = ev.clientY;
    lastT = performance.now();
    vel = 0;
    dy = 0;
    el.classList.add("dragging");
    el.classList.remove("settling");
  });

  el.addEventListener("pointermove", (ev) => {
    if (!active || ev.pointerId !== pid) return;
    if (Math.abs(ev.clientY - startY) > 4 && !el.hasPointerCapture(pid)) {
      try {
        el.setPointerCapture(pid);
      } catch {
        // pointer already gone
      }
    }
    const now = performance.now();
    vel = (ev.clientY - lastY) / Math.max(1, now - lastT);
    lastY = ev.clientY;
    lastT = now;
    dy = Math.max(0, ev.clientY - startY);
    el.style.transform = `translateY(${dy}px)`;
  });

  const end = (ev) => {
    if (!active || (ev && ev.pointerId !== pid)) return;
    active = false;
    el.classList.remove("dragging");
    const close = dy > Math.min(140, el.offsetHeight * 0.25) || (vel > 0.6 && dy > 24);
    el.classList.add("settling");
    el.style.transform = close ? "translateY(100%)" : "";
    window.setTimeout(() => {
      el.classList.remove("settling");
      if (close) {
        onClose();
        el.style.transform = "";
      }
    }, close ? 260 : 300);
  };
  el.addEventListener("pointerup", end);
  el.addEventListener("pointercancel", end);
}

const isPhone = () => window.matchMedia("(max-width: 820px)").matches;

function bindShellControls() {
  // Any page link: sidebar, tab bar, More sheet
  document.querySelectorAll(".nav-item[data-view], .tab[data-view], .sheet-item[data-view]").forEach((btn) => {
    btn.addEventListener("click", () => {
      store.setView(btn.dataset.view);
      closeSheets();
      setRail(false);
    });
  });

  document.querySelectorAll("[data-open-sheet]").forEach((btn) => {
    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      setRail(false);
      openSheet(btn.dataset.openSheet);
    });
  });

  document.querySelectorAll("[data-close-sheet]").forEach((btn) => btn.addEventListener("click", () => closeSheets()));
  document.getElementById("sheet-backdrop")?.addEventListener("click", () => closeSheets());
  document.querySelectorAll("#sheet-export a.sheet-item").forEach((a) => a.addEventListener("click", () => closeSheets()));

  const actions = {
    assistant: () => document.getElementById("btn-copilot")?.click(),
    palette: () => store.setPalette(true),
    live: () => {
      store.toggleLive();
      showToast(store.get().live ? "Live updates on" : "Live updates paused");
    },
    refresh: refreshNow,
  };
  document.querySelectorAll(".sheet-item[data-action]").forEach((btn) => {
    btn.addEventListener("click", () => {
      closeSheets();
      const fn = actions[btn.dataset.action];
      if (fn) window.setTimeout(fn, 10);
    });
  });

  document.querySelectorAll(".sheet").forEach((sheet) => {
    bindDragToClose(sheet, {
      enabled: isPhone,
      canStart: (ev) => !ev.target.closest(".sheet-list, button, a"),
      onClose: () => closeSheets(true),
    });
  });

  // Desktop: shrinks the menu to icons. Tablet: the icon-only rail expands over the page
  setRailMini(savedRailMini(), { animate: false, save: false });
  window.matchMedia("(min-width: 1181px)").addEventListener("change", () => setRail(false));
  document.getElementById("btn-rail")?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    toggleRail();
  });
  document.querySelector(".workspace-col")?.addEventListener("click", () => setRail(false));

  // Phone: search button shows the filter toolbar
  document.getElementById("btn-search-toggle")?.addEventListener("click", () => {
    const shell = shellEl();
    if (!shell) return;
    const open = !shell.classList.contains("search-open");
    shell.classList.toggle("search-open", open);
    if (open) window.setTimeout(() => document.getElementById("dsl-query-input")?.focus(), 30);
  });

  document.getElementById("threat-pill")?.addEventListener("click", () => store.setView("alerts"));

  // Inspector: backdrop tap closes it; on phones drag the handle down to close
  document.getElementById("inspector-backdrop")?.addEventListener("click", () => store.closeInspector());
  bindDragToClose(document.getElementById("inspector-pane"), {
    enabled: isPhone,
    canStart: (ev) => !ev.target.closest(".inspector-content, .inspector-tabs, button, a, input, select, textarea"),
    onClose: () => store.closeInspector(),
  });

  // Esc closes sheets / the expanded rail before anything else
  window.addEventListener(
    "keydown",
    (ev) => {
      if (ev.key !== "Escape") return;
      if (openSheetName) {
        ev.preventDefault();
        ev.stopImmediatePropagation();
        closeSheets();
      } else if (shellEl()?.classList.contains("rail-open")) {
        ev.preventDefault();
        ev.stopImmediatePropagation();
        setRail(false);
      }
    },
    true
  );
}

function bindStaticControls() {
  bindShellControls();

  document.getElementById("btn-live")?.addEventListener("click", () => {
    store.toggleLive();
    showToast(store.get().live ? "Live updates on" : "Live updates paused");
  });

  document.getElementById("btn-refresh")?.addEventListener("click", refreshNow);

  document.getElementById("btn-palette")?.addEventListener("click", () => store.setPalette(true));

  const qInput = document.getElementById("dsl-query-input");
  let qTimer = null;
  qInput?.addEventListener("input", () => {
    window.clearTimeout(qTimer);
    qTimer = window.setTimeout(() => store.setQuery(qInput.value), 150);
  });

  document.getElementById("dsl-query-clear")?.addEventListener("click", () => {
    if (qInput) qInput.value = "";
    store.setQuery("");
  });

  document.querySelectorAll("[data-dsl-append]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const expr = chip.dataset.dslAppend;
      const next = store.get().query.trim() === expr ? "" : expr;
      if (qInput) qInput.value = next;
      store.setQuery(next);
    });
  });

  window.addEventListener("hashchange", () => {
    const v = viewFromHash();
    if (v) store.setView(v);
  });

  bindHelpPopover();
}

function createOfflineBanner() {
  const host = document.getElementById("workspace-main");
  if (!host || document.getElementById("offline-banner")) return;
  const banner = document.createElement("div");
  banner.id = "offline-banner";
  banner.className = "offline-banner hidden";
  banner.setAttribute("role", "status");
  host.parentNode.insertBefore(banner, host);
}

function bootstrap() {
  createOfflineBanner();
  bindStaticControls();
  initInspectorResizer();
  initCommandPalette();
  initCopilot();

  initShortcuts({
    onForceRefresh: () => {
      fetchForView(store.get().view, true);
      showToast("Refreshed");
    },
    onMoveRow: moveRowSelection,
    onOpenSelectedRow: openSelectedRow,
  });

  // Open the page from the URL before anything is drawn
  const fromUrl = viewFromHash();
  if (fromUrl) store.setView(fromUrl);

  store.subscribe((st, reason) => {
    updateChrome(st);

    if (reason === "inspector") {
      safeRenderInspector();
      return;
    }
    if (reason === "palette") return;
    if (reason === "selection") {
      updateSelectedRowHighlight(st.selectedKey);
      return;
    }
    if (reason === "live") {
      schedulePolling();
      return;
    }
    if (reason === "error") {
      // still waiting for the first data: swap the loading skeleton for the "can't reach" message
      if (!st.data[st.view]) renderWorkspace(st);
      return;
    }
    if (reason === "view") {
      syncHash(st.view);
      renderWorkspace(st);
      fetchForView(st.view, false);
      return;
    }
    if (
      reason === "query" ||
      reason === "sessionFilter" ||
      reason === "sort" ||
      reason === "defenseFormat" ||
      reason === `data:${st.view}` ||
      (st.view === "overview" && reason === "data:campaigns")
    ) {
      renderWorkspace(st);
    }
  });

  const st = store.get();
  updateChrome(st);
  renderWorkspace(st);
  fetchForView("overview", true);
  if (st.view !== "overview") fetchForView(st.view, true);
  api.getCampaigns(false).then((res) => store.setData("campaigns", res)).catch(() => {});
  schedulePolling();
}

document.addEventListener("DOMContentLoaded", bootstrap);

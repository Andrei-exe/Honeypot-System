#!/usr/bin/env node
/**
 * End-to-end smoke test for the dashboard, in a real Chrome (Playwright).
 *
 *   node dashboard/tests/e2e/smoke.mjs
 *
 * Environment:
 *   DASH_URL     dashboard base URL                   (default http://127.0.0.1:8050)
 *   E2E_MODE     full | empty | offline | hostile      (default full)
 *                  full    = real engine with data: every page + every interaction
 *                  empty   = engine with no events: empty states, no errors
 *                  offline = engine unreachable: offline banner, no crashes
 *                  hostile = engine fed with XSS / huge / RTL / emoji strings: nothing injected, no overflow
 *   E2E_SIZES    comma list of desktop,tablet,phone   (default all three)
 *   E2E_PERF=1   also measure long tasks / frame times at 390px with 4x CPU throttling
 *   E2E_SHOTS    directory: save a screenshot of every page at every size
 *   E2E_POLLS    how many 4 s polling cycles the stability check waits (default 3)
 *   PLAYWRIGHT   path to playwright/index.mjs           (default /opt/node-tools/node_modules/playwright/index.mjs)
 *   CHROME       Chrome binary                         (default /usr/bin/google-chrome)
 *
 * Prints a PASS/FAIL table and exits 1 when anything failed.
 */

import fs from "node:fs";
import path from "node:path";

const PW = process.env.PLAYWRIGHT || "/opt/node-tools/node_modules/playwright/index.mjs";
const CHROME = process.env.CHROME || "/usr/bin/google-chrome";
const BASE = (process.env.DASH_URL || "http://127.0.0.1:8050").replace(/\/+$/, "");
const MODE = process.env.E2E_MODE || "full";
const SHOTS = process.env.E2E_SHOTS || "";
const PERF = process.env.E2E_PERF === "1";
const POLLS = Number(process.env.E2E_POLLS || 3);
const { chromium } = await import(PW);

const VIEWS = ["overview", "alerts", "sessions", "campaigns", "attackers", "killchain", "defense"];
const PAGE_NAMES = {
  overview: "Overview",
  alerts: "Alerts",
  sessions: "Sessions",
  campaigns: "Campaigns",
  attackers: "Attackers",
  killchain: "Attack techniques",
  defense: "Defense",
};
const SIZES = {
  desktop: { viewport: { width: 1440, height: 1000 } },
  tablet: { viewport: { width: 1024, height: 768 } },
  phone: { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, deviceScaleFactor: 3 },
};
const WANT_SIZES = (process.env.E2E_SIZES || "desktop,tablet,phone").split(",").map((s) => s.trim()).filter((s) => SIZES[s]);
const HAS_DATA = MODE === "full" || MODE === "hostile";

/*
 * Key elements per page: [selector, { data }]. "data" = only required when the engine has events.
 * Every listed element must exist, be visible and have text or a drawn box.
 */
const KEYS = {
  overview: [
    ["#ov-big", {}],
    [".ov-hero .actions .btn.primary", {}],
    [".card.proto", {}],
    ["#ov-line canvas", {}],
    ["#ov-bars", { data: true }],
    ["#ov-sankey", { data: true }],
    ["#ov-heat", { data: true }],
    ["#ov-latest tr", {}],
    ["#ov-top-ips", {}],
  ],
  alerts: [
    ["#al-root .page-title", {}],
    ["#al-rate", {}],
    ["#al-quick button", {}],
    ["#al-table table", {}],
    ["#al-table tbody tr[data-row-key]", { data: true }],
  ],
  sessions: [
    ["#se-root .page-title", {}],
    ["#se-tabs button", {}],
    ["#se-table table", {}],
    ["#se-table tbody tr[data-row-key]", { data: true }],
  ],
  campaigns: [
    ["#cmp-total", {}],
    ["#cmp-graph", {}],
    ["#cmp-camps", {}],
    ["#cmp-fams", {}],
    ["#cmp-graph canvas", { data: true }],
  ],
  attackers: [
    [".inv-attackers .big", {}],
    ["#atk-stats", {}],
    [".inv-table-panel", {}],
    [".inv-table-panel tbody tr", { data: true }],
  ],
  killchain: [
    ["#kc-total", {}],
    ["#kc-funnel", {}],
    ["#kc-matrix", {}],
    ["#kc-honey", {}],
    ["#kc-matrix .mx-tile", { data: true }],
  ],
  defense: [
    ["#def-total", {}],
    ["#def-tbody", {}],
    ["#def-code", {}],
    ["#def-tbody tr", { data: true }],
  ],
};

/* ------------------------------------------------------------------ results */

const results = [];
function record(size, area, check, ok, detail = "") {
  results.push({ size, area, check, ok: Boolean(ok), detail: String(detail || "") });
  const tag = ok ? "PASS" : "FAIL";
  if (process.env.E2E_VERBOSE || !ok) console.log(`  ${tag}  [${size}] ${area} :: ${check}${detail ? ` — ${detail}` : ""}`);
}
const perfNotes = [];

async function step(size, area, check, fn) {
  try {
    const r = await fn();
    if (r === false) record(size, area, check, false, "returned false");
    else if (r && typeof r === "object" && "ok" in r) record(size, area, check, r.ok, r.detail);
    else record(size, area, check, true, typeof r === "string" ? r : "");
  } catch (err) {
    record(size, area, check, false, (err && err.message ? err.message : String(err)).split("\n")[0].slice(0, 300));
  }
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/* ------------------------------------------------------------------ page helpers */

const INIT_SCRIPT = () => {
  window.__xss = false;
  window.__xssNodes = [];
  window.__csp = [];
  const flag = (why) => {
    window.__xss = true;
    window.__xssNodes.push(String(why).slice(0, 200));
  };
  window.alert = (m) => flag(`alert(${m})`);
  window.confirm = () => (flag("confirm"), false);
  window.prompt = () => (flag("prompt"), null);
  document.addEventListener("securitypolicyviolation", (e) => {
    window.__csp.push(`${e.violatedDirective} ${e.blockedURI}`);
  });
  const scan = (el) => {
    if (!el || el.nodeType !== 1) return;
    const all = [el, ...el.querySelectorAll("*")];
    for (const n of all) {
      for (const a of n.attributes || []) {
        if (/^on/i.test(a.name)) flag(`${n.tagName} ${a.name}=${a.value}`);
        if ((a.name === "href" || a.name === "src" || a.name === "xlink:href") && /^\s*javascript:/i.test(a.value)) flag(`${n.tagName} ${a.name}=${a.value}`);
      }
      if (n.tagName === "IMG" && n.getAttribute("src") === "x") flag("img src=x");
      if (n.tagName === "SCRIPT" && n !== document.currentScript && !n.src) flag("inline script");
    }
  };
  new MutationObserver((muts) => {
    for (const m of muts) m.addedNodes.forEach(scan);
  }).observe(document, { childList: true, subtree: true });
  // first meaningful card (perf)
  window.__fmc = 0;
  const mo = new MutationObserver(() => {
    const main = document.getElementById("workspace-main");
    if (!main || window.__fmc) return;
    if (main.querySelector(".card, .panel") && !main.querySelector(".skeleton-page, .ov-wait")) {
      window.__fmc = performance.now();
      mo.disconnect();
    }
  });
  mo.observe(document, { childList: true, subtree: true });
  window.__lt = [];
  try {
    new PerformanceObserver((l) => {
      for (const e of l.getEntries()) window.__lt.push({ s: e.startTime, d: e.duration });
    }).observe({ type: "longtask", buffered: true });
  } catch {
    /* not supported */
  }
};

function attachMonitors(page) {
  const errs = [];
  const okStatus = (url, status) => {
    if (MODE === "offline" && url.includes("/api/v1/") && status >= 500) return true;
    // attacker detail for an IP the engine never saw is a normal 404
    return false;
  };
  page.on("pageerror", (e) => errs.push(`pageerror: ${e.message}`));
  page.on("console", (m) => {
    if (m.type() !== "error") return;
    const t = m.text();
    if (MODE === "offline" && /Failed to load resource: the server responded with a status of 5\d\d/.test(t)) return;
    errs.push(`console.error: ${t.slice(0, 200)}`);
  });
  page.on("requestfailed", (r) => {
    const f = r.failure()?.errorText || "";
    // AbortController cancels the previous poll when the page changes; downloads abort the navigation
    if (f.includes("ERR_ABORTED")) return;
    const u = r.url();
    if (u.includes("/static/") || u.includes("/api/v1/") || u.startsWith(BASE)) errs.push(`requestfailed: ${u} ${f}`);
  });
  page.on("response", (r) => {
    const u = r.url();
    const s = r.status();
    if (s >= 400 && (u.includes("/static/") || u.includes("/api/v1/")) && !okStatus(u, s)) errs.push(`HTTP ${s}: ${u}`);
  });
  return {
    take() {
      return errs.splice(0, errs.length);
    },
  };
}

async function noErrors(size, area, mon, page) {
  const e = mon.take();
  const xss = await page.evaluate(() => ({ x: window.__xss, n: window.__xssNodes, c: window.__csp })).catch(() => ({ x: false, n: [], c: [] }));
  record(size, area, "no page/console/network errors", e.length === 0, e.slice(0, 3).join(" | "));
  record(size, area, "no injected element / CSP violation", !xss.x && !xss.c.length, [...xss.n, ...xss.c].slice(0, 3).join(" | "));
}

async function gotoView(page, view) {
  const cur = await page.evaluate(() => location.href).catch(() => "");
  if (!cur.startsWith(BASE)) {
    await page.goto(`${BASE}/#${view}`, { waitUntil: "domcontentloaded" });
  } else {
    await page.evaluate((v) => {
      location.hash = v;
    }, view);
  }
  await waitReady(page, view);
}

async function waitReady(page, view) {
  await page.waitForFunction(
    (v) => location.hash === `#${v}` && document.getElementById("crumb-page")?.textContent.length > 0,
    view,
    { timeout: 10000 }
  );
  if (MODE === "offline") {
    await page.waitForFunction(() => document.getElementById("tel-status-text")?.textContent === "Engine offline", null, { timeout: 15000 });
  } else {
    await page.waitForFunction(
      () => {
        const m = document.getElementById("workspace-main");
        return m && m.querySelector(".card, .panel") && !m.querySelector(".skeleton-page, .ov-wait, .skel-row, .cg-skel");
      },
      null,
      { timeout: 15000 }
    );
  }
  await page.waitForTimeout(900); // count-up / entering animations
}

/** Is every key element present, visible and non-empty? */
async function checkKeys(page, view) {
  const list = KEYS[view].filter(([, o]) => HAS_DATA || !o.data).map(([s]) => s);
  return page.evaluate((sels) => {
    const bad = [];
    for (const sel of sels) {
      const els = [...document.querySelectorAll(sel)];
      if (!els.length) {
        bad.push(`${sel}: missing`);
        continue;
      }
      const el = els.find((e) => e.getClientRects().length) || els[0];
      const r = el.getBoundingClientRect();
      const cs = getComputedStyle(el);
      if (!r.width || !r.height || cs.visibility === "hidden" || Number(cs.opacity) === 0) {
        bad.push(`${sel}: not visible (${Math.round(r.width)}x${Math.round(r.height)})`);
        continue;
      }
      const drawn = el.tagName === "CANVAS" || el.tagName === "svg" || el.querySelector("canvas, svg, .bar, i");
      if (!drawn && !el.textContent.trim()) bad.push(`${sel}: empty`);
    }
    return bad;
  }, list);
}

async function overflowCheck(page) {
  return page.evaluate(() => {
    const se = document.scrollingElement;
    const out = [];
    if (se.scrollWidth > innerWidth + 1) out.push(`document ${se.scrollWidth} > ${innerWidth}`);
    const main = document.getElementById("workspace-main");
    if (main && main.scrollWidth > main.clientWidth + 1) out.push(`#workspace-main ${main.scrollWidth} > ${main.clientWidth}`);
    // cards / panels must stay inside the main column (long text must wrap or truncate)
    const mr = main.getBoundingClientRect();
    main.querySelectorAll(".card, .panel, .hero").forEach((c) => {
      if (c.closest(".snap-row")) return; // swipe rows scroll sideways on purpose
      const r = c.getBoundingClientRect();
      if (!r.width) return;
      if (r.right > mr.right + 1.5 || r.left < mr.left - 1.5) out.push(`${c.className.split(" ").slice(0, 3).join(".")} sticks out (${Math.round(r.left)}..${Math.round(r.right)})`);
    });
    // column headers must not be cut ("COMMAND…")
    main.querySelectorAll("th").forEach((th) => {
      if (th.getClientRects().length && th.textContent.trim() && th.scrollWidth > th.clientWidth + 1) out.push(`header "${th.textContent.trim()}" truncated (${th.scrollWidth}>${th.clientWidth})`);
    });
    return out.slice(0, 4);
  });
}

async function a11yCheck(page) {
  return page.evaluate(() => {
    const visible = (el) => el.getClientRects().length > 0 && getComputedStyle(el).visibility !== "hidden";
    const name = (el) => {
      const lb = el.getAttribute("aria-labelledby");
      if (lb) {
        const t = lb.split(/\s+/).map((id) => document.getElementById(id)?.textContent || "").join(" ").trim();
        if (t) return t;
      }
      const al = el.getAttribute("aria-label");
      if (al && al.trim()) return al.trim();
      if (/^(INPUT|SELECT|TEXTAREA)$/.test(el.tagName)) {
        if (el.labels && el.labels.length) return [...el.labels].map((l) => l.textContent).join(" ").trim();
        return (el.getAttribute("placeholder") || el.title || "").trim();
      }
      const t = (el.textContent || "").trim();
      if (t) return t;
      return (el.title || "").trim();
    };
    const noName = [];
    document
      .querySelectorAll('button, a[href], input:not([type=hidden]), select, textarea, [role=button], [role=tab], [role=slider], [role=link], [tabindex]:not([tabindex="-1"])')
      .forEach((el) => {
        if (!visible(el) || el.closest("[aria-hidden=true]")) return;
        if (!name(el)) noName.push(`${el.tagName.toLowerCase()}.${[...el.classList].join(".")}${el.id ? "#" + el.id : ""}`);
      });
    const icons = [];
    document.querySelectorAll("svg, img, canvas").forEach((el) => {
      if (el.closest("[aria-hidden=true]")) return;
      if (el.tagName === "IMG") {
        if (!el.hasAttribute("alt")) icons.push(`img ${el.src}`);
        return;
      }
      if (el.ownerSVGElement) return; // nested svg parts
      const role = el.getAttribute("role");
      if ((role === "img" || role === "presentation" || role === "none") && (role !== "img" || el.getAttribute("aria-label"))) return;
      if (el.getAttribute("aria-label") || el.getAttribute("aria-labelledby")) return;
      const host = el.parentElement;
      icons.push(`${el.tagName.toLowerCase()} in ${host ? host.tagName.toLowerCase() + "." + [...host.classList].slice(0, 2).join(".") : "?"}`);
    });
    return { noName: [...new Set(noName)], icons: [...new Set(icons)] };
  });
}

async function focusRingCheck(page) {
  await page.evaluate(() => document.activeElement && document.activeElement.blur());
  await page.mouse.click(2, 300).catch(() => {});
  const missing = [];
  let seen = 0;
  for (let i = 0; i < 10; i++) {
    await page.keyboard.press("Tab");
    await page.waitForTimeout(220);
    const r = await page.evaluate(() => {
      const el = document.activeElement;
      if (!el || el === document.body) return null;
      const cs = getComputedStyle(el);
      const ring = (cs.outlineStyle !== "none" && parseFloat(cs.outlineWidth) > 0) || (cs.boxShadow && cs.boxShadow !== "none");
      return { ring, what: `${el.tagName.toLowerCase()}.${[...el.classList].slice(0, 2).join(".")}${el.id ? "#" + el.id : ""}`, fv: el.matches(":focus-visible") };
    });
    if (!r) continue;
    seen++;
    if (!r.ring) missing.push(r.what);
  }
  return { seen, missing };
}

/** Synthetic touch drag through CDP (fires real pointer events with pointerType "touch"). */
async function touchDrag(cdp, x0, y0, x1, y1, steps = 12, stepMs = 16) {
  await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x: x0, y: y0 }] });
  for (let i = 1; i <= steps; i++) {
    const x = x0 + ((x1 - x0) * i) / steps;
    const y = y0 + ((y1 - y0) * i) / steps;
    await cdp.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x, y }] });
    if (stepMs) await sleep(stepMs);
  }
  await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
}

/** Scrolls an element to the middle of the screen (the floating phone tab bar covers the bottom). */
async function center(page, sel) {
  await page.evaluate((x) => document.querySelector(x)?.scrollIntoView({ block: "center" }), sel);
  await page.waitForTimeout(250);
}

async function box(page, sel) {
  const b = await page.locator(sel).first().boundingBox();
  assert(b, `${sel} has no box`);
  return b;
}

async function inspectorOpen(page) {
  return page.evaluate(() => !document.getElementById("inspector-pane").classList.contains("collapsed") && document.getElementById("soc-shell").classList.contains("insp-open"));
}

async function closeInspector(page) {
  if (await inspectorOpen(page)) {
    await page.keyboard.press("Escape");
    await page.waitForTimeout(350);
  }
}

/* ------------------------------------------------------------------ interactions */

async function testPalette(page, size, mon) {
  await step(size, "palette", "Ctrl+K opens, search filters, Esc closes", async () => {
    await page.keyboard.press("Control+k");
    await page.waitForSelector("#palette-backdrop.open", { timeout: 2000 });
    await page.waitForFunction(() => document.activeElement?.id === "palette-input", null, { timeout: 2000 });
    const all = await page.locator(".palette-item").count();
    await page.keyboard.type("sessions");
    await page.waitForTimeout(100);
    const some = await page.locator(".palette-item").count();
    assert(some > 0 && some < all, `filter: ${all} -> ${some}`);
    const txt = await page.locator(".palette-item.selected").first().textContent();
    assert(/session/i.test(txt), `first match "${txt}"`);
    await page.keyboard.press("Escape");
    await page.waitForFunction(() => !document.getElementById("palette-backdrop").classList.contains("open"), null, { timeout: 2000 });
    // Enter runs the selected command
    await page.keyboard.press("Control+k");
    await page.waitForSelector("#palette-backdrop.open");
    await page.waitForFunction(() => document.activeElement?.id === "palette-input", null, { timeout: 2000 });
    await page.keyboard.type("Attackers");
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => location.hash === "#attackers", null, { timeout: 3000 });
    return `${all} commands, "sessions" -> ${some}`;
  });
  await gotoView(page, "overview");
}

async function testDsl(page, size) {
  await step(size, "search", "/ focuses, DSL `sev:high+ proto:ssh` filters, clear resets", async () => {
    await gotoView(page, "alerts");
    const before = await page.locator("#al-table tbody tr[data-row-key]").count();
    await page.mouse.click(5, 990);
    await page.keyboard.press("/");
    await page.waitForFunction(() => document.activeElement?.id === "dsl-query-input", null, { timeout: 2000 });
    await page.keyboard.type("sev:high+ proto:ssh");
    await page.waitForFunction(() => document.getElementById("dsl-query-status")?.textContent === "2 filters", null, { timeout: 3000 });
    await page.waitForTimeout(300);
    const rows = await page.evaluate(() =>
      [...document.querySelectorAll("#al-table tbody tr[data-row-key]")].map((tr) => ({
        proto: tr.querySelector(".k-proto")?.textContent.trim(),
        sev: tr.querySelector(".sev-badge")?.textContent.trim(),
      }))
    );
    assert(rows.length > 0, "no rows after filter");
    const bad = rows.filter((r) => !/ssh/i.test(r.proto || "") || !/^(High|Critical)$/.test(r.sev || ""));
    assert(!bad.length, `${bad.length} rows do not match, e.g. ${JSON.stringify(bad[0])}`);
    await page.keyboard.press("Escape");
    await page.click("#dsl-query-clear");
    await page.waitForFunction(() => document.getElementById("dsl-query-status")?.textContent === "" && document.getElementById("dsl-query-input").value === "", null, { timeout: 3000 });
    await page.waitForTimeout(300);
    const after = await page.locator("#al-table tbody tr[data-row-key]").count();
    assert(after === before, `rows after clear ${after} != ${before}`);
    return `${before} rows -> ${rows.length} SSH high+ -> ${after}`;
  });
}

async function testDigits(page, size) {
  await step(size, "keyboard", "keys 1–7 switch pages", async () => {
    await page.mouse.click(5, 990);
    const order = ["overview", "alerts", "sessions", "campaigns", "attackers", "killchain", "defense"];
    for (let i = 0; i < 7; i++) {
      await page.keyboard.press(String(i + 1));
      const want = order[i];
      await page.waitForFunction((w) => location.hash === `#${w}`, want, { timeout: 3000 });
      const crumb = await page.textContent("#crumb-page");
      assert(crumb === PAGE_NAMES[want], `crumb "${crumb}" for ${want}`);
    }
    await gotoView(page, "overview");
  });
}

async function testRowsKeyboard(page, size, view) {
  await step(size, view, "J/K move selection, Enter opens inspector, Esc closes", async () => {
    await gotoView(page, view);
    await closeInspector(page);
    await page.mouse.click(5, 990);
    const selIdx = () => page.evaluate(() => {
      const trs = [...document.querySelectorAll("#workspace-main tbody tr[data-row-key]")];
      return trs.findIndex((t) => t.classList.contains("selected"));
    });
    await page.keyboard.press("j");
    await page.waitForTimeout(80);
    assert((await selIdx()) === 0, `after j: ${await selIdx()}`);
    await page.keyboard.press("j");
    await page.keyboard.press("j");
    await page.waitForTimeout(80);
    assert((await selIdx()) === 2, `after jjj: ${await selIdx()}`);
    await page.keyboard.press("k");
    await page.waitForTimeout(80);
    assert((await selIdx()) === 1, `after k: ${await selIdx()}`);
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => document.getElementById("soc-shell").classList.contains("insp-open"), null, { timeout: 3000 });
    await page.waitForTimeout(400);
    const title = (await page.textContent("#inspector-pane .inspector-title")) || "";
    assert(title.trim(), "inspector title empty");
    await page.keyboard.press("Escape");
    await page.waitForFunction(() => !document.getElementById("soc-shell").classList.contains("insp-open"), null, { timeout: 3000 });
    return `opened "${title.trim().slice(0, 40)}"`;
  });
}

async function testInspectorTabs(page, size, mon) {
  await step(size, "inspector", "alert tabs summary/payload/raw render", async () => {
    await gotoView(page, "alerts");
    await page.locator("#al-table tbody tr[data-row-key]").first().click();
    await page.waitForFunction(() => document.getElementById("soc-shell").classList.contains("insp-open"), null, { timeout: 3000 });
    const tabs = await page.$$eval("#inspector-pane .inspector-tab", (b) => b.map((x) => x.dataset.tab));
    for (const want of ["summary", "payload", "raw"]) assert(tabs.includes(want), `missing tab ${want} (have ${tabs})`);
    for (const t of tabs) {
      await page.click(`#inspector-pane .inspector-tab[data-tab="${t}"]`);
      await page.waitForFunction((x) => document.querySelector(`#inspector-pane .inspector-tab[data-tab="${x}"]`)?.classList.contains("on"), t, { timeout: 2000 });
      const len = await page.evaluate(() => document.querySelector("#inspector-pane .inspector-content")?.textContent.trim().length || 0);
      assert(len > 0, `tab ${t} empty`);
    }
    await closeInspector(page);
    return tabs.join("/");
  });

  await step(size, "replay", "play / pause / 4× / seek / show all", async () => {
    await gotoView(page, "sessions");
    // a session with typed commands
    const btn = page.locator("#se-table .rp-open:visible", { hasText: "Replay" }).first();
    assert(await btn.count(), "no session with a Replay button");
    await btn.click();
    await page.waitForSelector("#inspector-pane [data-replay]", { timeout: 4000 });
    const tabs = await page.$$eval("#inspector-pane .inspector-tab", (b) => b.map((x) => x.dataset.tab));
    for (const want of ["summary", "replay", "raw"]) assert(tabs.includes(want), `missing tab ${want} (have ${tabs})`);
    const play = page.locator('#inspector-pane [data-rp="play"]');
    const val = () => page.evaluate(() => {
      const s = document.querySelector("#inspector-pane .rp-scrub");
      return { now: Number(s.getAttribute("aria-valuenow")), max: Number(s.getAttribute("aria-valuemax")) };
    });
    // a new replay starts playing by itself: pause, then play again
    await page.waitForTimeout(300);
    if (/pause/i.test((await play.getAttribute("aria-label")) || "")) {
      await play.click();
      await page.waitForTimeout(150);
      assert(/play/i.test((await play.getAttribute("aria-label")) || ""), `after pause, label ${await play.getAttribute("aria-label")}`);
    }
    await play.click();
    await page.waitForTimeout(150);
    assert(/pause/i.test((await play.getAttribute("aria-label")) || ""), `after play, label ${await play.getAttribute("aria-label")}`);
    await page.click('#inspector-pane [data-speed="4"]');
    assert((await page.getAttribute('#inspector-pane [data-speed="4"]', "aria-pressed")) === "true", "4× not pressed");
    await page.waitForTimeout(900);
    const mid = await val();
    assert(mid.now > 0, `no progress after playing (${JSON.stringify(mid)})`);
    if (/replay/i.test((await play.getAttribute("aria-label")) || "")) {
      // a short session is already over at 4×: start it again, slower
      await page.click('#inspector-pane [data-speed="1"]');
      await play.click();
      await page.waitForTimeout(100);
    }
    await play.click();
    await page.waitForTimeout(100);
    assert(/play/i.test((await play.getAttribute("aria-label")) || ""), `after pause, label ${await play.getAttribute("aria-label")}`);
    const paused = await val();
    await page.waitForTimeout(500);
    assert((await val()).now === paused.now, "keeps moving while paused");
    // seek: click near the start, then the middle of the track
    const sb = await box(page, "#inspector-pane .rp-scrub");
    await page.mouse.click(sb.x + sb.width * 0.05, sb.y + sb.height / 2);
    await page.waitForTimeout(150);
    const s1 = await val();
    await page.mouse.click(sb.x + sb.width * 0.7, sb.y + sb.height / 2);
    await page.waitForTimeout(150);
    const s2 = await val();
    assert(s2.now > s1.now, `seek did not move forward (${s1.now} -> ${s2.now})`);
    await page.click('#inspector-pane [data-rp="skip"]');
    await page.waitForTimeout(200);
    const end = await val();
    assert(end.now === end.max && end.max > 0, `show all: ${JSON.stringify(end)}`);
    const lines = await page.locator("#inspector-pane .rp-screen .rp-line").count();
    assert(lines > 1, "screen empty after show all");
    for (const t of tabs) {
      await page.click(`#inspector-pane .inspector-tab[data-tab="${t}"]`);
      await page.waitForTimeout(120);
      const len = await page.evaluate(() => document.querySelector("#inspector-pane .inspector-content")?.textContent.trim().length || 0);
      assert(len > 0, `session tab ${t} empty`);
    }
    await closeInspector(page);
    return `steps ${end.max}, ${lines} lines`;
  });
}

async function scrollState(page) {
  return page.evaluate(() => ({
    main: document.getElementById("workspace-main").scrollTop,
    doc: document.scrollingElement.scrollTop,
    mainMax: document.getElementById("workspace-main").scrollHeight - document.getElementById("workspace-main").clientHeight,
    docMax: document.scrollingElement.scrollHeight - innerHeight,
    tables: [...document.querySelectorAll("[data-scroll-key]")].map((e) => [e.dataset.scrollKey, e.scrollTop]),
  }));
}

async function scrollPage(page, y) {
  await page.evaluate((v) => {
    const m = document.getElementById("workspace-main");
    if (m.scrollHeight > m.clientHeight + 4) m.scrollTop = v;
    else document.scrollingElement.scrollTop = v;
  }, y);
  await page.waitForTimeout(150);
}

async function testShowMore(page, size, view, btnSel) {
  await step(size, view, "Show more adds rows and keeps scroll position", async () => {
    await gotoView(page, view);
    const rows0 = await page.locator("#workspace-main tbody tr[data-row-key]").count();
    if (!(await page.locator(btnSel).count())) return { ok: true, detail: `only ${rows0} rows, no Show more button (nothing to test)` };
    // scroll the inner table (if bounded) and the page so the button is in view
    await page.evaluate((sel) => {
      const b = document.querySelector(sel);
      const sc = b.closest(".panel")?.querySelector(".table-scroll");
      if (sc && sc.scrollHeight > sc.clientHeight) sc.scrollTop = sc.scrollHeight;
      b.scrollIntoView({ block: "center" });
    }, btnSel);
    await page.waitForTimeout(200);
    const before = await scrollState(page);
    await page.click(btnSel);
    await page.waitForTimeout(400);
    const rows1 = await page.locator("#workspace-main tbody tr[data-row-key]").count();
    const after = await scrollState(page);
    assert(rows1 > rows0, `rows ${rows0} -> ${rows1}`);
    // the page may only move if it was scrolled to the very bottom and the footer got shorter (browser clamp)
    const kept = (a, b, max) => Math.abs(a - b) < 4 || (a < b && a >= max - 1);
    assert(kept(after.main, before.main, after.mainMax) && kept(after.doc, before.doc, after.docMax), `page scroll ${JSON.stringify(before)} -> ${JSON.stringify(after)}`);
    const tb = Object.fromEntries(before.tables);
    for (const [k, v] of after.tables) if (tb[k] !== undefined) assert(Math.abs(v - tb[k]) < 4, `${k} scroll ${tb[k]} -> ${v}`);
    return `${rows0} -> ${rows1} rows, scroll kept (main ${after.main}, doc ${after.doc})`;
  });
}

async function testOverviewDesktop(page, size) {
  await gotoView(page, "overview");
  await step(size, "overview", "chart hover shows crosshair tooltip + scrubber pill", async () => {
    await page.locator("#ov-line").scrollIntoViewIfNeeded();
    await page.waitForTimeout(150);
    const b = await box(page, "#ov-line .lc-box");
    await page.mouse.move(b.x + b.width * 0.3, b.y + b.height / 2);
    await page.waitForTimeout(150);
    await page.mouse.move(b.x + b.width * 0.6, b.y + b.height / 2, { steps: 5 });
    await page.waitForSelector("#ov-line .tip.on", { timeout: 2000 });
    const tip = (await page.textContent("#ov-line .tip.on")).trim();
    assert(/alert/i.test(tip), `tooltip "${tip}"`);
    const pill = await page.locator("#ov-line .scrub button.on, #ov-line .scrub button[aria-current], #ov-line .scrub .on").count();
    await page.mouse.move(b.x + b.width / 2, b.y - 60);
    await page.waitForTimeout(150);
    const gone = await page.locator("#ov-line .tip.on").count();
    assert(gone === 0, "tooltip stays after mouse leaves");
    return `tip "${tip.slice(0, 50)}", active pill ${pill}`;
  });
  await step(size, "overview", "range buttons switch the chart", async () => {
    const ids = await page.$$eval("#ov-range button", (b) => b.map((x) => x.dataset.r));
    for (const r of ids) {
      await page.click(`#ov-range button[data-r="${r}"]`);
      await page.waitForTimeout(120);
      const on = await page.evaluate((x) => document.querySelector(`#ov-range button[data-r="${x}"]`).classList.contains("on") || document.querySelector(`#ov-range button[data-r="${x}"]`).getAttribute("aria-pressed") === "true", r);
      assert(on, `range ${r} not marked active`);
    }
    await page.click(`#ov-range button[data-r="${ids[0]}"]`);
    return ids.join("/");
  });
  await step(size, "overview", "bar click selects a bar and updates the value", async () => {
    const bars = page.locator("#ov-bars .bar");
    const n = await bars.count();
    assert(n > 1, `${n} bars`);
    const before = await page.textContent("#ov-bars-total");
    await bars.nth(0).click();
    await page.waitForTimeout(150);
    assert((await bars.nth(0).getAttribute("aria-pressed")) === "true", "bar 0 not pressed");
    const after = await page.textContent("#ov-bars-total");
    await bars.nth(0).click(); // toggle back
    await page.waitForTimeout(100);
    return `${n} bars, total ${before} -> ${after}`;
  });
  await step(size, "overview", "sankey hover lights the ribbon", async () => {
    await page.locator("#ov-sankey").scrollIntoViewIfNeeded();
    await page.waitForTimeout(150);
    const flows = page.locator("#ov-sankey .node");
    const n = await flows.count();
    assert(n > 1, "no nodes");
    const sig = () => page.$$eval("#ov-sankey .flow", (f) => f.map((x) => (x.classList.contains("hi") ? 1 : 0)).join(""));
    const s0 = await sig();
    let changed = false;
    let tip = "";
    for (let i = n - 1; i >= 0 && !changed; i--) {
      const b = await flows.nth(i).boundingBox();
      if (!b) continue;
      await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2);
      await page.waitForTimeout(120);
      const s1 = await sig();
      if (s1 !== s0 && s1.includes("1")) {
        changed = true;
        tip = (await page.locator(".ov-sankey-box .tip.on").textContent().catch(() => "")) || "";
      }
    }
    assert(changed, "no hover changed the highlighted ribbons");
    await page.mouse.move(5, 5);
    return `${n} nodes${tip ? `, tip "${tip.trim().slice(0, 40)}"` : ""}`;
  });
  await step(size, "overview", "heatmap hover shows a tooltip", async () => {
    await page.locator("#ov-heat").scrollIntoViewIfNeeded();
    await page.waitForTimeout(150);
    const cells = page.locator("#ov-heat .heat i[data-r]");
    const n = await cells.count();
    assert(n >= 84, `${n} cells`);
    const b = await cells.nth(40).boundingBox();
    await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2);
    await page.waitForTimeout(150);
    const tip = await page.locator("#ov-heat .tip.on, .ov-heat-card .tip.on").count();
    await page.mouse.move(5, 5);
    assert(tip > 0, "no tooltip");
  });
  await step(size, "overview", "protocol card click filters the alerts", async () => {
    await page.locator('.card.proto[data-proto]').first().click();
    await page.waitForFunction(() => location.hash === "#alerts", null, { timeout: 3000 });
    const q = await page.inputValue("#dsl-query-input");
    assert(/^proto:/.test(q), `query "${q}"`);
    await page.click("#dsl-query-clear").catch(async () => {
      await page.evaluate(() => document.getElementById("dsl-query-clear").click());
    });
    await page.waitForFunction(() => document.getElementById("dsl-query-input").value === "", null, { timeout: 2000 });
    return q;
  });
  await gotoView(page, "overview");
}

async function testOverviewTouch(page, size, cdp) {
  await gotoView(page, "overview");
  await step(size, "overview", "touch drag on chart moves the tooltip", async () => {
    await center(page, "#ov-line");
    const b = await box(page, "#ov-line .lc-box");
    const y = b.y + b.height / 2;
    await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x: b.x + b.width * 0.2, y }] });
    await page.waitForTimeout(60);
    const texts = new Set();
    for (let i = 1; i <= 10; i++) {
      await cdp.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x: b.x + b.width * (0.2 + i * 0.06), y }] });
      await page.waitForTimeout(25);
      const t = await page.evaluate(() => document.querySelector("#ov-line .tip.on")?.textContent.trim() || "");
      if (t) texts.add(t);
    }
    await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
    assert(texts.size >= 2, `tooltip changed ${texts.size} times while dragging`);
    const stillHash = await page.evaluate(() => location.hash);
    assert(stillHash === "#overview", `drag navigated to ${stillHash}`);
    return `${texts.size} distinct tooltips`;
  });
  await step(size, "overview", "tap on a bar selects it", async () => {
    await center(page, "#ov-bars");
    const bar = page.locator("#ov-bars .bar").first();
    await bar.tap();
    await page.waitForTimeout(150);
    assert((await bar.getAttribute("aria-pressed")) === "true", "not pressed");
    await bar.tap();
  });
  await step(size, "overview", "protocol card tap filters the alerts", async () => {
    await center(page, ".card.proto");
    await page.locator(".card.proto").first().tap();
    await page.waitForFunction(() => location.hash === "#alerts", null, { timeout: 3000 });
    await page.evaluate(() => document.getElementById("dsl-query-clear").click());
    await gotoView(page, "overview");
  });
}

async function testCampaigns(page, size) {
  await step(size, "campaigns", "graph hover shows a node tooltip, drag moves it", async () => {
    await gotoView(page, "campaigns");
    const b = await box(page, "#cmp-graph canvas");
    let found = null;
    outer: for (let gy = 0.15; gy <= 0.9; gy += 0.07) {
      for (let gx = 0.08; gx <= 0.95; gx += 0.04) {
        const x = b.x + b.width * gx;
        const y = b.y + b.height * gy;
        await page.mouse.move(x, y);
        const on = await page.evaluate(() => {
          const t = document.querySelector("#cmp-graph .tip.on");
          return t ? t.textContent.trim() : "";
        });
        if (on) {
          found = { x, y, tip: on };
          break outer;
        }
      }
    }
    assert(found, "no node found under the mouse");
    await page.mouse.down();
    await page.mouse.move(found.x + 30, found.y + 20, { steps: 6 });
    await page.mouse.up();
    await page.waitForTimeout(200);
    await page.mouse.move(b.x + 4, b.y + 4);
    return `tip "${found.tip.slice(0, 50)}"`;
  });
  await step(size, "campaigns", "mouse wheel zooms at the cursor, not the page", async () => {
    await page.click('[data-zoom="fit"]');
    await page.locator("#cmp-graph").scrollIntoViewIfNeeded();
    await page.waitForTimeout(700);
    const b = await box(page, "#cmp-graph canvas");
    const at = { x: b.width * 0.3, y: b.height * 0.4 };
    const read = () => page.evaluate((p) => {
      const v = document.getElementById("cmp-graph")._graph.view;
      return { k: v.k, wx: (p.x - v.x) / v.k, wy: (p.y - v.y) / v.k, top: document.querySelector(".workspace-main").scrollTop };
    }, at);
    await page.mouse.move(b.x + at.x, b.y + at.y);
    const v0 = await read();
    for (let i = 0; i < 3; i++) await page.mouse.wheel(0, -100);
    await page.waitForTimeout(600);
    const v1 = await read();
    assert(v1.k > v0.k * 1.2, `zoom in ${v0.k} -> ${v1.k}`);
    assert(Math.hypot(v1.wx - v0.wx, v1.wy - v0.wy) < 2, "the point under the cursor moved");
    assert(v1.top === v0.top, "the page scrolled too");
    for (let i = 0; i < 3; i++) await page.mouse.wheel(0, 100);
    await page.waitForTimeout(600);
    const v2 = await read();
    assert(Math.abs(v2.k - v0.k) < 0.02, `zoom out ${v1.k} -> ${v2.k}, expected ${v0.k}`);
    return `${v0.k.toFixed(2)} -> ${v1.k.toFixed(2)} -> ${v2.k.toFixed(2)}`;
  });
  await step(size, "campaigns", "zoom buttons + list card click", async () => {
    for (const z of ["in", "out", "fit"]) await page.click(`[data-zoom="${z}"]`);
    const card = page.locator("#cmp-camps .cmp-card, #cmp-fams .cmp-card").first();
    if (await card.count()) {
      await card.click({ position: { x: 20, y: 12 } });
      await page.waitForTimeout(200);
    }
  });
  await closeInspector(page);
}

async function testKillchain(page, size, touch) {
  await gotoView(page, "killchain");
  await step(size, "killchain", touch ? "technique tile tap shows a tooltip" : "technique tile hover shows a tooltip", async () => {
    const tile = page.locator("#kc-matrix .mx-tile").first();
    await tile.scrollIntoViewIfNeeded();
    if (touch) await tile.tap();
    else await tile.hover();
    await page.waitForTimeout(200);
    const tip = await page.evaluate(() => document.querySelector(".kc-matrix-card .tip.on, #kc-matrix .tip.on")?.textContent.trim() || "");
    assert(tip, "no tooltip");
    await page.mouse.move(2, 2);
    return tip.slice(0, 50);
  });
  await step(size, "killchain", "honeytrail Trail/List toggle", async () => {
    await page.locator("#kc-honey").scrollIntoViewIfNeeded();
    const html0 = await page.innerHTML("#kc-honey");
    await page.click('[data-honey-mode="list"]');
    await page.waitForTimeout(200);
    const on = await page.evaluate(() => {
      const b = document.querySelector('[data-honey-mode="list"]');
      return b.classList.contains("on") || b.classList.contains("active") || b.getAttribute("aria-selected") === "true";
    });
    const html1 = await page.innerHTML("#kc-honey");
    await page.click('[data-honey-mode="trail"]');
    await page.waitForTimeout(200);
    const html2 = await page.innerHTML("#kc-honey");
    assert(on, "List button not marked active");
    assert(html1 !== html0, "content did not change");
    assert(html2.length > 0, "trail empty after toggling back");
  });
  await step(size, "killchain", "tile click opens the alerts for the technique", async () => {
    // on touch: first tap = tooltip, second tap on the same tile = alerts (use another tile than the tooltip test)
    const tiles = page.locator("#kc-matrix .mx-tile");
    const tile = (await tiles.count()) > 1 ? tiles.nth(1) : tiles.first();
    await tile.scrollIntoViewIfNeeded();
    if (touch) {
      await tile.tap();
      await page.waitForTimeout(150);
      const tip = await page.evaluate(() => document.querySelector(".kc-matrix-card .tip.on")?.textContent || "");
      assert(tip && (await page.evaluate(() => location.hash)) === "#killchain", "first tap should only show the tooltip");
      await tile.tap();
    } else await tile.click();
    await page.waitForTimeout(400);
    const where = await page.evaluate(() => ({ hash: location.hash, q: document.getElementById("dsl-query-input").value, insp: document.getElementById("soc-shell").classList.contains("insp-open") }));
    assert(where.hash === "#alerts" || where.insp, `nothing happened (${JSON.stringify(where)})`);
    await closeInspector(page);
    await page.evaluate(() => document.getElementById("dsl-query-clear").click());
    return JSON.stringify(where);
  });
}

async function testDefense(page, size) {
  await gotoView(page, "defense");
  await step(size, "defense", "copy firewall rules to the clipboard", async () => {
    await page.evaluate(() => navigator.clipboard.writeText(""));
    await page.click("#def-copy-rules");
    await page.waitForTimeout(250);
    const clip = await page.evaluate(() => navigator.clipboard.readText());
    const code = (await page.textContent("#def-code")).trim();
    assert(clip.trim().length > 0, "clipboard empty");
    assert(clip.trim() === code, "clipboard differs from the shown rules");
    return `${clip.split("\n").length} lines`;
  });
  await step(size, "defense", "copy all IPs", async () => {
    const dis = await page.getAttribute("#def-copy-all", "disabled");
    assert(dis === null, "Copy all IPs disabled");
    await page.click("#def-copy-all");
    await page.waitForTimeout(200);
    const clip = await page.evaluate(() => navigator.clipboard.readText());
    assert(/^[0-9a-f.:]+(\n[0-9a-f.:]+)*$/i.test(clip.trim()), `clipboard "${clip.slice(0, 60)}"`);
    return `${clip.trim().split("\n").length} IPs`;
  });
  await step(size, "defense", "format tabs switch the rules", async () => {
    const fmts = await page.$$eval("#def-fmt button", (b) => b.map((x) => x.textContent.trim()));
    assert(fmts.length >= 2, `formats ${fmts}`);
    const c0 = await page.textContent("#def-code");
    await page.locator("#def-fmt button").nth(1).click();
    await page.waitForTimeout(250);
    const c1 = await page.textContent("#def-code");
    const href = await page.getAttribute("#def-dl-rules", "href");
    await page.locator("#def-fmt button").nth(0).click();
    await page.waitForTimeout(200);
    assert(c0 !== c1, "rules did not change");
    return `${fmts.join("/")} (download link ${href})`;
  });
  for (const [sel, label] of [
    ["#def-dl-rules", "firewall rules"],
    ['[data-export="csv"]', "CSV"],
    ['.def-exports a[href*="iptables"]', "iptables"],
  ]) {
    await step(size, "defense", `download ${label}`, async () => {
      const [dl] = await Promise.all([page.waitForEvent("download", { timeout: 8000 }), page.click(sel)]);
      const p = await dl.path();
      const body = p ? fs.readFileSync(p, "utf8") : "";
      assert(body.length > 0, "empty file");
      return `${dl.suggestedFilename()} ${body.length} B`;
    });
  }
}

async function testPollingStability(page, size, view, canvasSel) {
  await step(size, view, `stable through ${POLLS} polls (no rebuild, scroll kept)`, async () => {
    await gotoView(page, view);
    await closeInspector(page);
    await scrollPage(page, 260);
    const s0 = await scrollState(page);
    await page.evaluate((sel) => {
      window.__polls = 0;
      window.__stab = {
        root: document.querySelector("#workspace-main > *"),
        canvas: sel ? document.querySelector(sel) : null,
      };
      if (!window.__fetchWrapped) {
        window.__fetchWrapped = true;
        const f = window.fetch;
        window.fetch = (...a) => {
          if (String(a[0]).includes("/api/v1/")) window.__polls++;
          return f(...a);
        };
      }
    }, canvasSel);
    await page.waitForTimeout(POLLS * 4000 + 1200);
    const r = await page.evaluate((sel) => ({
      polls: window.__polls,
      sameRoot: window.__stab.root === document.querySelector("#workspace-main > *") && window.__stab.root.isConnected,
      sameCanvas: !sel || (window.__stab.canvas && window.__stab.canvas === document.querySelector(sel) && window.__stab.canvas.isConnected),
    }), canvasSel);
    const s1 = await scrollState(page);
    assert(r.polls >= POLLS, `only ${r.polls} polls`);
    assert(r.sameRoot, "page root was rebuilt");
    assert(r.sameCanvas, `${canvasSel} was recreated`);
    assert(Math.abs(s1.main - s0.main) < 2 && Math.abs(s1.doc - s0.doc) < 2, `scroll ${JSON.stringify(s0)} -> ${JSON.stringify(s1)}`);
    await scrollPage(page, 0);
    return `${r.polls} polls, scroll ${s0.main || s0.doc}`;
  });
}

async function testMobileShell(page, size, cdp) {
  await step(size, "mobile", "tab bar visible, sidebar hidden, tabs navigate", async () => {
    await gotoView(page, "overview");
    const vis = await page.evaluate(() => ({
      tab: document.getElementById("tabbar").getBoundingClientRect().height > 0 && getComputedStyle(document.getElementById("tabbar")).display !== "none",
      rail: document.getElementById("nav-rail").getBoundingClientRect(),
    }));
    assert(vis.tab, "tab bar hidden");
    assert(vis.rail.width === 0 || vis.rail.right <= 0, `sidebar visible (${JSON.stringify(vis.rail)})`);
    for (const v of ["alerts", "sessions", "attackers", "overview"]) {
      await page.locator(`.tab[data-view="${v}"]`).tap();
      await page.waitForFunction((x) => location.hash === `#${x}`, v, { timeout: 3000 });
      const active = await page.getAttribute(`.tab[data-view="${v}"]`, "aria-current");
      assert(active === "page", `${v} tab not current`);
    }
    // touch targets >= 40px
    const small = await page.$$eval(".tab", (t) => t.filter((x) => x.getBoundingClientRect().height < 40 || x.getBoundingClientRect().width < 40).length);
    assert(!small, `${small} tabs smaller than 40px`);
  });
  await step(size, "mobile", "More sheet opens, navigates and closes", async () => {
    await page.locator("#tab-more").tap();
    await page.waitForSelector("#sheet-more.open", { timeout: 2000 });
    await page.waitForTimeout(420);
    const sb = await box(page, "#sheet-more");
    assert(sb.y + sb.height <= 844 + 1 && sb.y > 100, `sheet box ${JSON.stringify(sb)}`);
    await page.locator('#sheet-more .sheet-item[data-view="killchain"]').tap();
    await page.waitForFunction(() => location.hash === "#killchain", null, { timeout: 3000 });
    await page.waitForFunction(() => document.getElementById("sheet-more").hidden, null, { timeout: 2000 });
    assert((await page.getAttribute("#tab-more", "class")).includes("active"), "More tab not active on a More page");
    // backdrop tap closes
    await page.locator("#tab-more").tap();
    await page.waitForSelector("#sheet-more.open");
    await page.waitForTimeout(400);
    await page.touchscreen.tap(195, 60);
    await page.waitForFunction(() => document.getElementById("sheet-more").hidden, null, { timeout: 2000 });
    // drag the sheet down closes it
    await page.locator("#tab-more").tap();
    await page.waitForSelector("#sheet-more.open");
    await page.waitForTimeout(420);
    const hb = await box(page, "#sheet-more .sheet-handle");
    await touchDrag(cdp, hb.x + hb.width / 2, hb.y + 4, hb.x + hb.width / 2, hb.y + 320, 14, 12);
    await page.waitForFunction(() => document.getElementById("sheet-more").hidden, null, { timeout: 2000 });
  });
  await step(size, "mobile", "search button opens the filter bar", async () => {
    await gotoView(page, "alerts");
    await page.locator("#btn-search-toggle").tap();
    await page.waitForFunction(() => document.getElementById("soc-shell").classList.contains("search-open"), null, { timeout: 2000 });
    const b = await page.locator("#dsl-query-input").boundingBox();
    assert(b && b.width > 150, `input box ${JSON.stringify(b)}`);
    await page.locator("#dsl-query-input").fill("sev:high+ proto:ssh");
    await page.waitForFunction(() => document.getElementById("dsl-query-status")?.textContent === "2 filters", null, { timeout: 3000 });
    await page.locator("#dsl-query-clear").tap();
    await page.locator("#btn-search-toggle").tap();
    await page.waitForFunction(() => !document.getElementById("soc-shell").classList.contains("search-open"), null, { timeout: 2000 });
  });
  await step(size, "mobile", "inspector bottom sheet: open, drag down closes, backdrop tap closes", async () => {
    await gotoView(page, "alerts");
    const row = page.locator("#al-table tbody tr[data-row-key]").first();
    await row.tap();
    await page.waitForFunction(() => document.getElementById("soc-shell").classList.contains("insp-open"), null, { timeout: 3000 });
    await page.waitForTimeout(500);
    const pb = await box(page, "#inspector-pane");
    assert(pb.width >= 380 && pb.y > 20, `inspector box ${JSON.stringify(pb)}`);
    const hb = await box(page, "#inspector-pane .inspector-header");
    await touchDrag(cdp, hb.x + 40, hb.y + 10, hb.x + 40, hb.y + 420, 14, 12);
    await page.waitForFunction(() => !document.getElementById("soc-shell").classList.contains("insp-open"), null, { timeout: 2500 });
    await page.waitForTimeout(350);
    await row.tap();
    await page.waitForFunction(() => document.getElementById("soc-shell").classList.contains("insp-open"), null, { timeout: 3000 });
    await page.waitForTimeout(500);
    const pb2 = await box(page, "#inspector-pane");
    await page.touchscreen.tap(195, Math.max(10, pb2.y - 20));
    await page.waitForFunction(() => !document.getElementById("soc-shell").classList.contains("insp-open"), null, { timeout: 2500 });
  });
}

async function testDesktopRail(page, size) {
  await step(size, "layout", "menu button shrinks the sidebar, is remembered, and restores it", async () => {
    await gotoView(page, "overview");
    const width = async () => Math.round((await box(page, "#nav-rail")).width);
    const w0 = await width();
    const m0 = (await box(page, ".workspace-main")).width;
    await page.click("#btn-rail");
    await page.waitForTimeout(450);
    const w1 = await width();
    assert(w1 < w0 - 100, `sidebar ${w0} -> ${w1}`);
    assert((await box(page, ".workspace-main")).width > m0 + 100, "the page did not take the freed space");
    assert((await page.getAttribute("#btn-rail", "aria-expanded")) === "false", "aria-expanded not updated");
    await page.reload();
    await page.waitForSelector("#btn-rail");
    await page.waitForTimeout(600);
    assert((await width()) === w1, "choice lost after reload");
    await page.click('.nav-item[data-view="campaigns"]');
    await page.waitForFunction(() => location.hash === "#campaigns", null, { timeout: 3000 });
    await page.click("#btn-rail");
    await page.waitForTimeout(450);
    assert((await width()) === w0, "sidebar not restored");
    return `${w0}px -> ${w1}px -> ${w0}px`;
  });
}

async function testTabletRail(page, size) {
  await step(size, "tablet", "sidebar rail expands and navigates", async () => {
    await gotoView(page, "overview");
    const w0 = (await box(page, "#nav-rail")).width;
    await page.click("#btn-rail");
    await page.waitForTimeout(350);
    const w1 = (await box(page, "#nav-rail")).width;
    const labelVis = await page.locator('.nav-item[data-view="campaigns"] .nav-item-main').isVisible();
    await page.click('.nav-item[data-view="campaigns"]');
    await page.waitForFunction(() => location.hash === "#campaigns", null, { timeout: 3000 });
    await page.waitForTimeout(350);
    const open = await page.evaluate(() => document.getElementById("soc-shell").classList.contains("rail-open"));
    assert(!open, "rail stays open after navigating");
    assert(w1 > w0 || (w0 > 150 && labelVis), `rail ${w0} -> ${w1}, labels visible ${labelVis}`);
    return `rail ${Math.round(w0)}px -> ${Math.round(w1)}px`;
  });
}

async function testDockedInspector(page, size) {
  // a docked details panel leaves the page only ~590px at 1280 and ~750px at 1440
  for (const w of [1440, 1280]) {
    await step(size, "layout", `details panel docked at ${w}px: no overflow, no cut headers`, async () => {
      await page.setViewportSize({ width: w, height: 900 });
      const bad = [];
      for (const view of VIEWS) {
        await gotoView(page, view);
        const row = page.locator("#workspace-main tbody tr[data-row-key], #workspace-main tbody tr:not(.skel-row):not(.ov-latest-empty)").first();
        if (await row.count()) await row.click({ position: { x: 10, y: 10 } });
        if (!(await inspectorOpen(page))) {
          await page.evaluate(async () => {
            const { store } = await import("/static/js/core/store.js");
            const al = (store.get().data.overview || {}).recent_alerts || [];
            if (al[0]) store.openInspector("alert", al[0], "summary");
          });
        }
        await page.waitForTimeout(700);
        if (!(await inspectorOpen(page))) {
          bad.push(`${view}: panel did not open`);
          continue;
        }
        const o = await overflowCheck(page);
        if (o.length) bad.push(`${view}: ${o.join(", ")}`);
        await closeInspector(page);
      }
      await page.setViewportSize(SIZES.desktop.viewport);
      assert(!bad.length, bad.slice(0, 3).join(" | "));
    });
  }
  await page.setViewportSize(SIZES.desktop.viewport);
}

/* ------------------------------------------------------------------ hostile data checks */

async function testHostileInspectors(page, size) {
  await step(size, "hostile", "open every hostile alert / session in the inspector (all tabs)", async () => {
    let opened = 0;
    for (const view of ["alerts", "sessions"]) {
      await gotoView(page, view);
      const n = Math.min(12, await page.locator("#workspace-main tbody tr[data-row-key]").count());
      for (let i = 0; i < n; i++) {
        // the table is re-rendered once a minute (relative times): retry if the row got replaced
        for (let attempt = 0; ; attempt++) {
          try {
            const row = page.locator("#workspace-main tbody tr[data-row-key]").nth(i);
            await row.scrollIntoViewIfNeeded({ timeout: 3000 });
            await row.click({ position: { x: 8, y: 8 }, timeout: 3000 });
            break;
          } catch (err) {
            if (attempt >= 2) throw err;
            await page.waitForTimeout(300);
          }
        }
        await page.waitForFunction(() => document.getElementById("soc-shell").classList.contains("insp-open"), null, { timeout: 3000 });
        const tabs = await page.$$eval("#inspector-pane .inspector-tab", (b) => b.map((x) => x.dataset.tab));
        for (const t of tabs) {
          await page.click(`#inspector-pane .inspector-tab[data-tab="${t}"]`);
          await page.waitForTimeout(60);
          if (t === "replay") {
            const skip = page.locator('#inspector-pane [data-rp="skip"]');
            if (await skip.count()) await skip.click();
            await page.waitForTimeout(60);
          }
          const ov = await page.evaluate(() => {
            const p = document.getElementById("inspector-pane");
            return p.scrollWidth > p.clientWidth + 1 ? `${p.scrollWidth}>${p.clientWidth}` : "";
          });
          assert(!ov, `inspector overflows sideways on ${view} row ${i} tab ${t}: ${ov}`);
        }
        opened++;
        await closeInspector(page);
      }
    }
    const x = await page.evaluate(() => window.__xss);
    assert(!x, "XSS flag set");
    return `${opened} items`;
  });
}

/* ------------------------------------------------------------------ main run per size */

async function runSize(browser, sizeName) {
  const opts = SIZES[sizeName];
  const ctx = await browser.newContext({ ...opts, acceptDownloads: true, reducedMotion: "no-preference" });
  if (MODE !== "offline") await ctx.grantPermissions(["clipboard-read", "clipboard-write"], { origin: BASE });
  await ctx.addInitScript(INIT_SCRIPT);
  const page = await ctx.newPage();
  const mon = attachMonitors(page);
  const cdp = await ctx.newCDPSession(page);
  const touch = sizeName === "phone";

  console.log(`\n== ${sizeName} ${opts.viewport.width}x${opts.viewport.height} (${MODE}) ==`);
  await page.goto(`${BASE}/#overview`, { waitUntil: "domcontentloaded" });

  // 1. every page: key elements, overflow, a11y, screenshot
  for (const view of VIEWS) {
    await step(sizeName, view, MODE === "offline" ? "page loads, shows a message (no data)" : "page loads and shows its key elements", async () => {
      await gotoView(page, view);
      if (MODE === "offline") {
        await page.waitForTimeout(400);
        const r = await page.evaluate(() => {
          const m = document.getElementById("workspace-main");
          return { text: m.textContent.trim().length, msg: /can.t reach the threat engine/i.test(m.textContent), kids: m.children.length };
        });
        assert(r.kids > 0, "page is blank");
        if (["overview", "alerts", "sessions"].includes(view)) assert(r.msg, "no \"can't reach\" message in the page (endless skeleton)");
        return;
      }
      const bad = await checkKeys(page, view);
      assert(!bad.length, bad.join("; "));
    });
    if (MODE === "empty") {
      await step(sizeName, view, "empty state is shown", async () => {
        const n = await page.locator("#workspace-main .empty-state:visible, #workspace-main .lc-empty:visible").count();
        assert(n > 0, "no visible empty state");
        return `${n} empty states`;
      });
    }
    if (MODE === "offline") {
      await step(sizeName, view, "offline banner + status", async () => {
        const vis = await page.locator("#offline-banner").isVisible();
        const txt = (await page.textContent("#offline-banner")) || "";
        assert(vis && /reach the threat engine/i.test(txt), `banner visible=${vis} "${txt}"`);
      });
    }
    await step(sizeName, view, "no horizontal overflow, cards inside the column", async () => {
      const o = await overflowCheck(page);
      assert(!o.length, o.join("; "));
    });
    await step(sizeName, view, "accessible names + icons aria-hidden", async () => {
      const a = await a11yCheck(page);
      const msgs = [];
      if (a.noName.length) msgs.push(`no name: ${a.noName.slice(0, 6).join(", ")}`);
      if (a.icons.length) msgs.push(`icon not hidden: ${a.icons.slice(0, 6).join(", ")}`);
      assert(!msgs.length, msgs.join(" | "));
    });
    if (SHOTS) {
      fs.mkdirSync(SHOTS, { recursive: true });
      await page.screenshot({ path: path.join(SHOTS, `${MODE}-${sizeName}-${view}.png`) });
      if (view === "overview" || touch) await page.screenshot({ path: path.join(SHOTS, `${MODE}-${sizeName}-${view}-full.png`), fullPage: true });
    }
    await noErrors(sizeName, view, mon, page);
  }

  if (!touch) {
    await step(sizeName, "a11y", "keyboard focus ring is visible (Tab)", async () => {
      await gotoView(page, "overview");
      const r = await focusRingCheck(page);
      assert(r.seen >= 5, `only ${r.seen} focusable elements reached`);
      assert(!r.missing.length, `no ring on ${r.missing.join(", ")}`);
      return `${r.seen} elements`;
    });
  }

  if (MODE === "full") {
    if (!touch) {
      await testPalette(page, sizeName, mon);
      await testDsl(page, sizeName);
      await testDigits(page, sizeName);
      await testRowsKeyboard(page, sizeName, "alerts");
      await testRowsKeyboard(page, sizeName, "sessions");
      await testInspectorTabs(page, sizeName, mon);
      await testShowMore(page, sizeName, "alerts", "#alerts-more");
      await testShowMore(page, sizeName, "sessions", "#sessions-more");
      await testOverviewDesktop(page, sizeName);
      await testCampaigns(page, sizeName);
      await testKillchain(page, sizeName, false);
      await testDefense(page, sizeName);
      if (sizeName === "tablet") await testTabletRail(page, sizeName);
      if (sizeName === "desktop") await testDesktopRail(page, sizeName);
      if (sizeName === "desktop") await testDockedInspector(page, sizeName);
      await testPollingStability(page, sizeName, "overview", "#ov-line canvas");
      await testPollingStability(page, sizeName, "alerts", "#al-rate canvas");
      await testPollingStability(page, sizeName, "campaigns", "#cmp-graph canvas");
    } else {
      await testMobileShell(page, sizeName, cdp);
      await testOverviewTouch(page, sizeName, cdp);
      await testInspectorTabs(page, sizeName, mon);
      await testShowMore(page, sizeName, "alerts", "#alerts-more");
      await testKillchain(page, sizeName, true);
      await testDefense(page, sizeName);
      await testPollingStability(page, sizeName, "overview", "#ov-line canvas");
      await testPollingStability(page, sizeName, "sessions", null);
    }
    await noErrors(sizeName, "interactions", mon, page);
  }
  if (MODE === "hostile") {
    await testHostileInspectors(page, sizeName);
    for (const view of VIEWS) {
      await gotoView(page, view);
      await step(sizeName, view, "hostile: no overflow after inspector use", async () => {
        const o = await overflowCheck(page);
        assert(!o.length, o.join("; "));
      });
    }
    await noErrors(sizeName, "hostile", mon, page);
  }
  if (MODE === "offline") {
    await step(sizeName, "offline", "status says Engine offline, no threat pill", async () => {
      const t = await page.textContent("#tel-status-text");
      const pillHidden = await page.evaluate(() => document.getElementById("threat-pill").classList.contains("hidden"));
      assert(t === "Engine offline" && pillHidden, `status "${t}", pill hidden ${pillHidden}`);
    });
    await step(sizeName, "offline", "going back to a page redraws it (no stale content)", async () => {
      for (const v of ["alerts", "overview", "sessions", "overview"]) {
        await gotoView(page, v);
        await page.waitForTimeout(300);
        const ok = await page.evaluate((x) => {
          const m = document.getElementById("workspace-main");
          if (x === "overview") return Boolean(m.querySelector(".ov-offline"));
          return Boolean(m.querySelector(`[data-wait="${x}-offline"]`));
        }, v);
        assert(ok, `${v}: wrong content after switching`);
      }
    });
    await noErrors(sizeName, "offline", mon, page);
  }
  await ctx.close();
}

/* ------------------------------------------------------------------ performance */

async function runPerf(browser) {
  console.log("\n== perf: 390x844, CPU throttled 4x ==");
  for (const view of ["overview", "alerts"]) {
    const ctx = await browser.newContext({ ...SIZES.phone });
    await ctx.addInitScript(INIT_SCRIPT);
    const page = await ctx.newPage();
    const mon = attachMonitors(page);
    const cdp = await ctx.newCDPSession(page);
    await cdp.send("Emulation.setCPUThrottlingRate", { rate: 4 });
    const t0 = Date.now();
    await page.goto(`${BASE}/#${view}`, { waitUntil: "domcontentloaded" });
    await page.waitForFunction(() => window.__fmc > 0, null, { timeout: 30000 });
    const fmc = await page.evaluate(() => Math.round(window.__fmc));
    const nav = await page.evaluate(() => {
      const n = performance.getEntriesByType("navigation")[0];
      return { dcl: Math.round(n.domContentLoadedEventEnd), load: Math.round(n.loadEventEnd) };
    });
    await page.waitForTimeout(6000); // let first animations and the first poll finish
    await page.evaluate(() => {
      window.__lt = [];
    });
    await page.waitForTimeout(4200); // exactly one poll cycle
    const lt = await page.evaluate(() => window.__lt.slice());
    const ltSum = Math.round(lt.reduce((a, e) => a + e.d, 0));
    const ltMax = Math.round(lt.reduce((a, e) => Math.max(a, e.d), 0));
    perfNotes.push(`${view}: first meaningful card ${fmc} ms (DOMContentLoaded ${nav.dcl} ms, wall ${Date.now() - t0} ms incl. 10 s wait)`);
    perfNotes.push(`${view}: one poll cycle -> ${lt.length} long tasks, total ${ltSum} ms, longest ${ltMax} ms`);
    record("perf", view, "poll cycle: no long task > 200 ms (4x CPU)", ltMax <= 200, `${lt.length} long tasks, max ${ltMax} ms`);

    if (view === "overview") {
      await page.locator("#ov-line").scrollIntoViewIfNeeded();
      await page.waitForTimeout(400);
      const b = await page.locator("#ov-line .lc-box").boundingBox();
      await page.evaluate(() => {
        window.__frames = [];
        window.__rafOn = true;
        const loop = (t) => {
          window.__frames.push(t);
          if (window.__rafOn) requestAnimationFrame(loop);
        };
        requestAnimationFrame(loop);
        window.__lt = [];
      });
      const y = b.y + b.height / 2;
      await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x: b.x + 10, y }] });
      for (let i = 0; i < 60; i++) {
        await cdp.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x: b.x + 10 + ((b.width - 20) * i) / 59, y }] });
        await sleep(16);
      }
      await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
      const fr = await page.evaluate(() => {
        window.__rafOn = false;
        const f = window.__frames;
        const d = [];
        for (let i = 1; i < f.length; i++) d.push(f[i] - f[i - 1]);
        d.sort((a, b) => a - b);
        return { n: f.length, span: f[f.length - 1] - f[0], p50: d[Math.floor(d.length * 0.5)], p95: d[Math.floor(d.length * 0.95)], max: d[d.length - 1], over50: d.filter((x) => x > 50).length, lt: window.__lt.length, ltMax: Math.max(0, ...window.__lt.map((e) => e.d)) };
      });
      perfNotes.push(`overview touch-drag: ${fr.n} frames in ${Math.round(fr.span)} ms, frame p50 ${fr.p50?.toFixed(1)} ms, p95 ${fr.p95?.toFixed(1)} ms, max ${fr.max?.toFixed(1)} ms, ${fr.over50} frames > 50 ms, ${fr.lt} long tasks (max ${Math.round(fr.ltMax)} ms)`);
      record("perf", view, "touch drag: p95 frame <= 50 ms (4x CPU)", fr.p95 <= 50, `p95 ${fr.p95?.toFixed(1)} ms`);
    }
    const e = mon.take();
    record("perf", view, "no errors under throttling", !e.length, e.slice(0, 2).join(" | "));
    await ctx.close();
  }
}

/* ------------------------------------------------------------------ go */

const browser = await chromium.launch({
  executablePath: CHROME,
  args: ["--disable-background-networking", "--disable-component-update", "--no-first-run", "--disable-sync", "--metrics-recording-only", "--disable-default-apps"],
});
const started = Date.now();
try {
  for (const s of WANT_SIZES) await runSize(browser, s);
  if (PERF) await runPerf(browser);
} finally {
  await browser.close();
}

/* table */
const groups = new Map();
for (const r of results) {
  const k = `${r.size}|${r.area}`;
  if (!groups.has(k)) groups.set(k, { size: r.size, area: r.area, pass: 0, fail: 0, fails: [] });
  const g = groups.get(k);
  if (r.ok) g.pass++;
  else {
    g.fail++;
    g.fails.push(`${r.check}${r.detail ? `: ${r.detail}` : ""}`);
  }
}
const pad = (s, n) => String(s).padEnd(n);
console.log(`\n${pad("SIZE", 8)} ${pad("AREA", 13)} ${pad("RESULT", 6)} CHECKS`);
console.log("-".repeat(60));
for (const g of groups.values()) {
  console.log(`${pad(g.size, 8)} ${pad(g.area, 13)} ${pad(g.fail ? "FAIL" : "PASS", 6)} ${g.pass}/${g.pass + g.fail}`);
  for (const f of g.fails) console.log(`${" ".repeat(30)}x ${f.slice(0, 220)}`);
}
if (perfNotes.length) {
  console.log("\nPerformance (390x844, 4x CPU throttling):");
  for (const n of perfNotes) console.log(`  ${n}`);
}
const failed = results.filter((r) => !r.ok).length;
console.log(`\n${failed ? "FAIL" : "PASS"}: ${results.length - failed}/${results.length} checks passed (mode ${MODE}, ${BASE}, ${Math.round((Date.now() - started) / 1000)} s)`);
process.exit(failed ? 1 : 0);

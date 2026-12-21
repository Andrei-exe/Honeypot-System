/**
 * Small helpers shared by the Alerts and Sessions pages (views/alerts.js, views/sessions.js).
 *
 * The list pages keep a STABLE page skeleton (header, chart, table host) and on each 4 s
 * poll only patch what changed, so nothing flickers, the chart does not re-animate and the
 * selection / scroll position stay where they were.
 */

import { countUp } from "../core/chart.js";
import { escapeHtml, fmtNum } from "../core/escape.js";

const SEV_NAMES = { CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low", NONE: "Info" };

export function sevKey(sev) {
  const s = String(sev || "NONE").toUpperCase();
  return SEV_NAMES[s] ? s : "NONE";
}

/** Small round severity dot: grayscale ramp, critical = accent. */
export function sevDot(sev) {
  const s = sevKey(sev);
  return `<span class="sev-dot sev-${s}" title="${SEV_NAMES[s]}" aria-label="${SEV_NAMES[s]}"></span>`;
}

/** Severity badge for tables: grey text, critical gets the accent dot. */
export function sevBadge(sev) {
  const s = sevKey(sev);
  return `<span class="sev-badge sev-${s}"><i></i>${SEV_NAMES[s]}</span>`;
}

/** Tiny muted tag chip ("cryptominer", "auth ok"). */
export function tagChip(tag) {
  const raw = String(tag || "").toUpperCase().replace(/[^A-Z0-9_]/g, "_");
  const label = String(tag || "").toLowerCase().replace(/_/g, " ");
  const hot = raw === "AUTH_OK" || raw === "HONEYTOKEN" || raw === "COMPROMISED_AUTH";
  return `<span class="mini-tag${hot ? " hot" : ""}">${escapeHtml(label)}</span>`;
}

/** Compact "2m", "3h", "2d" age for the phone cards. */
export function shortAgo(iso) {
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return "—";
  const sec = Math.max(0, Math.round((Date.now() - t) / 1000));
  if (sec < 45) return "now";
  const min = Math.round(sec / 60);
  if (min < 60) return `${min}m ago`;
  const h = Math.round(min / 60);
  if (h < 48) return `${h}h ago`;
  return `${Math.round(h / 24)}d ago`;
}

/** Stat chip with a count-up number: <span class="stat-chip"><b>312</b> total</span> */
export function statChip(id, label, { crit = false, title = "" } = {}) {
  return `<span class="stat-chip${crit ? " crit" : ""}"${title ? ` title="${escapeHtml(title)}"` : ""}>${crit ? '<i class="sc-dot"></i>' : ""}<b id="${id}" class="tnum">0</b><span class="sc-l">${escapeHtml(label)}</span></span>`;
}

/** Animates every stat chip number to its new value (no-op when unchanged). */
export function setStat(root, id, value) {
  const el = root.querySelector(`#${id}`);
  if (el) countUp(el, Number(value) || 0, { key: id, duration: 700 });
}

/** innerHTML only when the markup really changed (keeps hover / focus / animations). */
export function setHtml(el, html) {
  if (!el) return false;
  if (el.__html === html) return false;
  el.__html = html;
  el.innerHTML = html;
  return true;
}

export function setTextIf(el, text) {
  if (el && el.textContent !== text) el.textContent = text;
}

const NICE_STEPS = [
  1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400,
].map((s) => s * 1000);

function pad(n) {
  return String(n).padStart(2, "0");
}

/**
 * Buckets timestamps into at most `maxBuckets` evenly sized bins. The bin size is picked
 * from the real time span (seconds for a burst, hours for a quiet day), so the line never
 * ends in a long flat tail of empty bins.
 * rows: [{ ts (ms), hi (bool) }] -> { labels, titles, all[], hi[], stepMs }
 */
export function bucketize(rows, maxBuckets = 40) {
  const list = rows.filter((r) => Number.isFinite(r.ts));
  if (!list.length) return { labels: [], titles: [], all: [], hi: [], stepMs: 0 };
  let min = Infinity;
  let max = -Infinity;
  for (const r of list) {
    if (r.ts < min) min = r.ts;
    if (r.ts > max) max = r.ts;
  }
  const span = Math.max(1000, max - min);
  const stepMs = NICE_STEPS.find((s) => span / s <= maxBuckets) || 86400000;
  const start = Math.floor(min / stepMs) * stepMs;
  const n = Math.max(2, Math.floor((max - start) / stepMs) + 1);
  const all = new Array(n).fill(0);
  const hi = new Array(n).fill(0);
  for (const r of list) {
    const i = Math.min(n - 1, Math.floor((r.ts - start) / stepMs));
    all[i] += 1;
    if (r.hi) hi[i] += 1;
  }
  const labels = [];
  const titles = [];
  for (let i = 0; i < n; i++) {
    const d = new Date(start + i * stepMs);
    const hm = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
    const label = stepMs < 60000 ? `${hm}:${pad(d.getSeconds())}` : stepMs >= 86400000 ? d.toLocaleDateString("en-GB", { month: "short", day: "numeric" }) : hm;
    labels.push(label);
    titles.push(label);
  }
  return { labels, titles, all, hi, stepMs };
}

export function stepText(ms) {
  if (!ms) return "";
  if (ms < 60000) return `${ms / 1000} s`;
  if (ms < 3600000) return `${ms / 60000} min`;
  if (ms < 86400000) return `${ms / 3600000} h`;
  return `${ms / 86400000} d`;
}

export function plural(n, one, many) {
  return `${fmtNum(n)} ${n === 1 ? one : many}`;
}

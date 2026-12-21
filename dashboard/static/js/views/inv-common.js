/**
 * Small helpers shared by the INVESTIGATE / RESPOND pages (attackers, campaigns, killchain, defense).
 *
 * These pages build their shell once per visit and then only patch the parts whose data changed, so the
 * 4 s refresh never re-animates cards, never loses scroll positions and never makes charts flicker.
 */

import { escapeHtml } from "../core/escape.js";
import { store } from "../core/store.js";

const lastHtml = new WeakMap();

/**
 * Returns { root, fresh }. When the container does not hold this page's root yet (first visit, or another
 * page / an error panel was drawn in between), the shell is (re)built and fresh = true.
 */
export function mountRoot(container, key, shellHtml) {
  const cur = container.firstElementChild;
  if (cur && cur.dataset && cur.dataset.invView === key && container.children.length === 1) {
    return { root: cur, fresh: false };
  }
  container.innerHTML = shellHtml;
  const root = container.firstElementChild;
  return { root, fresh: true };
}

/** Sets innerHTML only when the markup really changed. Returns true when it did. */
export function patchHtml(el, html) {
  if (!el) return false;
  if (lastHtml.get(el) === html) return false;
  lastHtml.set(el, html);
  el.innerHTML = html;
  return true;
}

/** textContent only when changed. */
export function patchText(el, text) {
  if (el && el.textContent !== text) el.textContent = text;
}

/** Switches page and applies a search expression (the same DSL as the "/" search box). */
export function pivot(expr, view) {
  store.setView(view);
  store.setQuery(expr);
  const qInput = document.getElementById("dsl-query-input");
  if (qInput) qInput.value = expr;
}

export function icon(name, cls = "") {
  return `<svg class="ic ${cls}" aria-hidden="true"><use href="#i-${name}"/></svg>`;
}

/** Small round copy button; the delegated handler reads data-copy. */
export function copyButton(text, label = "Copy") {
  return `<button type="button" class="inv-copy" data-copy="${escapeHtml(text)}" aria-label="${escapeHtml(
    label
  )}" title="${escapeHtml(label)}">${icon("copy", "a")}${icon("check", "b")}</button>`;
}

/** Visual confirmation on a copy button (the toast comes from copyText). */
export function flashCopied(btn) {
  if (!btn) return;
  btn.classList.add("done");
  window.setTimeout(() => btn.classList.remove("done"), 1400);
}

/** Grayscale severity word with a small dot (critical = accent). */
const SEV_TEXT = { CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low", NONE: "Info" };
export function sevDot(sev) {
  const s = SEV_TEXT[String(sev || "").toUpperCase()] ? String(sev).toUpperCase() : "NONE";
  return `<span class="inv-sev s-${s}"><i></i>${SEV_TEXT[s]}</span>`;
}

/** Skeleton block for a card body. */
export function skeletonLines(n = 3) {
  const widths = ["w-80", "w-60", "w-40", "w-60", "w-80"];
  return Array.from({ length: n }, (_, i) => `<div class="skel-line ${widths[i % widths.length]}"></div>`).join("");
}

/** True on touch-first devices (no hover). */
export function isTouch() {
  return typeof window !== "undefined" && window.matchMedia && window.matchMedia("(hover: none)").matches;
}

/** Plain-English list: ["a","b","c"] -> "a, b and c". */
export function sentenceList(items) {
  const list = items.filter(Boolean).map(String);
  if (list.length <= 1) return list[0] || "";
  return `${list.slice(0, -1).join(", ")} and ${list[list.length - 1]}`;
}

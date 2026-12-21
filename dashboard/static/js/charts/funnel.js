/**
 * charts/funnel.js — stepped capsule bars (HTML, no canvas).
 *
 * stepBars(container, opts) -> { update(items), destroy(), el }
 *   items: [{ key, label, value, crit?, tip? }]   (label / tip are plain text, escaped here)
 *   opts : { onSelect(i, item), formatValue(v), pctOf: "first" | "max" | "sum" | null, ariaLabel }
 *   One row per item: full label (the label column is sized to the longest label, so nothing is ever cut),
 *   a striped capsule track with a grayscale fill (accent when item.crit), the value and a percentage.
 *   Hover / focus / tap shows a blurred tooltip; click / Enter calls onSelect.
 *   update() with the same keys only moves the fills (CSS transition), so the 4 s refresh never re-animates.
 *
 * KillChainFunnel(container, { onStageClick }) -> { setData(funnel), destroy() }
 *   "How far attackers got": the engine funnel [{ code, stage, sessions }] as step bars, in English.
 */

import { createTooltip, fmt, reducedMotion } from "../core/chart.js";
import { escapeHtml } from "../core/escape.js";

export const STAGE_TEXT = {
  connect: "Connected",
  login_attempt: "Tried to log in",
  login_success: "Logged in",
  commands: "Ran commands",
  download: "Downloaded files",
  persistence: "Set up persistence",
  // older engines only send the Romanian label
  conectare: "Connected",
  "incercare login": "Tried to log in",
  "login reusit": "Logged in",
  comenzi: "Ran commands",
  descarcare: "Downloaded files",
  persistenta: "Set up persistence",
};

export function stepBars(container, { onSelect = null, formatValue = fmt, pctOf = "first", ariaLabel = "" } = {}) {
  const el = document.createElement("div");
  el.className = "sb";
  if (ariaLabel) el.setAttribute("aria-label", ariaLabel);
  container.appendChild(el);
  const tip = createTooltip(container);
  let items = [];
  let keySig = "";
  let shown = false;
  let tipIdx = -1;

  function base() {
    if (!items.length) return 1;
    if (pctOf === "first") return Math.max(1, Number(items[0].value) || 0);
    if (pctOf === "sum") return Math.max(1, items.reduce((n, it) => n + (Number(it.value) || 0), 0));
    return Math.max(1, ...items.map((it) => Number(it.value) || 0));
  }

  function ratio(v) {
    const max = Math.max(1, ...items.map((it) => Number(it.value) || 0));
    const r = (Number(v) || 0) / max;
    return r > 0 ? Math.max(0.015, r) : 0;
  }

  function pctText(v) {
    if (!pctOf) return "";
    return `${Math.round(((Number(v) || 0) / base()) * 100)}%`;
  }

  function build() {
    el.innerHTML = items
      .map(
        (it, i) => `
        <button type="button" class="sb-row${it.crit ? " crit" : ""}" data-sb="${i}" aria-label="${escapeHtml(
          `${it.label}: ${formatValue(it.value)}`
        )}">
          <span class="sb-label">${escapeHtml(it.label)}</span>
          <span class="sb-track"><span class="sb-fill" style="transform:scaleX(${shown || reducedMotion() ? ratio(it.value) : 0})"></span></span>
          <span class="sb-val">${escapeHtml(formatValue(it.value))}</span>
          ${pctOf ? `<span class="sb-pct">${pctText(it.value)}</span>` : ""}
        </button>`
      )
      .join("");
    el.classList.toggle("no-pct", !pctOf);
    if (!shown && !reducedMotion()) {
      // first real draw: grow the fills once
      requestAnimationFrame(() =>
        requestAnimationFrame(() => {
          el.querySelectorAll(".sb-fill").forEach((f, i) => {
            f.style.transform = `scaleX(${ratio(items[i] && items[i].value)})`;
          });
        })
      );
    }
    shown = shown || items.length > 0;
  }

  function patch() {
    el.querySelectorAll(".sb-row").forEach((row, i) => {
      const it = items[i];
      if (!it) return;
      row.classList.toggle("crit", Boolean(it.crit));
      row.querySelector(".sb-fill").style.transform = `scaleX(${ratio(it.value)})`;
      const v = row.querySelector(".sb-val");
      const txt = formatValue(it.value);
      if (v.textContent !== txt) v.textContent = txt;
      const p = row.querySelector(".sb-pct");
      if (p && p.textContent !== pctText(it.value)) p.textContent = pctText(it.value);
      row.setAttribute("aria-label", `${it.label}: ${txt}`);
    });
  }

  function showTip(i) {
    const row = el.querySelector(`[data-sb="${i}"]`);
    const it = items[i];
    if (!row || !it) return;
    tipIdx = i;
    el.querySelectorAll(".sb-row.on").forEach((r) => r.classList.remove("on"));
    row.classList.add("on");
    const track = row.querySelector(".sb-track");
    const cr = container.getBoundingClientRect();
    const tr = track.getBoundingClientRect();
    const x = tr.left - cr.left + Math.max(24, tr.width * ratio(it.value));
    const y = tr.top - cr.top;
    const extra = it.tip ? `<div class="v">${escapeHtml(it.tip)}</div>` : "";
    tip.show(Math.min(x, cr.width - 20), y, `<div class="t">${escapeHtml(it.label)}</div><div class="v"><b>${escapeHtml(formatValue(it.value))}</b>${pctOf ? `&nbsp;· ${pctText(it.value)}` : ""}</div>${extra}`);
  }

  function hideTip() {
    tipIdx = -1;
    el.querySelectorAll(".sb-row.on").forEach((r) => r.classList.remove("on"));
    tip.hide();
  }

  let lastPointer = "mouse";
  const onOver = (ev) => {
    if (ev.pointerType && ev.pointerType !== "mouse") return;
    const row = ev.target.closest(".sb-row");
    if (row) showTip(Number(row.dataset.sb));
  };
  const onLeave = (ev) => {
    if (ev.pointerType && ev.pointerType !== "mouse") return;
    hideTip();
  };
  const onDown = (ev) => {
    lastPointer = ev.pointerType || "mouse";
  };
  const onClick = (ev) => {
    const row = ev.target.closest(".sb-row");
    if (!row) return;
    const i = Number(row.dataset.sb);
    if (lastPointer !== "mouse" && tipIdx !== i) {
      showTip(i); // first tap explains, second tap opens
      return;
    }
    if (onSelect && items[i]) onSelect(i, items[i]);
  };
  const onFocus = (ev) => {
    const row = ev.target.closest(".sb-row");
    if (row && row.matches(":focus-visible")) showTip(Number(row.dataset.sb));
  };
  const onBlur = () => hideTip();
  el.addEventListener("pointerover", onOver);
  el.addEventListener("pointerleave", onLeave);
  el.addEventListener("pointerdown", onDown);
  el.addEventListener("click", onClick);
  el.addEventListener("focusin", onFocus);
  el.addEventListener("focusout", onBlur);

  return {
    el,
    update(next) {
      const list = Array.isArray(next) ? next.filter((it) => it && typeof it === "object") : [];
      const sig = JSON.stringify(list.map((it) => [it.key ?? it.label, it.label]));
      items = list.map((it) => ({ ...it, label: String(it.label ?? ""), value: Number(it.value) || 0 }));
      if (sig !== keySig) {
        keySig = sig;
        hideTip();
        build();
      } else {
        patch();
        if (tipIdx >= 0) showTip(tipIdx);
      }
    },
    destroy() {
      el.removeEventListener("pointerover", onOver);
      el.removeEventListener("pointerleave", onLeave);
      el.removeEventListener("pointerdown", onDown);
      el.removeEventListener("click", onClick);
      el.removeEventListener("focusin", onFocus);
      el.removeEventListener("focusout", onBlur);
      tip.destroy();
      el.remove();
    },
  };
}

export class KillChainFunnel {
  constructor(container, { onStageClick = null } = {}) {
    this.stages = [];
    this.bars = stepBars(container, {
      ariaLabel: "How far attackers got",
      onSelect: (i) => {
        const st = this.stages[i];
        if (st && onStageClick) onStageClick(st.stage, st);
      },
    });
  }

  setData(funnel) {
    this.stages = (Array.isArray(funnel) ? funnel : []).filter((s) => s && typeof s === "object");
    const first = Math.max(1, Number(this.stages[0] && this.stages[0].sessions) || 0);
    const deepest = this.stages.reduce((idx, s, i) => ((Number(s.sessions) || 0) > 0 ? i : idx), -1);
    this.bars.update(
      this.stages.map((s, i) => {
        const v = Number(s.sessions) || 0;
        const prev = i > 0 ? Number(this.stages[i - 1].sessions) || 0 : v;
        const lost = Math.max(0, prev - v);
        const label = STAGE_TEXT[s.code] || STAGE_TEXT[s.stage] || String(s.stage || s.code || "Stage");
        return {
          key: s.code || s.stage || i,
          label,
          value: v,
          crit: i === deepest && i === this.stages.length - 1 && v > 0,
          tip:
            i === 0
              ? `${fmt(v)} session${v === 1 ? "" : "s"} in total`
              : `${fmt(v)} of ${fmt(first)} got this far${lost ? ` · ${fmt(lost)} stopped before this step` : ""}`,
        };
      })
    );
  }

  destroy() {
    this.bars.destroy();
  }
}

/**
 * Terminal replay of a session: the attacker's commands are typed again, one by one,
 * in a terminal that looks like the honeypot's own shell (prompt root@gateway:~#).
 *
 * Only real data is shown. The honeypot stores what was typed, not what the shell answered,
 * so instead of invented output each command is followed by what the threat engine
 * detected for it (grey "↳" lines). Tarpit sessions show the raw bytes the bot sent
 * after a "bytes>" prompt.
 *
 * Controls: Play / Pause, Restart, speed (1× 2× 4×), Show all, and a progress scrubber
 * you can drag (or use ← → on) to jump to any point.
 *
 * The player state lives in this module, keyed by session id, so it keeps its place
 * when the details panel is redrawn (4 s polls, tab switches).
 *
 * Exports: replayMarkup(session) -> html, mountReplay(root, session), stopReplay()
 */

import { asList, classifyCommand, escapeHtml } from "../core/escape.js";

const SEV_CLASS = { CRITICAL: "crit", HIGH: "high", MEDIUM: "med", LOW: "low" };
const SPEEDS = [1, 2, 4];
const DOWNLOADERS = /\b(wget|curl|tftp|ftpget)\b/;

let state = null; // { sid, sig, steps, step, chars, open, playing, speed, timer, el, dragging }

/* ---------- Building the script ---------- */

function relTime(start, ts) {
  const a = Date.parse(start);
  const b = Date.parse(ts);
  if (!Number.isFinite(a) || !Number.isFinite(b) || b < a) return "";
  const sec = Math.round((b - a) / 1000);
  const m = Math.floor(sec / 60);
  return `+${m}:${String(sec % 60).padStart(2, "0")}`;
}

/** Follows "cd" so the prompt shows the folder, like the real shell does. */
function nextCwd(cwd, cmd) {
  let dir = cwd;
  for (const part of String(cmd).split(/;|&&|\|\|/)) {
    const m = part.trim().match(/^cd(?:\s+(\S+))?$/);
    if (!m) continue;
    const target = m[1] || "/root";
    if (target === "~") dir = "/root";
    else if (target.startsWith("/")) dir = target;
    else if (target === "..") dir = dir.replace(/\/[^/]+$/, "") || "/";
    else if (target !== ".") dir = `${dir === "/" ? "" : dir}/${target}`;
  }
  return dir.length > 1 ? dir.replace(/\/+$/, "") : dir;
}

function prompt(protocol, cwd) {
  if (protocol === "FTP") return "ftp> ";
  const shown = cwd === "/root" ? "~" : cwd.startsWith("/root/") ? `~${cwd.slice(5)}` : cwd;
  return `root@gateway:${shown}# `;
}

function buildSteps(s) {
  const steps = [];
  const proto = String(s.protocol || "").toUpperCase();
  const alerts = asList(s.related_alerts);

  if (s.kind === "raw") {
    steps.push({ kind: "info", text: `tarpit connection from ${s.source_ip || "unknown IP"}${s.target_port ? ` to port ${s.target_port}` : ""}` });
    const raws = asList(s.raw_samples);
    if (!raws.length) steps.push({ kind: "info", text: "the bot sent nothing, it only waited" });
    raws.forEach((r) => steps.push({ kind: "cmd", prompt: "bytes> ", text: String(r), flag: classifyCommand(String(r)) }));
    asList(s.downloads).forEach((u) => steps.push({ kind: "note", sev: "high", text: `download URL in the bytes: ${u} (nothing was downloaded)` }));
    const d = s.duration_seconds;
    steps.push({ kind: s.end ? "end" : "open", text: d === null || d === undefined ? "still held by the tarpit" : `released after ${Math.round(d)} s in the tarpit` });
    return steps;
  }

  steps.push({ kind: "info", text: `${proto} connection from ${s.source_ip || "unknown IP"}` });

  const success = s.successful_login ? String(s.successful_login) : "";
  const tried = asList(s.passwords).filter((p) => !success || !success.endsWith(`:${p}`));
  tried.slice(0, 6).forEach((p) => steps.push({ kind: "info", text: `login with password "${p}" rejected` }));
  if (tried.length > 6) steps.push({ kind: "info", text: `… ${tried.length - 6} more passwords rejected` });
  else if (!tried.length && s.login_attempts > 1 && !success) {
    steps.push({ kind: "info", text: `${s.login_attempts} login attempts rejected` });
  }
  if (success) steps.push({ kind: "ok", text: `logged in as ${success}` });

  let cwd = "/root";
  asList(s.commands).forEach((cmd, idx) => {
    const text = String(cmd);
    steps.push({ kind: "cmd", prompt: prompt(proto, cwd), text, flag: classifyCommand(text), n: idx + 1 });
    cwd = nextCwd(cwd, text);

    const hits = alerts.filter((a) => a && a.payload_details && a.payload_details.command === text);
    hits.slice(0, 2).forEach((a) => {
      const at = relTime(s.start, a.timestamp);
      steps.push({
        kind: "note",
        sev: SEV_CLASS[String(a.severity || "").toUpperCase()] || "low",
        text: `${a.alert_reason || "flagged"}${at ? `  (${at})` : ""}`,
      });
    });
    if (DOWNLOADERS.test(text)) {
      steps.push({ kind: "note", sev: "low", text: "nothing was downloaded: the honeypot blocks every outgoing connection" });
    }
  });

  if (!asList(s.commands).length) {
    steps.push({ kind: "info", text: success ? "no commands were typed after logging in" : "the attacker never got a shell" });
  }
  steps.push({ kind: s.end ? "end" : "open", text: s.end ? "connection closed" : "session still open" });
  return steps;
}

/* ---------- Drawing ---------- */

function lineHtml(step, chars) {
  if (step.kind === "cmd") {
    const typed = chars == null ? step.text : step.text.slice(0, chars);
    return `<div class="rp-line rp-cmd${step.flag ? " flag-" + step.flag : ""}"><span class="rp-prompt">${escapeHtml(step.prompt)}</span><span class="rp-typed">${escapeHtml(typed)}</span></div>`;
  }
  if (step.kind === "note") return `<div class="rp-line rp-note sev-${step.sev}">↳ ${escapeHtml(step.text)}</div>`;
  if (step.kind === "ok") return `<div class="rp-line rp-ok"># ${escapeHtml(step.text)}</div>`;
  if (step.kind === "end" || step.kind === "open") return `<div class="rp-line rp-info rp-end">— ${escapeHtml(step.text)} —</div>`;
  return `<div class="rp-line rp-info"># ${escapeHtml(step.text)}</div>`;
}

function cmdCount() {
  return state.steps.filter((st) => st.kind === "cmd").length;
}

function doneCmds() {
  let n = 0;
  for (let i = 0; i < state.step && i < state.steps.length; i++) if (state.steps[i].kind === "cmd") n++;
  return n;
}

function finished() {
  return state.step >= state.steps.length;
}

/** 0..1, including the part of the command being typed right now. */
function progress() {
  const len = Math.max(1, state.steps.length);
  if (finished()) return 1;
  const cur = state.steps[state.step];
  const part = state.open && cur && cur.kind === "cmd" && cur.text.length ? state.chars / cur.text.length : 0;
  return Math.min(1, (state.step + part) / len);
}

function updateControls() {
  const el = state.el;
  if (!el) return;
  const play = el.querySelector('[data-rp="play"]');
  if (play) {
    const label = finished() ? "Replay" : state.playing ? "Pause" : "Play";
    const lab = play.querySelector("span");
    if (lab && lab.textContent !== label) lab.textContent = label;
    const use = play.querySelector("use");
    const icon = state.playing && !finished() ? "#i-pause" : "#i-play";
    if (use && use.getAttribute("href") !== icon) use.setAttribute("href", icon);
    play.setAttribute("aria-label", label);
  }
  el.querySelectorAll("[data-speed]").forEach((b) => {
    const on = Number(b.dataset.speed) === state.speed;
    b.classList.toggle("on", on);
    b.setAttribute("aria-pressed", on ? "true" : "false");
  });
  const skip = el.querySelector('[data-rp="skip"]');
  if (skip) skip.disabled = finished();
  const prog = el.querySelector(".rp-progress");
  const total = cmdCount();
  const txt = total ? `${doneCmds()} / ${total} ${state.raw ? "samples" : "commands"}` : state.raw ? "no bytes" : "no commands";
  if (prog && prog.textContent !== txt) prog.textContent = txt;

  const p = progress();
  const fill = el.querySelector(".rp-fill");
  if (fill) fill.style.transform = `scaleX(${p.toFixed(4)})`;
  const rail = el.querySelector(".rp-thumb-rail");
  if (rail) rail.style.transform = `translateX(${(p * 100).toFixed(2)}%)`;
  const scrub = el.querySelector(".rp-scrub");
  if (scrub) {
    scrub.setAttribute("aria-valuemax", String(state.steps.length));
    scrub.setAttribute("aria-valuenow", String(Math.min(state.step, state.steps.length)));
  }
}

/** Command tick marks on the scrubber track (positions only depend on the script). */
function drawTicks() {
  const ticks = state.el && state.el.querySelector(".rp-ticks");
  if (!ticks) return;
  const len = Math.max(1, state.steps.length);
  ticks.innerHTML = state.steps
    .map((st, i) => (st.kind === "cmd" ? `<i class="${st.flag ? "f" : ""}" style="left:${((i / len) * 100).toFixed(2)}%"></i>` : ""))
    .join("");
}

/** Draws everything up to the current position (used on mount, seek, skip and restart). */
function redrawScreen() {
  const screen = state.el && state.el.querySelector(".rp-screen");
  if (!screen) return;
  let html = "";
  for (let i = 0; i < state.steps.length && i <= state.step; i++) {
    if (i === state.step) {
      if (state.open && state.steps[i].kind === "cmd") html += lineHtml(state.steps[i], state.chars);
    } else {
      html += lineHtml(state.steps[i]);
    }
  }
  if (finished() && state.steps[state.steps.length - 1]?.kind === "open") {
    html += `<div class="rp-line rp-cmd"><span class="rp-prompt">${escapeHtml(lastPrompt())}</span></div>`;
  }
  if (!html) html = `<div class="rp-line rp-info rp-idle">${state.raw ? "press Play to see what the bot sent" : "press Play to watch the session"}</div>`;
  screen.innerHTML = html;
  placeCursor(screen);
  screen.scrollTop = screen.scrollHeight;
  updateControls();
}

function lastPrompt() {
  for (let i = state.steps.length - 1; i >= 0; i--) if (state.steps[i].kind === "cmd") return state.steps[i].prompt;
  return "root@gateway:~# ";
}

function placeCursor(screen) {
  screen.querySelectorAll(".rp-cursor").forEach((c) => c.remove());
  const last = screen.lastElementChild;
  const showOnCmd = last && last.classList.contains("rp-cmd") && (!finished() || state.steps[state.steps.length - 1]?.kind === "open");
  if (showOnCmd) last.insertAdjacentHTML("beforeend", '<span class="rp-cursor"></span>');
}

/* ---------- Playing ---------- */

function stopTimer() {
  if (state && state.timer) clearTimeout(state.timer);
  if (state) state.timer = null;
}

function alive() {
  return state && state.el && state.el.isConnected;
}

function schedule(ms) {
  stopTimer();
  state.timer = setTimeout(tick, ms / state.speed);
}

function tick() {
  state.timer = null;
  if (!alive() || !state.playing || state.dragging) return;
  if (finished()) {
    state.playing = false;
    updateControls();
    return;
  }

  const screen = state.el.querySelector(".rp-screen");
  const idle = screen.querySelector(".rp-idle");
  if (idle) idle.remove();
  const nearBottom = screen.scrollHeight - screen.scrollTop - screen.clientHeight < 48;
  const step = state.steps[state.step];
  let delay;

  if (step.kind === "cmd") {
    const perChar = Math.max(7, Math.min(34, 1500 / Math.max(1, step.text.length)));
    if (!state.open) {
      // the prompt appears first, then the attacker starts typing
      screen.insertAdjacentHTML("beforeend", lineHtml(step, 0));
      state.open = true;
      delay = 320;
    } else if (state.chars < step.text.length) {
      const typedEl = screen.lastElementChild && screen.lastElementChild.querySelector(".rp-typed");
      // a few characters per tick for long lines, so a long command never drags
      const n = perChar < 12 ? 3 : 1;
      state.chars = Math.min(step.text.length, state.chars + n);
      if (typedEl) typedEl.textContent = step.text.slice(0, state.chars);
      delay = perChar * n;
    } else {
      state.step++;
      state.chars = 0;
      state.open = false;
      delay = 440;
    }
  } else {
    screen.insertAdjacentHTML("beforeend", lineHtml(step));
    state.step++;
    delay = step.kind === "note" ? 240 : 340;
    if (finished() && step.kind === "open") {
      screen.insertAdjacentHTML("beforeend", `<div class="rp-line rp-cmd"><span class="rp-prompt">${escapeHtml(lastPrompt())}</span></div>`);
    }
  }

  placeCursor(screen);
  if (nearBottom) screen.scrollTop = screen.scrollHeight;
  updateControls();
  schedule(delay);
}

function play() {
  if (finished()) seek(0, false);
  state.playing = true;
  schedule(140);
  updateControls();
}

function pause() {
  state.playing = false;
  stopTimer();
  updateControls();
}

/** Jumps to step i (0..steps.length). Keeps playing if it was playing. */
function seek(i, resume = true) {
  stopTimer();
  state.step = Math.max(0, Math.min(state.steps.length, Math.round(i)));
  state.chars = 0;
  state.open = false;
  redrawScreen();
  if (resume && state.playing && !state.dragging) {
    if (finished()) {
      state.playing = false;
      updateControls();
    } else schedule(260);
  }
}

/* ---------- Scrubber (drag / click / keyboard) ---------- */

function bindScrubber(el) {
  const scrub = el.querySelector(".rp-scrub");
  if (!scrub) return;
  const track = scrub.querySelector(".rp-track") || scrub;
  const toStep = (clientX) => {
    const r = track.getBoundingClientRect();
    const f = r.width ? Math.max(0, Math.min(1, (clientX - r.left) / r.width)) : 0;
    return f * state.steps.length;
  };
  let pid = null;
  scrub.addEventListener("pointerdown", (ev) => {
    if (ev.button > 0) return;
    ev.preventDefault();
    ev.stopPropagation();
    pid = ev.pointerId;
    try {
      scrub.setPointerCapture(pid);
    } catch {
      // pointer gone
    }
    state.dragging = true;
    scrub.classList.add("dragging");
    seek(toStep(ev.clientX), false);
  });
  scrub.addEventListener("pointermove", (ev) => {
    if (!state.dragging || ev.pointerId !== pid) return;
    const target = Math.round(toStep(ev.clientX));
    if (target !== state.step) seek(target, false);
  });
  const end = (ev) => {
    if (!state.dragging || (ev && ev.pointerId !== pid)) return;
    state.dragging = false;
    pid = null;
    scrub.classList.remove("dragging");
    if (state.playing) {
      if (finished()) pause();
      else schedule(260);
    }
  };
  scrub.addEventListener("pointerup", end);
  scrub.addEventListener("pointercancel", end);
  scrub.addEventListener("keydown", (ev) => {
    const d = ev.key === "ArrowRight" ? 1 : ev.key === "ArrowLeft" ? -1 : 0;
    if (ev.key === "Home") seek(0);
    else if (ev.key === "End") seek(state.steps.length);
    else if (d) seek(state.step + d);
    else return;
    ev.preventDefault();
    ev.stopPropagation();
  });
}

/* ---------- Public ---------- */

export function stopReplay() {
  if (state) {
    state.playing = false;
    state.dragging = false;
    stopTimer();
  }
}

export function replayMarkup(s) {
  const cmds = asList(s.commands);
  const raw = s.kind === "raw";
  const proto = raw ? "tarpit" : String(s.protocol || "").toLowerCase();
  return `
    <div class="rp" data-replay>
      <div class="rp-head">
        <span class="rp-dots" aria-hidden="true"><i></i><i></i><i></i></span>
        <span class="rp-title">${escapeHtml(raw ? "tarpit" : "root@gateway")} <span class="rp-sub">· ${escapeHtml(proto)} from ${escapeHtml(s.source_ip || "?")}</span></span>
        <span class="rp-progress"></span>
        ${cmds.length ? `<button class="icon-btn sm rp-copy" data-copy="${escapeHtml(cmds.join("\n"))}" title="Copy all commands" aria-label="Copy all commands"><svg width="13" height="13" aria-hidden="true"><use href="#i-copy"/></svg></button>` : ""}
      </div>
      <div class="rp-screen" role="log" aria-label="Session replay" tabindex="0"></div>
      <div class="rp-scrub" role="slider" tabindex="0" aria-label="Replay position" aria-valuemin="0" aria-valuemax="0" aria-valuenow="0">
        <div class="rp-track"><div class="rp-fill"></div><div class="rp-ticks"></div><div class="rp-thumb-rail"><span class="rp-thumb"></span></div></div>
      </div>
      <div class="rp-controls">
        <button class="btn sm primary rp-play" data-rp="play" aria-label="Play"><svg aria-hidden="true"><use href="#i-play"/></svg><span>Play</span></button>
        <button class="btn sm icon" data-rp="restart" title="Start again" aria-label="Start again"><svg aria-hidden="true"><use href="#i-refresh"/></svg></button>
        <div class="seg rp-speed" role="group" aria-label="Playback speed">
          ${SPEEDS.map((n) => `<button data-speed="${n}" aria-pressed="false">${n}×</button>`).join("")}
        </div>
        <button class="btn sm ghost" data-rp="skip" title="Show everything now">Show all</button>
      </div>
    </div>`;
}

/** Called after the panel HTML is in the page. Starts playing for a new session, resumes otherwise. */
export function mountReplay(root, s) {
  const el = root && root.querySelector("[data-replay]");
  if (!el || !s) return;
  const sid = s.session_id || `${s.source_ip}-${s.start}`;
  const steps = buildSteps(s);
  const sig = JSON.stringify(steps);

  if (!state || state.sid !== sid) {
    stopReplay();
    const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    state = {
      sid,
      sig,
      steps,
      raw: s.kind === "raw",
      step: reduced ? steps.length : 0,
      chars: 0,
      open: false,
      playing: !reduced,
      speed: state ? state.speed : 1,
      timer: null,
      el,
      dragging: false,
    };
  } else {
    stopTimer();
    state.el = el;
    state.dragging = false;
    if (state.sig !== sig) {
      // The session grew (live): keep the position, the new lines come after it
      state.sig = sig;
      state.steps = steps;
      if (state.step > steps.length) state.step = steps.length;
      state.open = false;
      state.chars = 0;
    }
  }

  drawTicks();
  redrawScreen();
  bindScrubber(el);

  el.querySelector('[data-rp="play"]')?.addEventListener("click", () => (state.playing && !finished() ? pause() : play()));
  el.querySelector('[data-rp="restart"]')?.addEventListener("click", () => {
    seek(0, false);
    play();
  });
  el.querySelectorAll("[data-speed]").forEach((b) =>
    b.addEventListener("click", () => {
      const n = Number(b.dataset.speed);
      state.speed = SPEEDS.includes(n) ? n : 1;
      updateControls();
      if (state.playing && !finished()) schedule(120);
    })
  );
  el.querySelector('[data-rp="skip"]')?.addEventListener("click", () => {
    pause();
    seek(state.steps.length, false);
  });

  if (state.playing && !finished()) schedule(220);
}

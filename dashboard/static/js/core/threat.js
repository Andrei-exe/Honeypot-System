/**
 * Threat level for the top bar: Quiet, Active or Under attack, with the reason in one sentence.
 * Built from the newest alerts (the overview's recent_alerts), over the last 10 minutes.
 * Pure function, so it is easy to test and can never break the page.
 */

import { asList, timeAgo } from "./escape.js";

const WINDOW_MIN = 10;
const SAMPLE = 60; // the overview sends the 60 newest alerts

function plural(n, word) {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

export function threatLevel(recentAlerts, now = Date.now()) {
  const alerts = asList(recentAlerts).filter((a) => a && typeof a === "object");
  const since = now - WINDOW_MIN * 60 * 1000;
  const recent = alerts.filter((a) => {
    const t = Date.parse(a.timestamp);
    return Number.isFinite(t) && t >= since;
  });
  const sev = (a) => String(a.severity || "").toUpperCase();
  const count = recent.length >= SAMPLE ? `${SAMPLE}+` : String(recent.length);
  const inWindow = `in the last ${WINDOW_MIN} min`;

  const secret = recent.find((a) => a.honeytoken_hit && a.event_type === "login_attempt");
  if (secret) {
    return { level: "attack", label: "Under attack", reason: `A decoy secret was used to log in ${timeAgo(secret.timestamp)}` };
  }
  const critical = recent.filter((a) => sev(a) === "CRITICAL").length;
  if (critical) {
    return { level: "attack", label: "Under attack", reason: `${plural(critical, "critical alert")} ${inWindow}` };
  }
  if (recent.length >= 40) {
    return { level: "attack", label: "Under attack", reason: `${count} alerts ${inWindow}` };
  }
  const high = recent.filter((a) => sev(a) === "HIGH").length;
  if (high || recent.length >= 5) {
    return {
      level: "active",
      label: "Active",
      reason: `${recent.length === 1 ? "1 alert" : `${count} alerts`} ${inWindow}${high ? `, ${high} high` : ""}`,
    };
  }
  const newest = alerts.reduce((best, a) => {
    const t = Date.parse(a.timestamp);
    return Number.isFinite(t) && t > best ? t : best;
  }, 0);
  return {
    level: "quiet",
    label: "Quiet",
    reason: recent.length
      ? `${plural(recent.length, "minor alert")} ${inWindow}`
      : newest
      ? `No alerts ${inWindow}; the last one was ${timeAgo(new Date(newest).toISOString())}`
      : "No alerts yet",
  };
}

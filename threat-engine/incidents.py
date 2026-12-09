# incidents.py - alertele adunate in INCIDENTE (ca la Thinkst Canary).
#
# Un bot care scaneaza 300 de porturi da 300 de alerte; pentru om e un singur incident.
# Doua alerte sunt in acelasi incident daca vin de la acelasi IP, pe acelasi serviciu (protocol),
# la cel mult INCIDENT_GAP una de alta. O pauza mai lunga incepe un incident nou.

from datetime import timedelta

from events import parse_time
from scoring import score_to_severity

INCIDENT_GAP = timedelta(minutes=15)


def add_unique(items, value):
    if value and value not in items:
        items.append(value)


def incidents(alerts):
    """Alertele (ca la /api/alerts: alert_view) -> incidentele, cel mai nou primul."""
    timed = []
    for alert in alerts:
        when = parse_time(alert.get("timestamp"))
        if when is not None:
            timed.append((when, alert))
    timed.sort(key=lambda pair: pair[0])

    open_now = {}   # (IP, protocol) -> incidentul inca deschis
    result = []
    for when, alert in timed:
        key = (alert.get("source_ip"), (alert.get("protocol") or "").upper())
        current = open_now.get(key)
        if current is None or when - current["last"] > INCIDENT_GAP:
            current = {"incident_id": alert.get("alert_id"), "source_ip": key[0], "protocol": key[1],
                       "start": alert.get("timestamp"), "geo": alert.get("geo"), "max_score": 0,
                       "alert_count": 0, "rules": [], "techniques": [], "session_ids": [], "alert_ids": []}
            open_now[key] = current
            result.append(current)
        current["last"] = when
        current["end"] = alert.get("timestamp")
        current["alert_count"] += 1
        current["max_score"] = max(current["max_score"], alert.get("score") or 0)
        current["geo"] = current["geo"] or alert.get("geo")
        add_unique(current["rules"], alert.get("rule"))
        add_unique(current["techniques"], alert.get("technique"))
        add_unique(current["session_ids"], alert.get("session_id"))
        current["alert_ids"].append(alert.get("alert_id"))

    for incident in result:
        incident["severity"] = score_to_severity(incident["max_score"])
        del incident["last"]
    result.reverse()   # cel mai nou primul (incidentele noi incep mai tarziu)
    return result

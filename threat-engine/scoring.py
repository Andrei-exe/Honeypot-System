# scoring.py - severitatea NU e fixa pe regula; o CALCULAM din ce face botul.
#
# Fiecare actiune valoreaza niste puncte (cat de aproape e de a-ti face rau):
# un scan valoreaza putin, o descarcare de malware valoreaza mult. Punctele unui
# eveniment dau severitatea lui; punctele adunate ale unui atacator dau cat de
# periculos e in ansamblu. E aceeasi idee ca "anomaly scoring" din OWASP CRS:
# aduni puncte si, cand treci un prag, declari gravitatea.
#
# Numerele de mai jos sunt alese de noi (reflecta cat de grav e fiecare pas din
# lantul de atac). Mai tarziu pot fi invatate din date reale, dar ideea ramane:
# severitatea vine din comportament, nu e scrisa de mana pe fiecare regula.

from events import parse_time

# cate puncte trebuie sa aduni ca sa ajungi la fiecare nivel
SEVERITY_BANDS = [
    (45, "CRITICAL"),
    (25, "HIGH"),
    (10, "MEDIUM"),
    (1, "LOW"),
]


def score_to_severity(score):
    """Puncte -> nivel. 0 puncte = fara amenintare."""
    for threshold, label in SEVERITY_BANDS:
        if score >= threshold:
            return label
    return "NONE"


# --- scorul pe SESIUNE -------------------------------------------------------
# Suma tuturor alertelor masoara VOLUMUL, nu pericolul: "whoami" x8 = 48p = CRITICAL, 13 atingeri de
# tarpit = 26p = HIGH. Scorul pe sesiune (ideile din 13-idei-pentru-viitor.md, A):
#   - o regula critica (>= 45p) face sesiunea CRITICAL direct;
#   - regulile mici se aduna, FIECARE O SINGURA DATA, si urca sesiunea cel mult pana la HIGH;
#   - descarcare + chmod +x in aceeasi sesiune = CRITICAL (lantul descarca-si-ruleaza);
#   - login reusit = HIGH, nu CRITICAL: capcana accepta parolele din fabrica, aproape orice bot intra;
#   - brute force ramane pe IP (alerta lui are scorul ei): in sesiune urca cel mult pana la HIGH.
# Scorul IP-ului = cea mai grava sesiune din ultimele SESSION_DAYS zile.
# Deocamdata doar AFISAT (fisa atacatorului, tune_thresholds.py): blocklist-ul ramane pe suma din baza.

CRITICAL_POINTS = SEVERITY_BANDS[0][0]
HIGH_CAP = CRITICAL_POINTS - 1
# reguli care nu fac singure o sesiune CRITICAL, oricate puncte ar avea: (cod, cel mult cate puncte)
CAPPED_RULES = {"login_success": SEVERITY_BANDS[1][0], "brute_force": HIGH_CAP}
DOWNLOAD_RULES = {"download_attempt", "download_command", "file_download"}
RUN_RULES = {"make_executable"}
SESSION_DAYS = 30


def session_score(alerts):
    """Scorul unei sesiuni, din alertele ei (dict-uri cu "rule", "score" si, optional, "details").
    Regulile din details["also"] (gasite in aceeasi comanda, filters.command_rules) conteaza doar la
    combinatii, cu 0 puncte: 'wget ...; chmod +x x' e descarcare + executabil."""
    best = {}
    for alert in alerts:
        rule = alert.get("rule")
        best[rule] = max(best.get(rule, 0), alert.get("score") or 0)
        for other in (alert.get("details") or {}).get("also") or []:
            best.setdefault(other, 0)
    critical = [points for rule, points in best.items() if points >= CRITICAL_POINTS and rule not in CAPPED_RULES]
    if critical:
        return max(critical)
    if DOWNLOAD_RULES.intersection(best) and RUN_RULES.intersection(best):
        return CRITICAL_POINTS
    total = sum(min(points, CAPPED_RULES.get(rule, HIGH_CAP)) for rule, points in best.items())
    return min(total, HIGH_CAP)


def sessions_of(alerts):
    """{id sesiune: [alerte]}; o alerta fara sesiune e o sesiune a ei."""
    groups = {}
    for alert in alerts:
        key = alert.get("session_id") or "alert:" + str(alert.get("alert_id"))
        groups.setdefault(key, []).append(alert)
    return groups


def worst_session(alerts, since=None):
    """(scorul, id-ul) celei mai grave sesiuni; since = datetime: doar sesiunile cu alerte de atunci
    incoace (scorul expira: IP-urile botilor sunt routere infectate, peste o luna sunt ale altcuiva).
    (0, None) daca nu e nicio sesiune."""
    best = (0, None)
    for session_id, group in sessions_of(alerts).items():
        times = [when for when in (parse_time(alert.get("timestamp")) for alert in group) if when is not None]
        if since is not None and (not times or max(times) < since):
            continue
        score = session_score(group)
        if score > best[0]:
            best = (score, session_id)
    return best

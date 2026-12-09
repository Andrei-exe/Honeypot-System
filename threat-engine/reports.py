# reports.py - datele pentru doua pagini noi din dashboard, din fisele sesiunilor:
#   compare_nodes      ce vede fiecare nod (node_id) si ce vede DOAR el (DShield a comparat asa
#                      senzori din locuri diferite: atacurile depind de unde e gazduit senzorul?)
#   downloads_by_kind  ce fisiere se descarca, pe arhitectura (.arm7, .mips...) sau tip (script), pe zile
# Ambele lucreaza pe sesiunile pe care le primesc (engine.py: ultimele MAX_SESSIONS).
#
# Si raportul in Markdown (markdown_report, GET /api/report): ce s-a intamplat, de pus intr-un
# mesaj sau de salvat zilnic (cron pe VPS, vezi receiver.py). Doar din ce stie deja engine-ul.

import re
from collections import Counter
from urllib.parse import urlparse

from correlation import download_host
from scoring import SEVERITY_BANDS
from texts import rule_label, FAMILY_LABELS, CAMPAIGN_REASONS

SAMPLE = 20   # cate exemple aratam din fiecare lista

# sufixele fisierelor botilor IoT (mirai.arm7, sora.mips, x86_64), de la cel mai lung la cel mai scurt
ARCHITECTURES = ["x86_64", "aarch64", "arm7", "arm6", "arm5", "arm4", "arm", "mipsel", "mpsl", "mips",
                 "i686", "i586", "i486", "x86", "m68k", "ppc", "sh4", "spc", "sparc", "arc"]
SCRIPTS = [(".sh", "shell_script"), (".py", "python"), (".pl", "perl"), (".ps1", "powershell")]


def file_kind(url):
    """'http://1.2.3.4/bins/mirai.arm7' -> 'arm7'; '.../x.sh' -> 'shell_script'; altfel 'other'."""
    try:
        path = urlparse(url if "://" in url else "http://" + url).path
    except ValueError:
        return "other"
    name = path.rstrip("/").split("/")[-1].lower()
    for suffix, kind in SCRIPTS:
        if name.endswith(suffix):
            return kind
    parts = re.split(r"[.-]", name)   # bucati intregi: "farm" nu e "arm", "search" nu e "arc"
    for arch in ARCHITECTURES:
        if arch in parts:
            return arch
    return "other"


def downloads_by_kind(summaries):
    """[{'day': '2026-12-07', 'kinds': {'arm7': 3, 'shell_script': 1}}, ...] de la prima zi la ultima,
    plus totalurile. Fiecare adresa se numara o data pe sesiune."""
    days = {}
    total = Counter()
    for summary in summaries:
        day = (summary.get("start") or "")[:10]
        if not day:
            continue
        for url in set(summary.get("downloads", [])):
            kind = file_kind(url)
            days.setdefault(day, Counter())[kind] += 1
            total[kind] += 1
    return {"days": [{"day": day, "kinds": dict(days[day])} for day in sorted(days)],
            "total": dict(total.most_common())}


def compare_nodes(summaries):
    """Pentru fiecare nod: cate sesiuni si IP-uri vede, pe ce protocoale, si ce vede DOAR el
    (IP-uri, scripturi, servere de malware pe care celelalte noduri nu le-au vazut)."""
    seen = {}   # nod -> {"ips": set, "scripts": set, "servers": set, ...}
    for summary in summaries:
        node = summary.get("node_id") or "?"
        found = seen.setdefault(node, {"sessions": 0, "protocols": Counter(), "ips": set(),
                                       "scripts": set(), "servers": set()})
        found["sessions"] += 1
        found["protocols"][summary.get("protocol") or "?"] += 1
        found["ips"].add(summary.get("source_ip"))
        if summary.get("script_hash"):
            found["scripts"].add(summary["script_hash"])
        for url in summary.get("downloads", []):
            host = download_host(url)
            if host:
                found["servers"].add(host)

    result = []
    for node, found in sorted(seen.items()):
        others = {kind: set() for kind in ("ips", "scripts", "servers")}
        for other, data in seen.items():
            if other != node:
                for kind in others:
                    others[kind] |= data[kind]
        only = {kind: sorted(found[kind] - others[kind], key=str) for kind in others}
        result.append({
            "node_id": node,
            "sessions": found["sessions"],
            "protocols": dict(found["protocols"].most_common()),
            "ips": len(found["ips"]),
            "only_here_ips": len(only["ips"]),
            "only_here_ip_examples": only["ips"][:SAMPLE],
            "only_here_scripts": only["scripts"][:SAMPLE],
            "only_here_servers": only["servers"][:SAMPLE],
        })
    return result


REPORT_ROWS = 10   # cate randuri are fiecare tabel din raport


def cell(value):
    """Text sigur intr-o celula Markdown: "|" si randurile noi ar strica tabelul (vin de la atacator)."""
    return str(value).replace("|", "\\|").replace("\n", " ").replace("\r", " ").replace("`", "'")[:120]


def table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(cell(value) for value in row) + " |" for row in rows]
    return lines if rows else ["(nimic)"]


def markdown_report(stats, rule_counts, incidents, campaigns, families, downloads, blocklist, generated_at):
    """Raportul, ca text Markdown. Primeste ce intorc metodele engine-ului cu acelasi nume."""
    by_severity = stats.get("alerts_by_severity") or {}
    lines = [f"# Raport honeypot - {generated_at[:16].replace('T', ' ')} UTC", "",
             f"- evenimente: **{stats.get('total_events', 0)}**, alerte: **{stats.get('total_alerts', 0)}**, "
             f"IP-uri atacatoare: **{stats.get('unique_attacker_ips', 0)}**",
             "- alerte pe severitate: " + ", ".join(f"{label} {by_severity.get(label, 0)}"
                                                    for _, label in SEVERITY_BANDS),
             f"- perioada: {stats.get('first_seen') or '-'} -> {stats.get('last_seen') or '-'}",
             f"- IP-uri in blocklist: **{len(blocklist)}**", ""]

    lines += ["## Regulile cu cele mai multe alerte", ""]
    top_rules = sorted(rule_counts.items(), key=lambda pair: -pair[1])[:REPORT_ROWS]
    lines += table(["regula", "alerte"], [(rule_label(rule), count) for rule, count in top_rules]) + [""]

    serious = [i for i in incidents if i.get("severity") in ("CRITICAL", "HIGH")][:REPORT_ROWS]
    lines += ["## Incidente grave (din ultimele alerte)", ""]
    lines += table(["inceput", "IP", "serviciu", "severitate", "ce a facut"],
                   [(i.get("start"), i.get("source_ip"), i.get("protocol"), i.get("severity"),
                     ", ".join(rule_label(rule) for rule in i.get("rules", []))) for i in serious]) + [""]

    lines += ["## Campanii (IP-uri legate intre ele)", ""]
    lines += table(["IP-uri", "de ce", "servere"],
                   [(c["size"], ", ".join(sorted(CAMPAIGN_REASONS.get(code, code) for code in c["reason_codes"])),
                     ", ".join(c["servers"][:3])) for c in campaigns[:REPORT_ROWS]]) + [""]

    lines += ["## Familii (acelasi comportament)", ""]
    lines += table(["familie", "IP-uri"],
                   [(FAMILY_LABELS.get(f["code"], f["code"]), f["size"]) for f in families[:REPORT_ROWS]]) + [""]

    lines += ["## Fisiere descarcate, pe tip", ""]
    lines += table(["tip", "descarcari"], list(downloads.get("total", {}).items())[:REPORT_ROWS]) + [""]

    lines += ["## Cei mai activi atacatori", ""]
    lines += table(["IP", "alerte"], [(row.get("ip"), row.get("count")) for row in stats.get("top_ips", [])]) + [""]
    return "\n".join(lines)

# metrics.py - metrici pentru Prometheus (GET /metrics in receiver.py), in formatul lui text.
#
# Prometheus intreaba la cateva secunde si tine istoricul: din el faci grafice si alerte
# ("nu mai vine nimic de la agent de 10 minute", "loturile pica la salvare").
# Nu folosim biblioteca prometheus_client: formatul e text simplu, iar imaginea ramane mica.
#   *_total din baza = tot ce s-a salvat vreodata; honeypot_receiver_* = de la ultima pornire.


def label(value):
    """Valoarea unei etichete, cu \\ " si linie noua scapate (cum cere formatul)."""
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def metric(lines, name, kind, help_text, values):
    """values = [(etichete {nume: valoare}, numar)]"""
    lines.append(f"# HELP {name} {help_text}")
    lines.append(f"# TYPE {name} {kind}")
    for labels, number in values:
        inside = ",".join(f'{key}="{label(value)}"' for key, value in labels.items())
        lines.append(f"{name}{{{inside}}} {number}" if inside else f"{name} {number}")


def metrics_text(stats, counters):
    """stats = Engine.stats_dict(); counters = Engine.counters (de la pornire)."""
    lines = []
    metric(lines, "honeypot_events_total", "counter", "Evenimente salvate, pe tip",
           [({"type": kind}, n) for kind, n in sorted(stats["events_by_type"].items())])
    metric(lines, "honeypot_alerts_total", "counter", "Alerte, pe severitate",
           [({"severity": severity}, n) for severity, n in sorted(stats["alerts_by_severity"].items())])
    metric(lines, "honeypot_alerts_by_protocol_total", "counter", "Alerte, pe protocol",
           [({"protocol": protocol}, n) for protocol, n in sorted(stats["alerts_by_protocol"].items())])
    metric(lines, "honeypot_attacker_ips", "gauge", "IP-uri diferite cu cel putin o alerta",
           [({}, stats["unique_attacker_ips"])])
    for key, help_text in (("batches", "Loturi primite de la agent"),
                           ("received", "Evenimente primite (cu duplicate si respinse)"),
                           ("accepted", "Evenimente noi salvate"),
                           ("duplicates", "Evenimente primite a doua oara (lot retrimis)"),
                           ("rejected", "Evenimente respinse la validare"),
                           ("alerts", "Alerte generate"),
                           ("save_errors", "Loturi care nu s-au putut salva (agentul le retrimite)")):
        metric(lines, f"honeypot_receiver_{key}_total", "counter", help_text + ", de la pornire",
               [({}, counters[key])])
    metric(lines, "honeypot_receiver_last_batch_timestamp_seconds", "gauge",
           "Cand a venit ultimul lot salvat (secunde Unix, 0 = niciunul)", [({}, counters["last_batch"])])
    return "\n".join(lines) + "\n"

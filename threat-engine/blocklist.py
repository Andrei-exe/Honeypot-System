# blocklist.py - face o lista de IP-uri de blocat pe un server REAL, din alerte.
#
# Luam IP-urile care au facut ceva destul de grav (scor adunat peste un prag, din TOATE alertele:
# storage.ip_scores) si le scoatem in formatele pe care le folosesc firewall-urile: lista simpla,
# seturi nftables, sau comenzi fail2ban. Capcana voastra nu are ce bloca - lista e pentru
# serverele reale atacate la fel.

import ipaddress

MIN_SCORE = 25   # suma de puncte de la care un IP merita blocat


def usable(ips):
    """Doar adresele pe care un firewall le accepta: fara "fe80::1%eth0" (zona IPv6, salvate inainte
    ca validarea sa le refuze) si fara text care nu e IP."""
    good = []
    for ip, score in ips:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not getattr(address, "scope_id", None):
            good.append((ip, score))
    return good


def as_plain(ips):
    """O singura coloana de IP-uri."""
    return "\n".join(ip for ip, _ in ips)


def nft_set(name, kind, addresses):
    """Un set nftables. Fara linia elements cand e gol: 'elements = { }' e eroare de sintaxa in nft."""
    lines = [f"  set {name} {{", f"    type {kind}"]
    if addresses:
        lines.append(f"    elements = {{ {', '.join(addresses)} }}")
    lines.append("  }")
    return lines


def as_nftables(ips):
    """Seturi nftables gata de pus in firewall: unul IPv4 si unul IPv6.
    Un IPv6 intr-un set ipv4_addr face ca nft sa refuze tot fisierul."""
    v4, v6 = [], []
    for ip, _ in ips:
        (v6 if ipaddress.ip_address(ip).version == 6 else v4).append(ip)
    lines = ["table inet filter {"]
    lines += nft_set("honeypot_blocklist", "ipv4_addr", v4)
    lines += nft_set("honeypot_blocklist6", "ipv6_addr", v6)
    lines.append("}")
    return "\n".join(lines)


def as_fail2ban(ips):
    """Comenzi fail2ban-client pentru a bloca fiecare IP."""
    lines = []
    for ip, _ in ips:
        lines.append(f"fail2ban-client set sshd banip {ip}")
    return "\n".join(lines)


def format_blocklist(ips, fmt="plain"):
    """[(ip, scor)] (Engine.blocklist) -> text gata de folosit. fmt: plain / nftables / fail2ban."""
    ips = usable(ips)
    if fmt == "nftables":
        return as_nftables(ips)
    if fmt == "fail2ban":
        return as_fail2ban(ips)
    return as_plain(ips)

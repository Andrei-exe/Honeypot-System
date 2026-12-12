# classification.py - benign, malitios sau necunoscut, pentru fiecare IP (ca la GreyNoise).
#
#   benign      = stim CINE e: un scaner de cercetare (Censys, Driftnet). Ca la GreyNoise, castiga
#                 si peste alertele malitioase: un scaner care cere /.env tot scaner ramane.
#                 Nu intra in blocklist (pe un server real le-ai bloca degeaba, revin de pe alte IP-uri).
#   malicious   = a facut ceva cu adevarat periculos (o alerta de cel putin MEDIUM)
#   unknown     = doar zgomot (porturi atinse, un login pe root): nu stim inca
#
# "Stim cine e" = IP-ul e intr-un interval PUBLICAT de scanerul insusi. Un User-Agent "CensysInspect"
# il poate pune oricine, deci singur da "benign" doar daca IP-ul n-a facut nimic periculos.
# Intervalele se schimba: verifica sursele cand le actualizezi (data verificarii e langa fiecare).

import ipaddress
from functools import lru_cache

from tags import RESEARCH_SCANNERS

MALICIOUS_SCORE = 10   # de la MEDIUM in sus (scoring.py)

# (numele scanerului, de unde e lista, intervalele) - copiate de pe paginile lor pe 07.12.2026
KNOWN_SCANNERS = [
    ("censys", "https://docs.censys.com/docs/opt-out-of-data-collection", [
        "66.132.159.0/24", "66.132.148.0/24", "66.132.153.0/24", "66.132.224.0/24", "66.132.186.0/24",
        "66.132.195.0/24", "66.132.172.0/24", "162.142.125.0/24", "167.94.138.0/24", "167.94.145.0/24",
        "167.94.146.0/24", "167.248.133.0/24", "199.45.154.0/24", "199.45.155.0/24", "206.168.34.0/24",
        "206.168.35.0/24",
        "2602:80d:1000:b0cc:e::/80", "2620:96:e000:b0cc:e::/80", "2602:80d:1003::/112", "2602:80d:1004::/112",
    ]),
    ("driftnet", "https://internet-measurement.com/#ips", [
        "87.236.176.0/24", "185.247.137.0/24", "193.163.125.0/24", "195.96.139.0/24",
        "45.55.151.3/32", "45.55.153.86/32", "45.55.158.168/32", "45.55.185.224/32", "45.55.186.92/32",
        "64.227.99.138/32", "64.227.108.146/32", "64.227.109.89/32", "64.227.110.161/32",
        "107.170.65.169/32", "128.199.8.140/32", "157.245.243.118/32", "157.245.245.246/32",
        "159.65.216.50/32", "159.65.219.252/32", "162.243.114.171/32", "162.243.116.182/32",
        "162.243.208.127/32", "167.99.234.119/32", "192.241.179.235/32",
        "2a06:4880::/29",
        "2604:a880:0:202a::b41:8000/124", "2604:a880:0:202a::b41:a000/124", "2604:a880:0:202a::b41:b000/124",
        "2604:a880:0:202a::b42:d000/124", "2604:a880:0:202a::b42:e000/124",
        "2604:a880:4:1d0::2fa6:a000/124", "2604:a880:4:1d0::2fa6:b000/124", "2604:a880:4:1d0::2fa6:c000/124",
        "2604:a880:4:1d0::2fa6:d000/124", "2604:a880:4:1d0::2fa6:e000/124",
        "2604:a880:400:d1::91e4:a000/124", "2604:a880:400:d1::91e4:b000/124",
        "2604:a880:400:d1::91e4:c000/124", "2604:a880:400:d1::91e4:d000/124",
        "2604:a880:400:d1::91e4:e000/124",
        "2604:a880:800:14::5633:8000/124", "2604:a880:800:14::5633:9000/124",
        "2604:a880:800:14::5633:a000/124", "2604:a880:800:14::5633:b000/124",
        "2604:a880:800:14::5633:c000/124",
    ]),
]

NETWORKS = [(ipaddress.ip_network(cidr, strict=False), name)
            for name, _, ranges in KNOWN_SCANNERS for cidr in ranges]


@lru_cache(maxsize=50_000)
def known_scanner(ip):
    """Numele scanerului de cercetare caruia ii apartine IP-ul ('censys'), sau None."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for network, name in NETWORKS:
        if address.version == network.version and address in network:
            return name
    return None


def classify(ip, max_score, tags=(), verified_actor=None):
    """(clasificare, cine e) pentru un IP: ('benign', 'censys'), ('malicious', None), ('unknown', None).
    max_score = cea mai grava alerta a lui; tags = etichetele sesiunilor lui (tags.py);
    verified_actor = scanerul din listele offline (scanner-<nume>.txt sau ASN-ul lui), vezi reputation.py."""
    actor = known_scanner(ip) or verified_actor
    if actor:
        return "benign", actor
    if max_score >= MALICIOUS_SCORE:
        return "malicious", None
    for tag in tags:
        if tag in RESEARCH_SCANNERS:   # se prezinta singur, dar n-a facut nimic periculos
            return "benign", tag
    return "unknown", None

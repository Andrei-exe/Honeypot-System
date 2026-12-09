# clustering.py - grupeaza atacatorii in "familii" dupa CUM se poarta.
#
# Diferenta fata de correlation.py:
#   correlation = ii leaga pe cei care IMPART ceva (acelasi server, aceeasi parola)
#   clustering  = ii grupeaza pe cei care se POARTA la fel, chiar daca n-au nimic comun
#
# Exemplu: toti botii Mirai fac aceiasi pasi (telnet, busybox, descarca .arm7), chiar
# daca vin de pe servere diferite. Clustering-ul ii pune in aceeasi familie.
#
# Cum: pentru fiecare IP facem o "semnatura de comportament" (ce protocoale, ce etape,
# ce comenzi notabile, ce unelte). Distanta dintre doi atacatori = 1 - Jaccard(semnaturi).
#
# Grupam cu DBSCAN (cum a facut un handler SANS ISC pe comenzile din Cowrie), nu cu un prag simplu:
#   - "vecini" = la distanta cel mult EPS (adica cel putin 50% semne comune, ca inainte);
#   - un IP e NUCLEU daca are in jur (cu el cu tot) cel putin MIN_IPS IP-uri;
#   - o familie creste doar prin nuclee. Un IP care nu e nucleu intra in familia unui nucleu vecin,
#     dar nu mai trage dupa el alte IP-uri: doua familii diferite nu se mai lipesc printr-un IP
#     care seamana putin cu amandoua;
#   - IP-urile fara nucleu in jur sunt "zgomot": nu intra in nicio familie.
# EPS ramane un prag; castigul e la zgomot si la lipirea familiilor. O familie are minim MIN_IPS IP-uri.
#
# Viteza: semnaturile se repeta (sute de boti cu exact acelasi comportament), deci lucram cu
# semnaturile DIFERITE, fiecare cu cate IP-uri o au (greutatea ei), nu cu fiecare IP.

SIMILARITY = 0.5   # cat de asemanatoare trebuie sa fie doua comportamente ca sa fie vecine (0..1)
EPS = 1 - SIMILARITY
# cate IP-uri trebuie sa aiba un nucleu in jurul lui (el inclus). Cu 3, orice IP cu doi vecini ar fi
# nucleu si DBSCAN ar da exact grupurile pragului vechi (doar fara perechi); de la 4 apar marginile.
MIN_IPS = 4

# cuvinte notabile cautate in comenzi, ca sa descriem ce face botul
NOTABLE_COMMANDS = [
    "wget", "curl", "tftp", "busybox", "chmod", "crontab", "uname",
    "whoami", "bash -i", "/dev/tcp", "authorized_keys", "history -c", "base64",
    "nproc", "/proc/cpuinfo", "lspci", "miner", "xmrig", "sshpass", "chpasswd", "chattr",
]

# etichetele care spun ce unealta / ce bot e (tags.py): doi atacatori cu aceeasi unealta seamana
TOOL_TAGS = {"redtail", "nmap", "nuclei", "sqlmap", "nikto", "wpscan", "zgrab", "masscan", "metasploit",
             "go_http", "python_requests", "python_urllib", "curl", "wget", "censys", "expanse",
             "bot_345gs5662d34", "command_as_username"}

# codul familiei: daca semnatura contine aceste semne (textul afisat e in texts.py, FAMILY_LABELS)
FAMILY_RULES = [
    (["proto:TELNET", "cmd:busybox"], "iot_botnet"),
    (["cmd:sshpass"], "ssh_worm"),
    (["cmd:xmrig"], "cryptominer"),
    (["cmd:miner"], "cryptominer"),
    (["cmd:lspci", "cmd:/proc/cpuinfo"], "cryptominer"),   # recunoasterea dinaintea unui miner
    (["cmd:crontab", "cmd:curl", "stage:persistence"], "cryptominer"),   # nu "crontab -l" (doar citeste)
    (["cmd:crontab", "cmd:wget", "stage:persistence"], "cryptominer"),
    (["cmd:bash -i"], "reverse_shell"),
    (["cmd:authorized_keys"], "ssh_key"),
    (["proto:HTTP"], "web_scanner"),
    (["proto:FTP"], "ftp_probe"),
    (["proto:TELNET"], "telnet_attack"),
    (["proto:SSH", "stage:login_success"], "ssh_access"),
    (["proto:SSH"], "ssh_bruteforce"),
]


def behavior_signature(summaries):
    """Pentru fiecare IP, o multime de semne despre ce a facut (protocol, etape, comenzi, unelte)."""
    signatures = {}
    for summary in summaries:
        ip = summary["source_ip"]
        if ip not in signatures:
            signatures[ip] = set()
        signatures[ip].add("proto:" + (summary.get("protocol") or "?"))
        for stage in summary.get("stages", []):
            signatures[ip].add("stage:" + stage)
        for command in summary.get("commands", []):
            low = command.lower()
            for keyword in NOTABLE_COMMANDS:
                if keyword in low:
                    signatures[ip].add("cmd:" + keyword)
        for tag in summary.get("tags", []):
            if tag in TOOL_TAGS:
                signatures[ip].add("tool:" + tag)
    return signatures


def family_code(common_signs):
    """Codul familiei dupa semnele comune (sau 'unknown')."""
    for needed, code in FAMILY_RULES:
        if all(sign in common_signs for sign in needed):
            return code
    return "unknown"


def similar(a, b):
    """Doua semnaturi (masti de biti, un bit pe semn) sunt vecine: Jaccard = comune / total >= SIMILARITY."""
    return bool(a and b) and (a & b).bit_count() >= SIMILARITY * (a | b).bit_count()


def dbscan(masks, weights):
    """DBSCAN pe semnaturile diferite. weights[i] = cate IP-uri au semnatura i.
    Intoarce eticheta fiecarei semnaturi: numarul familiei, sau None (zgomot)."""
    count = len(masks)
    neighbors = [[] for _ in range(count)]
    for i in range(count):
        for j in range(i + 1, count):
            if similar(masks[i], masks[j]):
                neighbors[i].append(j)
                neighbors[j].append(i)
    core = [bool(masks[i]) and weights[i] + sum(weights[j] for j in neighbors[i]) >= MIN_IPS
            for i in range(count)]

    labels = [None] * count
    family = 0
    for start in range(count):
        if not core[start] or labels[start] is not None:
            continue
        labels[start] = family
        waiting = [start]
        while waiting:
            point = waiting.pop()
            if not core[point]:
                continue          # margine: intra in familie, dar nu o mai intinde
            for other in neighbors[point]:
                if labels[other] is None:
                    labels[other] = family
                    waiting.append(other)
        family += 1
    return labels


def cluster(summaries):
    """Intoarce familiile: grupuri de cel putin MIN_IPS IP-uri care se poarta la fel (DBSCAN)."""
    signatures = behavior_signature(summaries)

    same_signature = {}   # semnatura -> IP-urile cu exact semnatura asta
    for ip, signature in signatures.items():
        same_signature.setdefault(frozenset(signature), []).append(ip)

    # cele mai dese semnaturi primele: o margine intra in familia nucleului celui mai mare
    unique = sorted(same_signature, key=lambda s: (-len(same_signature[s]), sorted(s)))
    bit = {}
    for signature in unique:
        for sign in sorted(signature):
            bit.setdefault(sign, len(bit))
    masks = [sum(1 << bit[sign] for sign in signature) for signature in unique]
    labels = dbscan(masks, [len(same_signature[s]) for s in unique])

    members = {}
    for signature, label in zip(unique, labels):
        if label is not None:
            members.setdefault(label, []).extend(same_signature[signature])

    families = []
    for group in members.values():
        if len(group) < 2:
            continue
        # semnele pe care le au TOTI din grup
        common = set(signatures[group[0]])
        for ip in group[1:]:
            common &= signatures[ip]
        families.append({
            "code": family_code(common),
            "size": len(group),
            "ips": sorted(group),
            "common_behavior": sorted(common),
        })

    families.sort(key=lambda f: (-f["size"], f["ips"][0]))
    return families

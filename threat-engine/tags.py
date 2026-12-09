# tags.py - etichete: CE unealta sau CE bot cunoscut e in spatele unui eveniment (ca la GreyNoise).
#
# O eticheta nu e o alerta si nu aduce puncte: spune doar "asta e Nmap", "asta e botnetul 345gs5662d34".
# Se fac din eveniment (User-Agent, user-ul de la login, comanda), deci si pentru datele vechi.
# In date stau coduri ("go_http"); textul afisat e in texts.py (TAG_LABELS).
# Atentie: un User-Agent se poate falsifica. O eticheta din el e un indiciu, nu o dovada
# (de asta "benign" vine doar din intervalele publicate de scanere, vezi classification.py).

# (text cautat in User-Agent, cu litere mici; codul etichetei)
USER_AGENT_TOOLS = [
    ("libredtail-http", "redtail"),           # botnetul Redtail (miner), exploit-ul PHP-CGI CVE-2024-4577
    ("nmap scripting engine", "nmap"),
    ("nuclei", "nuclei"),
    ("sqlmap", "sqlmap"),
    ("nikto", "nikto"),
    ("wpscan", "wpscan"),
    ("zgrab", "zgrab"),
    ("masscan", "masscan"),
    ("metasploit", "metasploit"),
    ("go-http-client", "go_http"),
    ("python-requests", "python_requests"),
    ("python-urllib", "python_urllib"),
    ("curl/", "curl"),
    ("wget/", "wget"),
    ("censysinspect", "censys"),               # documentat de Censys: "CensysInspect/1.1"
    ("expanse, a palo alto networks company", "expanse"),
]

# scanerele de cercetare care se prezinta singure in User-Agent
RESEARCH_SCANNERS = {"censys", "expanse"}

# (text cautat in comanda, cu litere mici; codul etichetei)
COMMAND_TOOLS = [
    ("redtail", "redtail"),   # fisierele lui se numesc redtail.arm7, redtail.x86_64...
]

# user-ul e semnatura unui botnet (SANS ISC: mereu cu aceeasi parola, sute de mii de incercari)
KNOWN_BOT_USERS = {
    "345gs5662d34": "bot_345gs5662d34",
}

# comenzi trimise ca user: botul nu asteapta prompt-ul si isi scrie scriptul in campul de login
COMMAND_USERNAMES = {"nproc", "uname", "echo", "cat", "cd", "ls", "wget", "curl", "busybox", "ps", "whoami"}

# Parolele din fabrica ale camerelor si routerelor din codul public Mirai (scanner.c)
IOT_DEFAULT_PASSWORDS = {
    "xc3511", "vizxv", "admin", "888888", "xmhdipc", "default", "juantech", "123456", "54321",
    "support", "password", "root", "12345", "user", "pass", "admin1234", "1111", "smcadmin", "666666",
    "1234", "klv123", "service", "supervisor", "guest", "klv1234", "Zte521", "hi3518", "jvbzd", "anko",
    "zlxx.", "7ujMko0vizxv", "7ujMko0admin", "system", "ikwb", "dreambox", "realtek", "00000000",
    "1111111", "meinsm", "tech", "ubnt",
}
MIN_PASSWORDS = 3   # sub atatea parole nu spunem de unde vine lista


def text_of(obj, key):
    value = obj.get(key)
    return value if isinstance(value, str) else ""


def add(tags, tag):
    if tag not in tags:
        tags.append(tag)


def event_tags(event):
    """Etichetele unui eveniment: ['go_http'], ['bot_345gs5662d34'], [] ..."""
    payload = event.get("payload_details") or {}
    creds = event.get("credentials") or {}
    tags = []

    agent = text_of(payload, "http_user_agent").lower()
    for marker, tag in USER_AGENT_TOOLS:
        if marker in agent:
            add(tags, tag)

    command = text_of(payload, "command").lower()
    for marker, tag in COMMAND_TOOLS:
        if marker in command:
            add(tags, tag)

    user = text_of(creds, "username").strip()
    words = user.lower().split()
    if user in KNOWN_BOT_USERS:
        add(tags, KNOWN_BOT_USERS[user])
    elif words and (words[0] in COMMAND_USERNAMES or ";" in user or user.startswith("/")):
        add(tags, "command_as_username")
    return tags


def password_tags(passwords):
    """De unde vine lista de parole a unui atacator: ['iot_default_passwords'] daca cel putin jumatate
    sunt parole din fabrica (lista Mirai)."""
    unique = set(passwords)
    if len(unique) < MIN_PASSWORDS:
        return []
    if len(unique & IOT_DEFAULT_PASSWORDS) * 2 >= len(unique):
        return ["iot_default_passwords"]
    return []

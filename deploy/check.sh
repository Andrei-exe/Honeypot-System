#!/bin/sh
# Checks that the honeypot runs on the server the way it should, one line per check: OK, WARN or FAIL.
# Exit code 1 if anything FAILed (update.sh runs it at the end). Prints no secrets.
# Usage (on the server, as root, from anywhere): sh deploy/check.sh
set -u

cd "$(dirname "$0")/.." || exit 2   # the repository: docker compose reads .env from here

AGENT_PORTS="2121:21 2222:22 2323:23 8080:80 7023:2323 7547:7547"   # container port:public port
BRIDGES="br-honeynet br-frontend"   # as in firewall.sh
QUIET_MINUTES=60   # a public server gets attacked every few minutes: longer without events = broken
MIN_FREE_GB=2      # as MIN_FREE_BYTES in threat-engine/storage.py: below it the threat-engine saves nothing
LOW_FREE_GB=5      # a warning, while there is still time to make room

failed=0
warned=0
ok() { echo "[ OK ] $*"; }
warn() { echo "[WARN] $*"; warned=$((warned + 1)); }
fail() { echo "[FAIL] $*"; failed=$((failed + 1)); }

# packets RULES PATTERN: packets counted by the rules that match PATTERN ("iptables -v -S" adds "-c PACKETS BYTES")
packets() {
	echo "$1" | grep -e "$2" | sed -n 's/.* -c \([0-9]*\) [0-9]*.*/\1/p' | awk '{ n += $1 } END { print n + 0 }'
}

if [ "$(id -u)" -ne 0 ]; then
	echo "error: run it as root: sudo sh deploy/check.sh" >&2
	exit 2
fi

# --- Containers: running, not restarting, on the image built last ---
containers="honeypot-agent threat-engine dashboard"
if grep -Eq '^COMPOSE_PROFILES=.*monitoring' .env 2>/dev/null; then
	containers="$containers prometheus"
fi
for c in $containers; do
	if ! state=$(docker inspect -f '{{.State.Status}} {{.RestartCount}} {{.State.OOMKilled}} {{.Image}}' "$c" 2>/dev/null); then
		fail "$c: no such container (docker compose up -d)"
		continue
	fi
	read -r status restarts oom image <<EOF
$state
EOF
	if [ "$status" != running ]; then
		fail "$c: $status (docker compose up -d; why: docker logs $c)"
		continue
	fi
	ok "$c: running"
	if [ "$restarts" -gt 0 ]; then
		warn "$c: restarted $restarts times since it was created (docker logs $c)"
	fi
	if [ "$oom" = true ]; then
		warn "$c: killed for using too much memory before its last restart"
	fi
	# Built by compose as honeypot-system-<service> (prometheus is pulled, not built).
	built=$(docker image inspect -f '{{.Id}}' "honeypot-system-$c" 2>/dev/null) || continue
	if [ "$built" != "$image" ]; then
		fail "$c: runs an older image than the one built last (docker compose up -d)"
	fi
done

# --- Ports: the agent's open to everyone, the dashboard's only on 127.0.0.1 ---
open=""
for pair in $AGENT_PORTS; do
	inner=${pair%%:*}
	public=${pair#*:}
	if docker port honeypot-agent "$inner/tcp" 2>/dev/null | grep -qx "0.0.0.0:$public"; then
		open="$open $public"
	else
		fail "agent: port $public (container $inner) is not published on 0.0.0.0 (.env: BIND_IP and the *_PORT values)"
	fi
done
[ -n "$open" ] && ok "agent: ports open to the internet:$open"

for c in dashboard prometheus; do
	bound=$(docker port "$c" 2>/dev/null | sed 's/.* -> //')   # "8050/tcp -> 127.0.0.1:8050"
	[ -n "$bound" ] || continue
	shown=$(echo "$bound" | tr '\n' ' ')
	if echo "$bound" | grep -qv '^127\.0\.0\.1:'; then
		fail "$c: reachable from other machines (${shown% }): it has no password, it must be 127.0.0.1 only"
	else
		ok "$c: only on 127.0.0.1 (${shown% })"
	fi
done

# --- The server's real SSH must not be on 22 (that port belongs to the honeypot) ---
case $(ss -ltnpH 'sport = :22' 2>/dev/null) in
*'"sshd"'* | *'"systemd"'*) fail "the server's real SSH still listens on port 22 (README, Deploying to a server, step 1)" ;;
*) ok "the server's real SSH is not on port 22" ;;
esac

# --- Firewall (firewall.sh) ---
if systemctl is-active --quiet honeypot-firewall 2>/dev/null; then
	ok "firewall: the honeypot-firewall service is active"
else
	fail "firewall: the honeypot-firewall service is not active (README, Deploying to a server, step 5)"
fi
docker_user=$(iptables -v -S DOCKER-USER 2>/dev/null)
input=$(iptables -v -S INPUT 2>/dev/null)
for br in $BRIDGES; do
	if echo "$docker_user" | grep -q -e "-i $br ! -o $br .*-j REJECT" && echo "$input" | grep -q -e "-i $br .*-j REJECT"; then
		ok "firewall: no outbound connections from $br"
	else
		fail "firewall: the outbound rules for $br are missing (systemctl restart honeypot-firewall)"
	fi
	tries=$(packets "$docker_user" "-i $br ! -o $br .*-j REJECT")
	tries=$((tries + $(packets "$input" "-i $br .*-j REJECT")))
	if [ "$tries" -gt 0 ]; then
		warn "firewall: $tries new connections from $br were blocked; a healthy honeypot makes none (journalctl -k | grep honeypot-egress)"
	fi
done
limited=""
dropped=""
for pair in $AGENT_PORTS; do
	port=${pair#*:}
	if echo "$docker_user" | grep -q -e "--ctorigdstport $port .*--hashlimit-name honeypot-$port "; then
		limited="$limited $port"
		dropped="$dropped $port=$(packets "$docker_user" "--hashlimit-name honeypot-$port ")"
	else
		fail "firewall: no limit on new connections for port $port (systemctl restart honeypot-firewall)"
	fi
done
[ -n "$limited" ] && ok "firewall: new connections per IP limited on$limited; dropped so far:$dropped"

# --- Settings the agent actually runs with (from .env) ---
agent_env=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' honeypot-agent 2>/dev/null)
token=$(echo "$agent_env" | sed -n 's/^SHIPPER_TOKEN=//p')
public_ip=$(echo "$agent_env" | sed -n 's/^PUBLIC_IP=//p')
if [ -z "$token" ]; then
	fail "AGENT_TOKEN is empty in .env"
elif [ ${#token} -lt 20 ]; then
	warn "AGENT_TOKEN is short (${#token} characters); use a long random one"
else
	ok "AGENT_TOKEN is set"
fi
if [ -z "$public_ip" ]; then
	fail "PUBLIC_IP is empty in .env: SSH sessions would miss SSH_CONNECTION"
elif ! echo "$public_ip" | grep -Eqx '[0-9]{1,3}(\.[0-9]{1,3}){3}'; then
	fail "PUBLIC_IP=$public_ip is not an IPv4 address (the agent ignores it)"
elif ! ip -4 -o addr show | grep -qF " $public_ip/"; then
	warn "PUBLIC_IP=$public_ip is not on any network interface (right only if the provider translates it)"
else
	ok "PUBLIC_IP=$public_ip"
fi

# --- Events: does the agent see attacks, and do they reach the database? ---
# --tail counts the stderr lines too, so take more and keep the last event.
agent_last=$(docker logs --tail 200 honeypot-agent 2>/dev/null | sed -n 's/.*"timestamp":"\([^"]*\)".*/\1/p' | tail -n 1)
# Prints: seconds since the agent's last event, since the database's last event (-1 = none), database and journal bytes.
ages=$(docker exec threat-engine python -c '
import os, sqlite3, sys
from datetime import datetime, timezone
def age(ts):
    return int((datetime.now(timezone.utc) - datetime.fromisoformat(ts)).total_seconds()) if ts else -1
def size(path):
    return os.path.getsize(path) if os.path.exists(path) else 0
db = os.environ["DB_FILE"]
con = sqlite3.connect("file:" + db + "?mode=ro", uri=True)
last = con.execute("SELECT MAX(t) FROM (SELECT MAX(timestamp) AS t FROM events WHERE internal = 0"
                   " UNION ALL SELECT MAX(timestamp) FROM events WHERE internal = 1)").fetchone()[0]
print(age(sys.argv[1]), age(last), size(db) + size(db + "-wal"), size(os.environ["EVENTS_FILE"]))
' "$agent_last" 2>/dev/null)
if [ -z "$ages" ]; then
	fail "cannot read the threat-engine's database (docker logs threat-engine)"
else
	read -r agent_age db_age db_bytes journal_bytes <<EOF
$ages
EOF
	if [ "$db_age" -lt 0 ]; then
		warn "no events in the database yet"
	elif [ "$agent_age" -ge 0 ] && [ "$agent_age" -lt $((db_age - 300)) ]; then
		fail "the agent saw an event $((agent_age / 60)) min ago, the database's last is $((db_age / 60)) min old: events don't reach the threat-engine (docker logs honeypot-agent)"
	elif [ "$db_age" -gt $((QUIET_MINUTES * 60)) ]; then
		warn "no new event for $((db_age / 60)) minutes"
	else
		ok "last event: $((db_age / 60)) min ago"
	fi
fi

# --- What the agent logged in the last 24 hours (stderr only: stdout is the events) ---
messages=$(docker logs --since 24h honeypot-agent 2>&1 >/dev/null)
lost=$(echo "$messages" | grep -c -e 'did not reach the threat-engine' -e 'dropped, they are only in JSONL')
panics=$(echo "$messages" | grep -c 'panic in a session')
limits=$(echo "$messages" | grep -c 'too many connections')
if [ "$lost" -gt 0 ]; then
	warn "agent: $lost messages about events lost by the shipper in 24h (they are still in its JSONL log)"
fi
if [ "$panics" -gt 0 ]; then
	warn "agent: $panics sessions crashed in 24h, a bug to fix (docker logs honeypot-agent 2>&1 >/dev/null | grep -A 30 panic)"
fi
ok "agent: connection limits hit $limits times in 24h (logged at most once per 10 seconds per service)"

# --- Disk: the database and the journal only grow ---
root=$(docker info -f '{{.DockerRootDir}}' 2>/dev/null)
free_kb=$(df -Pk "${root:-/}" | awk 'NR == 2 { print $4 }')
data=""
[ -n "$ages" ] && data="database $((db_bytes / 1048576)) MB, journal $((journal_bytes / 1048576)) MB; "
if [ "$free_kb" -lt $((MIN_FREE_GB * 1048576)) ]; then
	fail "disk: ${data}only $((free_kb / 1024)) MB free for Docker (${root:-/}); under $MIN_FREE_GB GB the threat-engine saves no events"
elif [ "$free_kb" -lt $((LOW_FREE_GB * 1048576)) ]; then
	warn "disk: ${data}only $((free_kb / 1024)) MB free for Docker (${root:-/}); under $MIN_FREE_GB GB the threat-engine stops saving events"
else
	ok "disk: ${data}$((free_kb / 1048576)) GB free for Docker (${root:-/})"
fi

if [ "$failed" -gt 0 ]; then
	echo "check: $failed problems, $warned warnings"
	exit 1
fi
echo "check: no problems, $warned warnings"

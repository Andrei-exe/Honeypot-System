#!/bin/sh
# The honeypot's host firewall rules (IPv4), two kinds:
# 1. Egress: blocks NEW connections started by the exposed containers: agent (br-honeynet) and dashboard
#    (br-frontend). They still answer whoever connects to them, but can't reach the internet, other networks
#    or the host. A healthy honeypot never connects out, so every attempt is logged as "honeypot-egress:".
# 2. New connections per IP: past SYN_RATE on one public port, an IP's new connections are dropped silently,
#    so its kernel waits 1s, 2s, 4s... before retrying and the agent never even sees the flood.

# Usage (on the server, as root, after Docker starts; safe to rerun): sh firewall.sh [remove]
# The rules are gone after a reboot; the honeypot-firewall.service systemd unit puts them back.
# Changing a value: "remove" with the OLD script first, otherwise the old rules stay next to the new ones.
set -eu

BRIDGES="br-honeynet br-frontend"   # names fixed in docker-compose.yml (driver_opts)
LOG="-m limit --limit 6/min -j LOG --log-prefix honeypot-egress:"
PORTS="21 22 23 80 2323 7547"       # the agent's public ports on a server (README, "Deploying to a server")
SYN_RATE="20/sec"                   # above the agent's own limit (10 new connections per second per IP)
SYN_BURST=40
ACTION="${1:-add}"

# rule CHAIN RULE...: inserts the rule FIRST in the chain if it isn't there yet (-C = check),
# or removes it, on "remove".
rule() {
	chain=$1
	shift
	if [ "$ACTION" = remove ]; then
		while iptables -C "$chain" "$@" 2>/dev/null; do
			iptables -D "$chain" "$@"
		done
	else
		iptables -C "$chain" "$@" 2>/dev/null || iptables -I "$chain" "$@"
	fi
}

# DOCKER-USER = the chain Docker leaves for our own rules (Docker never changes it).
# It exists only while Docker runs with the iptables backend.
if ! iptables -n -L DOCKER-USER >/dev/null 2>&1; then
	echo "error: the DOCKER-USER chain does not exist (Docker is not running, or it uses nftables directly)" >&2
	exit 1
fi

for br in $BRIDGES; do
	# Traffic routed THROUGH the host (internet / other networks). "! -o $br" allows traffic within
	# the same network (e.g. loadgen -> agent). Only state NEW: replies to clients are ESTABLISHED.
	# -I inserts at the top -> REJECT first, then LOG above it (LOG doesn't stop the packet).
	rule DOCKER-USER -i "$br" ! -o "$br" -m conntrack --ctstate NEW -j REJECT
	# shellcheck disable=SC2086 # $LOG must be split into words
	rule DOCKER-USER -i "$br" ! -o "$br" -m conntrack --ctstate NEW $LOG

	# Traffic to the host itself (e.g. the server's real SSH).
	rule INPUT -i "$br" -m conntrack --ctstate NEW -j REJECT
	# shellcheck disable=SC2086
	rule INPUT -i "$br" -m conntrack --ctstate NEW $LOG
done

for port in $PORTS; do
	# After Docker's DNAT the port is the container's (2222); the public one (22) comes from conntrack.
	# One table of IPs per port: /proc/net/ipt_hashlimit/honeypot-PORT. DROP, not REJECT: no answer at all,
	# not even an ICMP per packet. No LOG rule: a second hashlimit rule would count every packet twice.
	rule DOCKER-USER -o br-honeynet -p tcp --syn -m conntrack --ctstate NEW --ctorigdstport "$port" \
		-m hashlimit --hashlimit-above "$SYN_RATE" --hashlimit-burst "$SYN_BURST" \
		--hashlimit-mode srcip --hashlimit-name "honeypot-$port" -j DROP
done

if [ "$ACTION" = remove ]; then
	echo "firewall: rules removed"
else
	echo "firewall: rules active for $BRIDGES; at most $SYN_RATE new connections per IP on $PORTS"
fi

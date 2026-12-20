#!/bin/sh
# Updates the honeypot on the server: new code from git, the images rebuilt from scratch (with the latest
# Go, Python and base image patches), the containers recreated, the firewall reinstalled if it changed,
# then check.sh. Never touches the volumes (SSH host key, database), .env or the reputation lists.
# Usage (on the server, as root, from anywhere): sh deploy/update.sh
set -eu

# Everything sits in { }: sh reads all of it before running it, so the "git pull" below can change
# this very file without breaking the run in progress.
{
	cd "$(dirname "$0")/.." || exit 2   # the repository: docker compose reads .env from here

	BUILT="honeypot-agent threat-engine dashboard"   # the services built from this repository

	if [ "$(id -u)" -ne 0 ]; then
		echo "error: run it as root: sudo sh deploy/update.sh" >&2
		exit 2
	fi

	# Git runs as the repository's owner: as root it would refuse the repository ("dubious ownership")
	# or leave files owned by root in it.
	owner=$(stat -c %U .)
	git_as_owner() {
		su "$owner" -s /bin/sh -c "git $*"
	}

	# --- 1. The new code ---
	before=${UPDATE_FROM:-$(git_as_owner rev-parse HEAD)}
	if ! git_as_owner pull --ff-only; then
		echo "error: git pull failed (changes made on the server?); nothing else was done" >&2
		exit 1
	fi
	after=$(git_as_owner rev-parse HEAD)
	if [ "$before" = "$after" ]; then
		echo "update: no new commits; rebuilding anyway, for the security patches"
	else
		echo "update: new commits:"
		git_as_owner log --oneline "$before..$after"
		# A new update.sh runs at once, before the build (UPDATE_FROM: it still lists the same commits).
		if [ -z "${UPDATE_FROM:-}" ] && ! git_as_owner diff --quiet "$before" "$after" -- deploy/update.sh; then
			echo "update: update.sh itself changed, running the new version"
			UPDATE_FROM=$before exec sh deploy/update.sh
		fi
	fi

	# --- 2. The images, from scratch ---
	# Without the cache every image must come out new; the same image means the build did not
	# take the code (it happened once, with no error) -> stop before touching the containers.
	ids() {
		for s in $BUILT; do
			echo "$s=$(docker image inspect -f '{{.Id}}' "honeypot-system-$s" 2>/dev/null || true)"
		done
	}
	old_ids=$(ids)
	if ! docker compose build --pull --no-cache; then
		echo "error: the build failed; the honeypot still runs the previous version" >&2
		exit 1
	fi
	new_ids=$(ids)
	for s in $BUILT; do
		new=$(echo "$new_ids" | grep "^$s=")
		if [ "$new" = "$s=" ] || [ "$new" = "$(echo "$old_ids" | grep "^$s=")" ]; then
			echo "error: $s: the build did not produce a new image; the containers were left as they are" >&2
			exit 1
		fi
	done

	# --- 3. The containers (the attackers' sessions are cut for a few seconds) ---
	docker compose up -d

	# --- 4. The firewall, if the installed copy differs from the repository ---
	if [ ! -f /usr/local/sbin/honeypot-firewall ]; then
		echo "update: the firewall is not installed yet (README, Deploying to a server, step 5)"
	elif ! cmp -s deploy/firewall.sh /usr/local/sbin/honeypot-firewall ||
		! cmp -s deploy/honeypot-firewall.service /etc/systemd/system/honeypot-firewall.service; then
		echo "update: the firewall changed, reinstalling it"
		systemctl stop honeypot-firewall   # the OLD script removes the OLD rules
		install -m 755 deploy/firewall.sh /usr/local/sbin/honeypot-firewall
		cp deploy/honeypot-firewall.service /etc/systemd/system/
		systemctl daemon-reload
		systemctl start honeypot-firewall
	fi

	# --- 5. Prometheus reads its config only at start: restart it if the file changed ---
	if [ "$(docker inspect -f '{{.State.Status}}' prometheus 2>/dev/null || true)" = running ] &&
		! docker exec prometheus cat /etc/prometheus/prometheus.yml | cmp -s - prometheus/prometheus.yml; then
		echo "update: prometheus.yml changed, restarting Prometheus"
		docker compose restart prometheus
	fi

	# --- 6. New settings, and the old images ---
	if [ "$before" != "$after" ] && ! git_as_owner diff --quiet "$before" "$after" -- .env.example; then
		echo "update: .env.example changed; check whether .env needs something new:"
		git_as_owner diff "$before" "$after" -- .env.example
	fi
	# The previous images (untagged ones only; never volumes), then the build cache, never used again.
	docker image prune -f | tail -n 1
	docker builder prune -af | tail -n 1

	# --- 7. Check everything (exit code 1 if something is wrong) ---
	echo "update: done; waiting 15 seconds, then checking"
	sleep 15
	exec sh deploy/check.sh
}

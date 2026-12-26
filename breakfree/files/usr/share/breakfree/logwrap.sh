#!/bin/sh
# logwrap.sh <logfile> <max_kb> <tag> <remote_host> <remote_port> <remote_proto> -- <cmd...>
# Runs a process with bounded on-device log storage (prevents tmpfs OOM),
# non-blocking remote syslog forwarding, and clean SIGTERM forwarding for procd.
#
# shellcheck shell=sh

LOG_FILE="$1"
MAX_KB="${2:-256}"
TAG="${3:-breakfree-core}"
RHOST="${4:-}"
RPORT="${5:-514}"
RPROTO="${6:-udp}"
shift 6
[ "${1:-}" = "--" ] && shift

# Explicit env vars prevent inbound servers from triggering core/bridge crash hooks.
IS_CORE=0
IS_BRIDGE=0
[ "${BREAKFREE_IS_CORE:-0}" = "1" ] && IS_CORE=1
[ "${BREAKFREE_IS_BRIDGE:-0}" = "1" ] && IS_BRIDGE=1

is_strict_mode() {
	# The mode this core was started with: UCI may already hold a rejected config
	case "${BREAKFREE_STRICT_WATCH:-}" in 1) return 0 ;; 0) return 1 ;; esac
	[ "$(uci -q get breakfree.killswitch.enabled 2>/dev/null || echo 1)" = "1" ] &&
	[ "$(uci -q get breakfree.killswitch.mode 2>/dev/null || echo per_service)" = "strict" ]
}

# What this process is started with. generate.uc and the init script compare it with the accepted config.
note_running() {
	local cfg="" a
	for a in "$@"; do cfg="$a"; done
	case "$cfg" in
		/var/run/breakfree/servers/*.json) sha256sum "$cfg" | cut -d' ' -f1 > "${cfg%.json}.running" ;;
		/var/run/breakfree/awg/*.json) (umask 077 && cat "$cfg" > "${cfg%.json}.running") ;;
		/var/run/breakfree/bridge.json) sha256sum "$cfg" | cut -d' ' -f1 > /var/run/breakfree/bridge.running.sha256 ;;
	esac
	[ "$IS_CORE" -eq 1 ] || return 0
	printf '%s\n' "${BREAKFREE_LAUNCH_SIG:-}" > /var/run/breakfree/core.launch
	printf '%s\n' "${BREAKFREE_STRICT_WATCH:-0}" > /var/run/breakfree/core.running.strict
}
note_running "$@" 2>/dev/null

# Fast path: zero wrapper overhead for non-core/non-bridge daemons when logging & remote syslog are off.
if [ "$MAX_KB" -le 0 ] && [ -z "$RHOST" ] && [ "$IS_CORE" -ne 1 ] && [ "$IS_BRIDGE" -ne 1 ]; then
	exec "$@" >/dev/null 2>&1
fi

MAX_BYTES=$((MAX_KB * 1024))
[ "$MAX_BYTES" -lt 16384 ] && MAX_BYTES=16384

child=""
reader=""
watcher=""
stopping=0
FIFO="/var/run/breakfree/.log.$$.fifo"
ERR_TMP="/var/run/breakfree/.err.$$.tmp"
CORE_DOWN="/var/run/breakfree/core-down"
TPROXY="/usr/share/breakfree/tproxy.sh"
TPROXY_PENDING="/var/run/breakfree/tproxy-pending"

cleanup() {
	stopping=1
	[ -n "$watcher" ] && kill -TERM "$watcher" 2>/dev/null || true
	if [ -n "$child" ]; then
		kill -TERM "$child" 2>/dev/null || true
		# procd kills this wrapper after 5 s; a child that ignores TERM must not outlive it
		# (ends on its own when the child is gone: the TERM below can get lost right after the fork)
		(
			for _ in 1 2 3; do sleep 1; kill -0 "$child" 2>/dev/null || exit 0; done
			kill -KILL "$child" 2>/dev/null
		) &
		term_killer=$!
	fi
	[ -n "$reader" ] && kill -TERM "$reader" 2>/dev/null || true
	if [ -n "$child" ]; then
		wait "$child" 2>/dev/null || true
		kill -TERM "$term_killer" 2>/dev/null || true
	fi
	[ -n "$reader" ] && wait "$reader" 2>/dev/null || true
	rm -f "$FIFO" "$ERR_TMP"
}
trap 'cleanup; exit 0' TERM INT HUP

# Kill a core left without its wrapper (wrapper was killed by procd or OOM): it would keep the ports
# and go on routing by the old config.
reap_orphans() {
	local cfg="" a f pid
	for a in "$@"; do cfg="$a"; done
	case "$cfg" in /var/run/breakfree/*.json) ;; *) return 0 ;; esac
	for f in $(grep -lF "$cfg" /proc/[0-9]*/cmdline 2>/dev/null); do
		pid=${f#/proc/}; pid=${pid%/cmdline}
		grep -qF logwrap.sh "$f" 2>/dev/null && continue
		[ "$(awk '/^PPid:/{print $2}' "/proc/$pid/status" 2>/dev/null)" = "1" ] || continue
		logger -t breakfree -p daemon.warning "killing orphaned proxy process $pid"
		kill -KILL "$pid" 2>/dev/null || true
	done
}

start_core_watcher() {
	[ "$IS_CORE" -eq 1 ] || return 0
	local tport hex_p deadline
	# From the accepted config: UCI may hold a rejected one
	tport="${BREAKFREE_TPROXY_PORT:-12345}"
	hex_p=$(printf '%04X' "$tport" 2>/dev/null || echo 3039)
	deadline=$(( $(date +%s) + 60 ))
	(
		listening=0
		while [ "$(date +%s)" -le "$deadline" ]; do
			if grep -q ":${hex_p} .* 0A " /proc/net/tcp /proc/net/tcp6 2>/dev/null; then
				listening=1
				if is_strict_mode; then
					if nft list chain inet breakfree_guard strict 2>/dev/null | grep -q 'breakfree: strict killswitch'; then
						flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --guard-only --no-signal >/dev/null 2>&1 || true
						# Nobody else opens the gate, so check that it is open now and try again if not
						ucode -e 'sleep(200)' 2>/dev/null || sleep 1
						continue
					fi
				elif [ -f "$CORE_DOWN" ]; then
					# The core is back after a crash: capture traffic again
					"$TPROXY" load >/dev/null 2>&1 || { ucode -e 'sleep(200)' 2>/dev/null || sleep 1; continue; }
				fi
				exit 0
			fi
			# BusyBox sleep on OpenWrt has no fractions
			ucode -e 'sleep(50)' 2>/dev/null || sleep 1
		done
		if [ "$listening" = 1 ]; then
			logger -t breakfree -p daemon.err "the proxy core works, but its transparent proxy table or the strict gate is not in place"
			exit 0
		fi
		# Alive but not listening: handle it as a crash
		logger -t breakfree -p daemon.err "proxy core does not listen after 60 s; restarting it"
		kill -KILL "$child" 2>/dev/null || true
	) &
	watcher=$!
}

record_crash() {
	local rc="$1" err_src="$2" role last_line
	[ "$stopping" -eq 0 ] || return 0
	[ "$IS_CORE" -ne 1 ] || [ ! -f "$TPROXY_PENDING" ] || return 0
	if [ "$IS_CORE" -eq 1 ]; then
		role="core"
	elif [ "$IS_BRIDGE" -eq 1 ]; then
		role="bridge"
	else
		return 0
	fi
	last_line=""
	if [ -n "$err_src" ] && [ -s "$err_src" ]; then
		last_line=$(tail -n 3 "$err_src" 2>/dev/null | tr '\r\n' ' ' | cut -c1-200)
	fi
	(
		umask 077
		mkdir -p /var/run/breakfree/rollback 2>/dev/null || true
		chmod 700 /var/run/breakfree/rollback 2>/dev/null || true
		printf '%s %s %s %s\n' "$(date +%s)" "$role" "$rc" "$last_line" >> /var/run/breakfree/rollback/crash.log
		chmod 600 /var/run/breakfree/rollback/crash.log 2>/dev/null || true
	) 2>/dev/null || true
}

engage_strict_on_crash() {
	[ "$stopping" -eq 0 ] && [ "$IS_CORE" -eq 1 ] || return 0
	if is_strict_mode; then
		nft -f /var/run/breakfree/strict-drop.nft 2>/dev/null || true
		"$TPROXY" close-gate >/dev/null 2>&1
		logger -t breakfree -p daemon.err "proxy core exited unexpectedly in strict mode; engaging full fw4 WAN drop"
		flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --guard-only --no-signal --strict-engaged >/dev/null 2>&1 || true
	elif [ -f "$TPROXY_PENDING" ]; then
		: # a new config waits for this core to go: the old table keeps dropping until the next one starts
	else
		# Per-service mode: without a core, unprotected traffic goes direct and LAN DNS falls back to
		# dnsmasq + the dnscrypt-proxy blocklist. The fw4 guard keeps blocking protected destinations.
		logger -t breakfree -p daemon.warning "proxy core exited unexpectedly; capture is off until it listens again"
		"$TPROXY" crashed
	fi
}

reap_orphans "$@"
# The old core has exited: its table can go now. The new table drops until this core listens.
# Without that table the core must not run: it would get traffic steered by the rules of another config.
refresh_status() { # shows or clears the error about a refused table
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --guard-only --no-signal "$@" >/dev/null 2>&1
}
if [ "$IS_CORE" -eq 1 ]; then
	refused=0; [ ! -f /var/run/breakfree/table-refused ] || refused=1
	for _ in 1 2 3 4 5 fail; do
		"$TPROXY" started >/dev/null 2>&1 && break
		if [ "$_" = fail ]; then
			logger -t breakfree -p daemon.err "proxy core not started: its transparent proxy table is not loaded; trying again"
			[ "$refused" = 1 ] || refresh_status --strict-engaged
			exit 1
		fi
		ucode -e 'sleep(200)' 2>/dev/null || sleep 1
	done
	[ "$refused" = 0 ] || (sleep 3; refresh_status) &
fi

if [ "$MAX_KB" -le 0 ] && [ -z "$RHOST" ]; then
	# With log_level=none, cores emit 0 bytes during normal operation; capturing both stdout and
	# stderr preserves fatal Xray/sing-box startup errors (Xray logs startup errors to stdout).
	(umask 077 && : > "$ERR_TMP")
	"$@" >"$ERR_TMP" 2>&1 &
	child=$!
	start_core_watcher
	wait "$child" 2>/dev/null
	rc=$?
	engage_strict_on_crash
	[ -n "$watcher" ] && kill -TERM "$watcher" 2>/dev/null || true
	if [ "$stopping" -eq 0 ] && [ "$rc" -ne 0 ] && [ -s "$ERR_TMP" ]; then
		tail -c 2048 "$ERR_TMP" | logger -t "$TAG" -p daemon.err 2>/dev/null || true
	fi
	record_crash "$rc" "$ERR_TMP"
	rm -f "$ERR_TMP"
	exit "$rc"
fi

mkdir -p "$(dirname "$LOG_FILE")"
: > "$LOG_FILE"
chmod 600 "$LOG_FILE"

rm -f "$FIFO"
mkfifo -m 600 "$FIFO" || exec "$@" >/dev/null 2>&1

"$@" >"$FIFO" 2>&1 &
child=$!
start_core_watcher

if [ -n "$RHOST" ]; then
	# Persistent UDP/TCP socket with 5s reconnect backoff so an unreachable TCP syslog server
	# NEVER stalls the FIFO or blocks the proxy core's stdout/stderr.
	ucode -e '
		let fs = require("fs");
		let sock = null;
		let load_sock = () => { try { sock = require("socket"); } catch (e) { sock = null; } };
		load_sock();
		let logf = ARGV[0], max_b = +ARGV[1], tag = ARGV[2], host = ARGV[3], port = +ARGV[4], proto = ARGV[5];
		if (!sock)
			system(["logger", "-t", "breakfree", "-p", "daemon.warning", "remote syslog forwarding skipped: install optional package ucode-mod-socket"]);
		let conn = null;
		let next_retry = 0;
		let ensure_conn = () => {
			if (conn) return conn;
			let now = time();
			if (now < next_retry) return null;
			if (!sock) { // the package may be installed while this runs
				load_sock();
				if (!sock) { next_retry = now + 10; return null; }
			}
			try {
				let stype = (proto == "tcp") ? sock.SOCK_STREAM : sock.SOCK_DGRAM;
				conn = sock.connect(host, port, { socktype: stype }, 500);
			} catch (e) {
				conn = null;
			}
			if (!conn) next_retry = now + 5;
			return conn;
		};
		let count = 0;
		let line;
		while ((line = fs.stdin.read("line")) != null) {
			let f = fs.open(logf, "a", 0o600);
			if (f) { f.write(line); f.close(); }
			count++;
			if ((count % 64) == 0) {
				let st = fs.stat(logf);
				if (st && st.size > max_b) {
					let raw = fs.readfile(logf) || "";
					let keep = substr(raw, length(raw) - int(max_b / 2));
					let r = fs.open(logf + ".rot", "w", 0o600);
					if (r) { r.write(keep); r.close(); fs.rename(logf + ".rot", logf); }
				}
			}
			let c = ensure_conn();
			if (c) {
				let msg = `<30>${tag}: ${trim(line)}\n`;
				try {
					let sent = c.send(msg);
					if (sent == null || sent <= 0) {
						try { c.close(); } catch (e) {}
						conn = null;
						next_retry = time() + 5;
					}
				}
				catch (e) {
					try { c.close(); } catch (e2) {}
					conn = null;
					next_retry = time() + 5;
				}
			}
		}
		if (conn) try { conn.close(); } catch (e) {}
	' -- "$LOG_FILE" "$MAX_BYTES" "$TAG" "$RHOST" "$RPORT" "$RPROTO" < "$FIFO" &
	reader=$!
else
	(
		count=0
		while IFS= read -r line; do
			printf '%s\n' "$line" >> "$LOG_FILE"
			count=$((count + 1))
			if [ $((count % 64)) -eq 0 ]; then
				sz=$(wc -c < "$LOG_FILE" 2>/dev/null || echo 0)
				if [ "$sz" -gt "$MAX_BYTES" ]; then
					(umask 077 && tail -c $((MAX_BYTES / 2)) "$LOG_FILE" > "${LOG_FILE}.rot" 2>/dev/null) &&
						chmod 600 "${LOG_FILE}.rot" 2>/dev/null &&
						mv -f "${LOG_FILE}.rot" "$LOG_FILE"
				fi
			fi
		done
	) < "$FIFO" &
	reader=$!
fi

wait "$child" 2>/dev/null
rc=$?
[ -n "$watcher" ] && kill -TERM "$watcher" 2>/dev/null || true
# Engage strict WAN drop IMMEDIATELY on crash before touching the log reader
engage_strict_on_crash
record_crash "$rc" "$LOG_FILE"
if [ -n "$reader" ]; then
	# Child has already closed FIFO write end; allow brief drain then terminate if still stuck
	(sleep 1; kill -TERM "$reader" 2>/dev/null || true) &
	killer=$!
	wait "$reader" 2>/dev/null || true
	kill -TERM "$killer" 2>/dev/null || true
fi
rm -f "$FIFO" "$ERR_TMP"
exit "$rc"

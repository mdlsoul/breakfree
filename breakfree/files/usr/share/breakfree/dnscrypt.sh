#!/bin/sh
# dnscrypt.sh attach|detach|sync - manage breakfree keys in dnscrypt-proxy.toml.
#
# shellcheck shell=sh
# shellcheck disable=SC3043

LIB="${BREAKFREE_LIB:-/usr/share/breakfree}"
DIR="${BREAKFREE_DIR:-/etc/breakfree}"
TOML="${BREAKFREE_TOML:-/etc/dnscrypt-proxy2/dnscrypt-proxy.toml}"
LOCK="${BREAKFREE_LOCK:-/var/lock/breakfree.lock}"
DNSCRYPT_INIT="${BREAKFREE_DNSCRYPT_INIT:-/etc/init.d/dnscrypt-proxy}"
BACKUP="$DIR/dnscrypt-proxy.toml.pre-breakfree"
BLOCKED="$DIR/blocked-names.txt"
ALLOWED="$DIR/allowed-names.txt"
NEW="$TOML.breakfree-new"

say() {
	echo "breakfree: $1" >&2
	logger -t breakfree -p "daemon.${2:-notice}" "$1" 2>/dev/null || true
}

log_flag() {
	local v
	v=$(uci -q get breakfree.main.log_blocked_dns 2>/dev/null || echo 0)
	[ "$v" = "1" ] && echo 1 || echo 0
}

toml() {
	local cmd="$1" file="$2"
	shift 2
	ucode "$LIB/toml.uc" "$cmd" "$file" --blocked "$BLOCKED" --allowed "$ALLOWED" --log "$(log_flag)" "$@"
}

reload_dnscrypt() {
	[ -x "$DNSCRYPT_INIT" ] || return 0
	pidof dnscrypt-proxy >/dev/null 2>&1 || return 0
	"$DNSCRYPT_INIT" reload
}

ensure_lists() {
	mkdir -p "$DIR" || return 1
	[ -f "$BLOCKED" ] || : > "$BLOCKED"
	[ -f "$ALLOWED" ] || : > "$ALLOWED"
}

edit_copy() {
	local rc
	rm -f "$NEW"
	cp -p "$TOML" "$NEW" || { rm -f "$NEW"; return 1; }

	toml "$1" "$NEW"
	rc=$?
	if [ "$rc" -eq 4 ]; then
		say "$TOML has foreign [blocked_names] log settings; blocked DNS log stays off" warning
		rc=0
	fi
	if [ "$rc" -ne 0 ]; then
		rm -f "$NEW"
		[ "$rc" -eq 2 ] && return 2
		return 1
	fi
	if cmp -s "$NEW" "$TOML"; then
		rm -f "$NEW"
		return 3
	fi
	if command -v dnscrypt-proxy >/dev/null 2>&1 &&
		! dnscrypt-proxy -check -config "$NEW" >/dev/null 2>&1; then
		rm -f "$NEW"
		say "dnscrypt-proxy -check failed; $TOML untouched" err
		return 1
	fi
	return 0
}

install_copy() {
	mv -f "$NEW" "$TOML" && return 0
	rm -f "$NEW"
	say "cannot replace $TOML" err
	return 1
}

attach() {
	local rc
	if [ ! -f "$TOML" ]; then
		say "$TOML not found; install dnscrypt-proxy2 first" err
		return 1
	fi

	toml check "$TOML" --quiet
	rc=$?
	[ "$rc" -eq 0 ] && { ensure_lists; return 0; }
	if [ "$rc" -eq 2 ]; then
		toml set "$TOML"
		say "$TOML already uses foreign blocked/allowed keys; breakfree left it untouched" err
		return 1
	fi

	mkdir -p "$DIR" || return 1
	[ -f "$BACKUP" ] || cp -p "$TOML" "$BACKUP"
	ensure_lists || return 1
	mkdir -p "$(dirname "$LOCK")"
	flock "$LOCK" ucode "$LIB/generate.uc" --guard-only --no-signal >/dev/null 2>&1 || true

	edit_copy set
	rc=$?
	case "$rc" in
		0) install_copy || return 1 ;;
		2) return 1 ;;
		3) return 0 ;;
		*) return 1 ;;
	esac

	say "attached to $TOML"
	reload_dnscrypt
	killall -HUP dnsmasq >/dev/null 2>&1 || true
	return 0
}

toml_sig() {
	sha256sum "$TOML" 2>/dev/null | awk '{print $1}'
}

sync_log() {
	local rc want state_file="/var/run/breakfree/dnscrypt-log.state"
	[ -f "$TOML" ] || return 0
	want="$(log_flag):$(toml_sig)"
	if [ -f "$state_file" ] && [ "$(cat "$state_file" 2>/dev/null)" = "$want" ]; then
		return 0
	fi
	toml check "$TOML" --quiet || return 0
	edit_copy set
	rc=$?
	case "$rc" in
		0) install_copy || return 1 ;;
		3)
			mkdir -p /var/run/breakfree
			printf '%s\n' "$want" > "$state_file" 2>/dev/null || true
			return 0
			;;
		*) return 1 ;;
	esac
	reload_dnscrypt
	mkdir -p /var/run/breakfree
	want="$(log_flag):$(toml_sig)"
	printf '%s\n' "$want" > "$state_file" 2>/dev/null || true
	return 0
}

still_named() {
	grep -v '^[[:space:]]*#' "$TOML" | grep -qF -e "$BLOCKED" -e "$ALLOWED"
}

detach() {
	local rc
	if [ -f "$TOML" ]; then
		edit_copy unset
		rc=$?
		case "$rc" in
			0)
				install_copy || { say "lists kept" err; return 1; }
				say "detached from $TOML"
				reload_dnscrypt
				;;
			3) ;;
			*)
				say "cannot detach from $TOML; lists kept" err
				return 1
				;;
		esac
		if still_named; then
			say "$TOML still references breakfree lists; lists kept" err
			return 1
		fi
	fi
	rm -f "$BLOCKED" "$ALLOWED" "$BACKUP"
	return 0
}

case "${1:-}" in
	attach) attach ;;
	detach) detach ;;
	sync) sync_log ;;
	*) echo "usage: $0 attach|detach|sync" >&2; exit 2 ;;
esac

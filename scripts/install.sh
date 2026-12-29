#!/bin/sh
# install.sh - install or upgrade breakfree and luci-app-breakfree on OpenWrt (apk or opkg).
#
# Usage:
#   wget -qO- https://mdlsoul.github.io/breakfree/install.sh | sh -s -- [--core xray|sing-box|both|none] [--with-nfqws2] [--with-awg] [--lang <code>] [--setup-dns] [--preset ru]
#   wget -qO- https://mdlsoul.github.io/breakfree/install.sh | sh -s -- --uninstall [--purge]
#   sh install.sh [--feed https://mdlsoul.github.io/breakfree] [--dir /tmp/breakfree-pkgs]
#                 [--no-luci] [--lang <code>|none] [--core xray|sing-box|both|none] [--with-nfqws2] [--with-awg] [--no-dnscrypt] [--setup-dns] [--preset ru|none] [--force]
#   BREAKFREE_RELEASE_BASE=https://... sh install.sh

# shellcheck shell=sh

set -eu

DEFAULT_FEED_URL="https://mdlsoul.github.io/breakfree"
LOCAL_DIR=""
FEED_URL=""
FEED_EXPLICIT=0
WITH_LUCI=1
LANG_CODE=""
WITH_NFQWS2=0
WITH_AWG=0
CORE_PKG="none"
PRESET="none"
NO_DNSCRYPT=0
SETUP_DNS=0
UNINSTALL=0
PURGE=0
FORCE=0
RELEASE_BASE="${BREAKFREE_RELEASE_BASE:-}"

say() { echo "breakfree-install: $1"; }
die() { echo "breakfree-install: ERROR: $1" >&2; exit 1; }

# Requested components that failed: finish the rest, then exit non-zero.
MISSING=""
missing() { MISSING="$MISSING $1"; say "warning: $1 install failed"; }
finish() {
	[ -z "$MISSING" ] || die "$1 finished, but these requested components were not installed:$MISSING (check free space and network, then re-run the same command)"
	say "$1 complete; check status with: /etc/init.d/breakfree status"
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--dir) LOCAL_DIR="$2"; shift ;;
		--feed) FEED_URL="${2%/}"; FEED_EXPLICIT=1; shift ;;
		--no-luci) WITH_LUCI=0 ;;
		--lang) LANG_CODE="$2"; shift ;;
		--with-nfqws2) WITH_NFQWS2=1 ;;
		--with-awg) WITH_AWG=1 ;;
		--core) CORE_PKG="$2"; shift ;;
		--preset) PRESET="$2"; shift ;;
		--no-dnscrypt) NO_DNSCRYPT=1 ;;
		--setup-dns) SETUP_DNS=1 ;;
		--uninstall) UNINSTALL=1 ;;
		--purge) PURGE=1 ;;
		--force) FORCE=1 ;;
		-h|--help)
			sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'
			exit 0
			;;
		*) die "unknown option: $1" ;;
	esac
	shift
done

if [ "$PURGE" -eq 1 ] && [ "$UNINSTALL" -eq 0 ]; then
	die "--purge can only be used together with --uninstall"
fi

PKG_MGR=""
PKG_EXT=""
if command -v apk >/dev/null 2>&1; then
	PKG_MGR="apk"
	PKG_EXT="apk"
elif command -v opkg >/dev/null 2>&1; then
	PKG_MGR="opkg"
	PKG_EXT="ipk"
else
	die "OpenWrt with apk (25.12+) or opkg (23.05/24.10) is required"
fi

case "$CORE_PKG" in
	xray|sing-box|both|none) ;;
	*) die "invalid --core value: $CORE_PKG (expected xray, sing-box, both, or none)" ;;
esac

case "$PRESET" in
	none|ru) ;;
	*) die "invalid --preset value: $PRESET (expected ru or none)" ;;
esac

if [ -n "$LANG_CODE" ]; then
	case "$LANG_CODE" in
		none) ;;
		*[!a-zA-Z0-9_-]*) die "invalid --lang value: $LANG_CODE" ;;
	esac
fi

if [ -z "$LOCAL_DIR" ] && [ -z "$FEED_URL" ] && [ -z "$RELEASE_BASE" ]; then
	FEED_URL="$DEFAULT_FEED_URL"
fi

PKG_UPDATED=0
ensure_pkg_update() {
	[ "$PKG_UPDATED" -eq 1 ] && return 0
	PKG_UPDATED=1
	if [ "$PKG_MGR" = "apk" ]; then
		apk update >/dev/null 2>&1 || true
	else
		opkg update >/dev/null 2>&1 || true
	fi
}

pkg_is_installed() {
	if [ "$PKG_MGR" = "apk" ]; then
		apk list -I "$1" 2>/dev/null | grep -q installed
	else
		opkg status "$1" 2>/dev/null | grep -q '^Status:.* installed$'
	fi
}

pkg_remove() {
	if [ "$PKG_MGR" = "apk" ]; then
		apk del "$@"
	else
		opkg remove "$@"
	fi
}

list_installed_i18n() {
	if [ "$PKG_MGR" = "apk" ]; then
		apk info 2>/dev/null | grep '^luci-i18n-breakfree-' || true
	else
		opkg list-installed 2>/dev/null | awk '$1 ~ /^luci-i18n-breakfree-/ { print $1 }' || true
	fi
}

do_uninstall() {
	# 1. Restore dnsmasq BEFORE removing packages if breakfree configured Encrypted DNS
	if [ -f /etc/breakfree/dns-pre-setup.json ]; then
		if [ -f /usr/share/breakfree/dns.uc ] && command -v ucode >/dev/null 2>&1; then
			say "restoring pre-breakfree DNS configuration..."
			if ! ucode /usr/share/breakfree/dns.uc rollback; then
				if [ "$FORCE" -eq 0 ]; then
					die "DNS rollback failed; aborting uninstall to protect router DNS and preserve /etc/breakfree/dns-pre-setup.json (fix DNS or re-run with --force)"
				fi
				say "warning: DNS rollback failed (--force set; continuing)"
			fi
		elif [ -x /etc/uci-defaults/99-breakfree-dns ]; then
			say "running DNS rescue script..."
			if ! sh /etc/uci-defaults/99-breakfree-dns; then
				if [ "$FORCE" -eq 0 ]; then
					die "DNS rescue script failed; aborting uninstall to preserve /etc/breakfree/dns-pre-setup.json (pass --force to override)"
				fi
			fi
		elif [ "$FORCE" -eq 0 ]; then
			die "found /etc/breakfree/dns-pre-setup.json but neither dns.uc nor 99-breakfree-dns is available; check /etc/config/dhcp or re-run with --force"
		fi
	fi

	# 2. Remove installed breakfree packages (triggers prerm: stops services, clears nft/fw4/cron, detaches dnscrypt)
	rm_pkgs=""
	for p in $(list_installed_i18n); do
		rm_pkgs="$rm_pkgs $p"
	done
	pkg_is_installed luci-app-breakfree && rm_pkgs="$rm_pkgs luci-app-breakfree"
	pkg_is_installed breakfree && rm_pkgs="$rm_pkgs breakfree"

	if [ -n "$rm_pkgs" ]; then
		say "removing packages:$rm_pkgs"
		# shellcheck disable=SC2086
		pkg_remove $rm_pkgs
	else
		say "no breakfree packages installed; running residual cleanup"
		for svc in breakfree breakfree-zapret breakfree-guard; do
			[ -x "/etc/init.d/$svc" ] && "/etc/init.d/$svc" stop 2>/dev/null || true
			[ -x "/etc/init.d/$svc" ] && "/etc/init.d/$svc" disable 2>/dev/null || true
		done
	fi

	# 3. Remove breakfree package feed and signing key
	if [ "$PKG_MGR" = "apk" ]; then
		rm -f /etc/apk/repositories.d/breakfree.list /etc/apk/keys/breakfree.pem
	else
		feeds_file="/etc/opkg/customfeeds.conf"
		if [ -f "$feeds_file" ] && grep -q '^src/gz breakfree ' "$feeds_file" 2>/dev/null; then
			tmp_feeds=$(mktemp /tmp/breakfree-feeds.XXXXXX)
			grep -v '^src/gz breakfree ' "$feeds_file" > "$tmp_feeds" || true
			mv -f "$tmp_feeds" "$feeds_file"
		fi
		if [ -f /etc/breakfree/feed-keyid ]; then
			kid=$(cat /etc/breakfree/feed-keyid 2>/dev/null || true)
			case "$kid" in
				*[!a-fA-F0-9]*|"") ;;
				*) rm -f "/etc/opkg/keys/$kid" ;;
			esac
		fi
	fi

	# 4. Clear LuCI caches and reload rpcd
	rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache /var/run/breakfree 2>/dev/null || true
	/etc/init.d/rpcd reload 2>/dev/null || true

	# 5. Optional purge of saved configs, caches, and backups
	if [ "$PURGE" -eq 1 ]; then
		rm -f /etc/config/breakfree /etc/config/breakfree.bak-* /etc/config/breakfree.pre-migrate-* /etc/config/breakfree.apk-new /etc/config/breakfree-opkg /etc/uci-defaults/99-breakfree-dns 2>/dev/null || true
		rm -rf /etc/breakfree 2>/dev/null || true
		say "purged /etc/config/breakfree and /etc/breakfree/"
	elif [ -f /etc/config/breakfree ] || [ -d /etc/breakfree ]; then
		say "preserved local breakfree config/data (re-run with --uninstall --purge to remove)"
	fi

	# 6. Show optional third-party packages left intact
	extras=""
	for ep in xray-core sing-box nfqws2 breakfree-awg dnscrypt-proxy2; do
		pkg_is_installed "$ep" && extras="$extras $ep"
	done
	if [ -n "$extras" ]; then
		if [ "$PKG_MGR" = "apk" ]; then
			say "optional packages were left installed:$extras (remove manually if unused: apk del$extras)"
		else
			say "optional packages were left installed:$extras (remove manually if unused: opkg remove$extras)"
		fi
	fi
	say "uninstall complete"
	exit 0
}

if [ "$UNINSTALL" -eq 1 ]; then
	do_uninstall
fi

pkg_install() {
	if [ "$PKG_MGR" = "apk" ]; then
		apk add -u "$@"
	else
		opkg install "$@"
	fi
}

pkg_install_local() {
	if [ "$PKG_MGR" = "apk" ]; then
		apk add --allow-untrusted "$@"
	else
		opkg install "$@"
	fi
}

make_isolated_opkg_conf() {
	_mode="$1"
	_out="$2"
	awk '!/^[[:space:]]*(#|$)/ && !/^[[:space:]]*src(\/gz)?[[:space:]]/' /etc/opkg.conf > "$_out" 2>/dev/null || : > "$_out"
	if [ "$_mode" = "openwrt" ] || [ "$_mode" = "breakfree_install" ]; then
		[ -s /etc/opkg/distfeeds.conf ] || [ "$_mode" = "breakfree_install" ] || return 1
		if [ -s /etc/opkg/distfeeds.conf ]; then
			awk '/^[[:space:]]*src(\/gz)?[[:space:]]+/ && $2 != "breakfree"' /etc/opkg/distfeeds.conf >> "$_out"
		fi
	fi
	if [ "$_mode" = "breakfree" ] || [ "$_mode" = "breakfree_install" ]; then
		[ -s /etc/opkg/customfeeds.conf ] || return 1
		grep -E '^[[:space:]]*src/gz[[:space:]]+breakfree[[:space:]]+' /etc/opkg/customfeeds.conf >> "$_out" || return 1
	fi
	grep -qE '^[[:space:]]*src(\/gz)?[[:space:]]+' "$_out"
}

pkg_install_official() {
	if [ "$PKG_MGR" = "apk" ]; then
		[ -s /etc/apk/repositories.d/distfeeds.list ] || return 1
		apk add --repositories-file /etc/apk/repositories.d/distfeeds.list "$@"
	else
		_td=$(mktemp -d /tmp/breakfree-opkg-off.XXXXXX)
		_cd="$_td/conf.d"
		mkdir -p "$_cd"
		_oc="$_td/opkg.conf"
		if ! make_isolated_opkg_conf openwrt "$_oc"; then
			rm -rf "$_td"
			return 1
		fi
		OPKG_CONF_DIR="$_cd" opkg -f "$_oc" install "$@"
		_rc=$?
		rm -rf "$_td"
		return "$_rc"
	fi
}

pkg_install_breakfree() {
	if [ "$PKG_MGR" = "apk" ]; then
		[ -s /etc/apk/repositories.d/breakfree.list ] || return 1
		_td=$(mktemp -d /tmp/breakfree-apk-dl.XXXXXX)
		if apk fetch --repositories-file /etc/apk/repositories.d/breakfree.list --output "$_td" "$@"; then
			apk add "$_td"/*.apk && apk add --no-network --repositories-file /etc/apk/repositories.d/breakfree.list "$@"
			_rc=$?
			rm -rf "$_td"
			return "$_rc"
		fi
		rm -rf "$_td"
		return 1
	else
		_td=$(mktemp -d /tmp/breakfree-opkg-bf.XXXXXX)
		_cd="$_td/conf.d"
		mkdir -p "$_cd"
		_ic="$_td/opkg-inst.conf"
		_bf_url=$(awk '/^[[:space:]]*src\/gz[[:space:]]+breakfree[[:space:]]+/ { print $3; exit }' /etc/opkg/customfeeds.conf 2>/dev/null || true)
		_bf_idx="/var/opkg-lists/breakfree"
		if [ -z "$_bf_url" ] || [ ! -s "$_bf_idx" ] || ! make_isolated_opkg_conf breakfree_install "$_ic"; then
			rm -rf "$_td"
			return 1
		fi
		_idx_txt="$_td/Packages"
		(zcat "$_bf_idx" > "$_idx_txt" 2>/dev/null || cat "$_bf_idx" > "$_idx_txt") || { rm -rf "$_td"; return 1; }
		_ipks=""
		for _pkg in "$@"; do
			_meta=$(awk -v p="$_pkg" '
				BEGIN { cur=""; fn=""; sh=""; best_fn=""; best_sh="" }
				/^Package:[[:space:]]*/ { cur=$2; fn=""; sh=""; next }
				/^Filename:[[:space:]]*/ { if (cur==p) fn=$2; next }
				/^SHA256sum:[[:space:]]*/ { if (cur==p) sh=$2; next }
				/^[[:space:]]*$/ { if (cur==p && fn!="" && sh!="") { best_fn=fn; best_sh=sh } cur=""; fn=""; sh="" }
				END { if (cur==p && fn!="" && sh!="") { best_fn=fn; best_sh=sh } if (best_fn!="" && best_sh!="") print best_fn " " best_sh }
			' "$_idx_txt")
			_fn=$(printf '%s' "$_meta" | awk '{print $1}')
			_sh=$(printf '%s' "$_meta" | awk '{print $2}')
			case "$_fn" in
				""|/*|*..*|*[[:space:]]*) rm -rf "$_td"; return 1 ;;
			esac
			case "$_sh" in
				"") rm -rf "$_td"; return 1 ;;
			esac
			_base=$(basename "$_fn")
			_dst="$_td/$_base"
			if ! fetch "${_bf_url%/}/$_fn" "$_dst"; then
				rm -rf "$_td"
				return 1
			fi
			_got=$(sha256sum "$_dst" | awk '{print $1}')
			if [ "$_got" != "$_sh" ]; then
				say "ERROR: checksum mismatch for $_pkg (expected $_sh, got $_got)" >&2
				rm -rf "$_td"
				return 1
			fi
			_ipks="$_ipks $_dst"
		done
		# shellcheck disable=SC2086
		OPKG_CONF_DIR="$_cd" opkg -f "$_ic" install --cache "$_td" $_ipks
		_rc=$?
		rm -rf "$_td"
		return "$_rc"
	fi
}

pkg_arch() {
	if [ "$PKG_MGR" = "apk" ]; then
		# apk on ARM64 prints a bare "aarch64"; the file has the OpenWrt name, e.g. aarch64_cortex-a53
		arch_name=$(sed -n '/^[a-z0-9]/{p;q;}' /etc/apk/arch 2>/dev/null || true)
		if [ -n "$arch_name" ]; then echo "$arch_name"; else apk --print-arch 2>/dev/null || true; fi
	else
		opkg print-architecture 2>/dev/null | awk '
			$1 == "arch" && $2 != "all" && $2 != "noarch" {
				p = $3 + 0
				if (p >= best_p) { best_p = p; best = $2 }
			}
			END { print best }
		'
	fi
}

# Preflight conflict check for passwall2 and running standalone zapret2
if [ "$FORCE" -eq 0 ]; then
	conflicts=""
	pkg_is_installed luci-app-passwall2 && conflicts="$conflicts luci-app-passwall2"
	if [ -n "$conflicts" ]; then
		say "conflicting packages detected:$conflicts"
		say "passwall2 conflicts with breakfree's nftables rules, marks, and policy routing."
		say "Safe migration: back up/prepare /etc/config/breakfree first, stop & remove$conflicts, then re-run (or pass --force)."
		exit 1
	fi
	if [ -x /etc/init.d/zapret2 ] && /etc/init.d/zapret2 enabled 2>/dev/null; then
		say "warning: standalone /etc/init.d/zapret2 is enabled. Keep the zapret2 package for nfqws2/fake bins, but run:"
		say "  /etc/init.d/zapret2 stop && /etc/init.d/zapret2 disable"
		say "before enabling Zapret2 in breakfree."
	fi
	if [ -x /etc/init.d/podkop ] && /etc/init.d/podkop enabled 2>/dev/null; then
		say "warning: podkop is enabled and may conflict with breakfree nftables/routing rules. Run:"
		say "  /etc/init.d/podkop stop && /etc/init.d/podkop disable"
		say "before enabling breakfree."
	fi
fi

# One dropped connection fails the update of all package lists, so try three times.
update_lists() {
	"$PKG_MGR" update && return 0
	for delay in 3 10; do
		say "cannot update the package lists, trying again in $delay seconds"
		sleep "$delay"
		"$PKG_MGR" update && return 0
	done
	return 1
}

fetch() {
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL -o "$2" "$1"
	else
		wget -qO "$2" "$1"
	fi
}

# Detect 3 distinct install modes:
#   upgrade: breakfree package is already installed -> upgrade installed stack only, preserve config/DNS/presets
#   restore: config exists (/etc/config/breakfree) after sysupgrade, package missing -> restore packages & DNS
#   fresh:   clean router -> install packages, optional dnscrypt-proxy2, defaults/presets
INSTALL_MODE="fresh"
FRESH_INSTALL=1
if pkg_is_installed breakfree; then
	INSTALL_MODE="upgrade"
	FRESH_INSTALL=0
elif [ -f /etc/config/breakfree ]; then
	INSTALL_MODE="restore"
	FRESH_INSTALL=0
fi

if [ -f /etc/config/breakfree ]; then
	bak="/etc/config/breakfree.bak-$(date +%Y%m%d-%H%M%S)"
	cp -p /etc/config/breakfree "$bak"
	chmod 600 "$bak"
	say "backed up existing config to $bak"
	# Keep at most 3 newest backups so repeated upgrades don't fill /overlay (BusyBox-safe)
	old_baks=$(ls -1 /etc/config/breakfree.bak-* 2>/dev/null | sort | awk '{a[NR]=$0} END{for(i=1;i<=NR-3;i++) print a[i]}' || true)
	for ob in $old_baks; do
		rm -f "$ob"
	done
fi

# Dedicated safe in-place stack upgrade path when breakfree is already installed.
# Automatically upgrades all installed breakfree-stack components without modifying
# /etc/config/breakfree, DNS settings, or user presets.
do_upgrade_installed() {
	say "existing breakfree installation detected; upgrading installed stack components..."
	mkdir -p /var/run/breakfree /var/lock

	# 1. Refresh/configure feed safely (keep existing feed & key unless --feed was explicitly passed)
	if [ -n "$FEED_URL" ]; then
		if [ "$PKG_MGR" = "apk" ]; then
			if [ "$FEED_EXPLICIT" -eq 1 ] || [ ! -s /etc/apk/repositories.d/breakfree.list ] || [ ! -s /etc/apk/keys/breakfree.pem ]; then
				configure_feed_safely
			else
				update_lists || die "apk update failed"
				PKG_UPDATED=1
			fi
		else
			if [ "$FEED_EXPLICIT" -eq 1 ] || ! grep -q '^src/gz breakfree ' /etc/opkg/customfeeds.conf 2>/dev/null; then
				configure_feed_safely
			else
				update_lists || die "opkg update failed"
				PKG_UPDATED=1
			fi
		fi
	fi

	# 2. If --dir or BREAKFREE_RELEASE_BASE is used, upgrade breakfree local packages cleanly
	if [ -z "$FEED_URL" ]; then
		return 1
	fi

	# 3. Run safe stack upgrade via packages.uc when installed (single guard, pre-download, verified versions).
	#    If upgrading from an older breakfree (e.g. 9622f58) whose packages.uc lacks apply_all(),
	#    bootstrap the breakfree suite update via apply_component() first, then run the new apply_all()
	#    in a fresh ucode process.
	upg_rc=0
	if [ -f /usr/share/breakfree/packages.uc ] && command -v ucode >/dev/null 2>&1; then
		has_apply_all=$(ucode -e 'let p = loadfile("/usr/share/breakfree/packages.uc")(); print(type(p.apply_all) == "function" ? "1" : "0");' 2>/dev/null || echo 0)
		if [ "$has_apply_all" != "1" ]; then
			say "older breakfree updater detected; bootstrapping breakfree package update first..."
			ucode -e '
				let st = loadfile("/usr/share/breakfree/status.uc")();
				let pkg = loadfile("/usr/share/breakfree/packages.uc")();
				if (type(pkg.apply_component) != "function") exit(2);
				let pre = pkg.status(st);
				if (!pre.ok) { print("ERROR: " + (pre.error || "status failed") + "\n"); exit(1); }
				let bf_row = null;
				for (let c in (pre.components || [])) if (c.id == "breakfree") bf_row = c;
				if (!bf_row || !bf_row.can_update) exit(10);
				let res = pkg.apply_component("breakfree", "update", st, null, null);
				if (!res.ok) { print("ERROR: " + (res.error || "bootstrap update failed") + "\n"); exit(1); }
				print(sprintf("  breakfree: %s -> %s (bootstrapped)\n", bf_row.installed_version || "?", bf_row.available_version || "?"));
				exit(0);
			' || upg_rc=$?
			if [ "$upg_rc" -eq 10 ]; then
				upg_rc=0
			elif [ "$upg_rc" -ne 0 ]; then
				die "bootstrap breakfree upgrade failed"
			else
				# Bootstrap claimed to upgrade breakfree; verify the new packages.uc actually installed
				has_apply_all=$(ucode -e 'let p = loadfile("/usr/share/breakfree/packages.uc")(); print(type(p.apply_all) == "function" ? "1" : "0");' 2>/dev/null || echo 0)
				[ "$has_apply_all" = "1" ] || die "bootstrap upgrade did not install updated packages.uc"
			fi
		fi
		# Re-check capability in a fresh process (now pointing to the newly installed packages.uc if bootstrapped)
		has_apply_all=$(ucode -e 'let p = loadfile("/usr/share/breakfree/packages.uc")(); print(type(p.apply_all) == "function" ? "1" : "0");' 2>/dev/null || echo 0)
		if [ "$has_apply_all" = "1" ]; then
			ucode -e '
				let st = loadfile("/usr/share/breakfree/status.uc")();
				let pkg = loadfile("/usr/share/breakfree/packages.uc")();
				let pre = pkg.status(st);
				if (!pre.ok) { print("ERROR: " + (pre.error || "status failed") + "\n"); exit(1); }
				let upd = 0;
				for (let c in (pre.components || [])) if (c.can_update === true) upd++;
				if (upd == 0) {
					print("UP_TO_DATE\n");
					exit(0);
				}
				let res = pkg.apply_all(st, null, null);
				for (let r in (res.results || [])) {
					print(sprintf("  %s: %s -> %s (%s)\n", r.id, r.from || "?", r.to || "?", r.ok ? "ok" : (r.error || "failed")));
				}
				if (!res.ok) {
					print("ERROR: " + (res.error || "upgrade failed") + "\n");
					exit(1);
				}
				exit(0);
			' || upg_rc=$?
			[ "$upg_rc" -eq 0 ] || die "stack upgrade failed"
		else
			# Fallback for older releases whose packages.uc only has apply_component()
			ucode -e '
				let st = loadfile("/usr/share/breakfree/status.uc")();
				let pkg = loadfile("/usr/share/breakfree/packages.uc")();
				let pre = pkg.status(st);
				if (!pre.ok) { print("ERROR: " + (pre.error || "status failed") + "\n"); exit(1); }
				let failed = 0;
				for (let c in (pre.components || [])) {
					if (c.can_update !== true) continue;
					let res = pkg.apply_component(c.id, "update", st, null, null);
					print(sprintf("  %s: %s -> %s (%s)\n", c.id, c.installed_version || "?", c.available_version || "?", res.ok ? "ok" : (res.error || "failed")));
					if (!res.ok) failed = 1;
				}
				exit(failed);
			' || upg_rc=$?
			[ "$upg_rc" -eq 0 ] || die "stack upgrade failed"
		fi
	else
		# Minimal native fallback for ancient breakfree installs lacking packages.uc:
		# strictly separate breakfree feed packages from official OpenWrt dnscrypt-proxy2.
		bf_stack="breakfree"
		for sp in luci-app-breakfree $(list_installed_i18n) xray-core sing-box nfqws2 breakfree-awg; do
			pkg_is_installed "$sp" && bf_stack="$bf_stack $sp"
		done
		printf '%s\n' "$$" > /var/run/breakfree/pkg-maintenance
		trap 'rm -f /var/run/breakfree/pkg-maintenance' EXIT INT TERM
		if [ "$PKG_MGR" = "apk" ]; then
			[ -s /etc/apk/repositories.d/breakfree.list ] || die "breakfree apk feed is missing"
			# shellcheck disable=SC2086
			pkg_install_breakfree $bf_stack || die "breakfree stack upgrade failed"
			if pkg_is_installed dnscrypt-proxy2 && [ -s /etc/apk/repositories.d/distfeeds.list ]; then
				apk add --upgrade --repositories-file /etc/apk/repositories.d/distfeeds.list dnscrypt-proxy2 || say "warning: dnscrypt-proxy2 upgrade failed"
			fi
		else
			# shellcheck disable=SC2086
			pkg_install_breakfree $bf_stack || die "breakfree stack upgrade failed"
			if pkg_is_installed dnscrypt-proxy2; then
				_td=$(mktemp -d /tmp/breakfree-opkg-off.XXXXXX)
				_cd="$_td/conf.d"
				mkdir -p "$_cd"
				_oc="$_td/opkg.conf"
				if make_isolated_opkg_conf openwrt "$_oc"; then
					OPKG_CONF_DIR="$_cd" opkg -f "$_oc" upgrade dnscrypt-proxy2 || say "warning: dnscrypt-proxy2 upgrade failed"
				fi
				rm -rf "$_td"
			fi
		fi
		rm -f /var/run/breakfree/pkg-maintenance
		trap - EXIT INT TERM
		[ -x /etc/init.d/breakfree ] && /etc/init.d/breakfree reload >/dev/null 2>&1 || true
		/etc/init.d/rpcd reload >/dev/null 2>&1 || true
	fi

	# 4. Install any newly requested optional components (--core, --with-nfqws2, --with-awg) without altering UCI
	case "$CORE_PKG" in
		xray) pkg_is_installed xray-core || pkg_install_breakfree xray-core || missing xray-core ;;
		sing-box) pkg_is_installed sing-box || pkg_install_breakfree sing-box || missing sing-box ;;
		both)
			pkg_is_installed xray-core || pkg_install_breakfree xray-core || missing xray-core
			pkg_is_installed sing-box || pkg_install_breakfree sing-box || missing sing-box
			;;
	esac
	if [ -n "$LANG_CODE" ] && [ "$LANG_CODE" != "none" ] && ! pkg_is_installed "luci-i18n-breakfree-$LANG_CODE"; then
		pkg_install_breakfree "luci-i18n-breakfree-$LANG_CODE" || missing "luci-i18n-breakfree-$LANG_CODE"
	fi
	if [ "$WITH_NFQWS2" -eq 1 ] && ! pkg_is_installed nfqws2; then
		pkg_install_breakfree nfqws2 || missing nfqws2
	fi
	if [ "$WITH_AWG" -eq 1 ] && ! pkg_is_installed breakfree-awg; then
		pkg_install_breakfree breakfree-awg || missing breakfree-awg
	fi

	if [ "$SETUP_DNS" -eq 1 ] && [ -f /usr/share/breakfree/dns.uc ]; then
		say "running requested Encrypted DNS setup..."
		setup_dns || true
	fi
	if [ -x /etc/init.d/rpcd ]; then
		/etc/init.d/rpcd reload >/dev/null 2>&1 || true
	fi
	chmod 600 /etc/config/breakfree 2>/dev/null || true
	finish upgrade
	exit 0
}

# Returns 0 when Encrypted DNS is active. Keeping an existing custom DNS is a documented skip, anything else is a failure.
setup_dns() {
	if _dns_out=$(ucode /usr/share/breakfree/dns.uc setup --install); then
		printf '%s\n' "$_dns_out"
		return 0
	fi
	printf '%s\n' "$_dns_out"
	if printf '%s\n' "$_dns_out" | grep -Eq '"blocked_by_foreign": *true'; then
		say "existing custom DNS kept; Encrypted DNS was not set up"
	else
		missing "Encrypted DNS"
	fi
	return 1
}

# Smart dnscrypt-proxy2 install: on clean stock routers with no foreign DNS service,
# install dnscrypt-proxy2 so one-click "Set up Encrypted DNS" in LuCI is immediately ready.
# Never install or disturb routers already using https-dns-proxy, chinadns-ng, AdGuardHome,
# dnsproxy, smartdns, unbound, stubby, or custom dnsmasq forwarders.
has_foreign_dns() {
	for svc in https-dns-proxy chinadns-ng adguardhome dnsproxy smartdns unbound stubby; do
		if [ -x "/etc/init.d/$svc" ] && "/etc/init.d/$svc" enabled 2>/dev/null; then
			echo "$svc"
			return 0
		fi
		if pidof "$svc" >/dev/null 2>&1; then
			echo "$svc"
			return 0
		fi
	done
	dm_port=$(uci -q get dhcp.@dnsmasq[0].port 2>/dev/null || true)
	if [ -n "$dm_port" ] && [ "$dm_port" != "53" ]; then
		echo "custom dnsmasq (port $dm_port)"
		return 0
	fi
	if [ "$(uci -q get dhcp.@dnsmasq[0].noresolv 2>/dev/null || echo 0)" = "1" ]; then
		if ! pidof dnscrypt-proxy >/dev/null 2>&1 && [ ! -f /etc/breakfree/dns-pre-setup.json ]; then
			echo "custom dnsmasq (noresolv=1)"
			return 0
		fi
	fi
	for srv in $(uci -q get dhcp.@dnsmasq[0].server 2>/dev/null || true); do
		case "$srv" in
			*/#/*|//?*)
				if [ ! -f /etc/breakfree/dns-pre-setup.json ]; then
					echo "custom dnsmasq ($srv)"
					return 0
				fi
				;;
			/*|127.0.0.1#5353|127.0.0.53|127.0.0.53#53|127.0.0.1#5354|127.0.0.1#5355) ;;
			*)
				if [ ! -f /etc/breakfree/dns-pre-setup.json ]; then
					echo "custom dnsmasq ($srv)"
					return 0
				fi
				;;
		esac
	done
	return 1
}

configure_feed_safely() {
	if [ "$FORCE" -eq 0 ]; then
		case "$FEED_URL" in
			https://*) ;;
			*) die "--feed URL must use https:// (pass --force to allow plain http:// for local testing)" ;;
		esac
	fi
	arch=$(pkg_arch)
	[ -n "$arch" ] || die "cannot determine OpenWrt $PKG_MGR architecture"
	feed_isa=""
	case "$arch" in
		aarch64_be*) ;;
		aarch64|aarch64_*) feed_isa="arm64" ;;
		x86_64) feed_isa="amd64" ;;
		armv7|arm_cortex-a7_*|arm_cortex-a15_*|arm_cortex-a9_*) feed_isa="armv7" ;;
		mipsel_24kc) feed_isa="mipsle" ;;
		riscv64|riscv64_*) feed_isa="riscv64" ;;
	esac
	if [ -z "$feed_isa" ]; then
		if [ "$FORCE" -eq 0 ]; then
			die "architecture '$arch' is not published in the breakfree feed (supported: aarch64, x86_64, arm_cortex-a7/a9/a15 with FPU, mipsel_24kc, riscv64). Build from source or use --dir with --core none."
		fi
		feed_isa="$arch"
	fi

	if [ "$PKG_MGR" = "apk" ]; then
		mkdir -p /etc/apk/keys /etc/apk/repositories.d
		old_key=""
		old_list=""
		if [ -f /etc/apk/keys/breakfree.pem ]; then
			old_key=$(mktemp /tmp/breakfree-oldkey.XXXXXX)
			cp -p /etc/apk/keys/breakfree.pem "$old_key"
		fi
		if [ -f /etc/apk/repositories.d/breakfree.list ]; then
			old_list=$(mktemp /tmp/breakfree-oldlist.XXXXXX)
			cp -p /etc/apk/repositories.d/breakfree.list "$old_list"
		fi
		tmp_key=$(mktemp /tmp/breakfree-key.XXXXXX)
		if ! fetch "$FEED_URL/breakfree.pem" "$tmp_key"; then
			rm -f "$tmp_key" "$old_key" "$old_list"
			die "cannot fetch $FEED_URL/breakfree.pem"
		fi
		if ! grep -q '^-----BEGIN PUBLIC KEY-----' "$tmp_key" || ! grep -q '^-----END PUBLIC KEY-----' "$tmp_key"; then
			rm -f "$tmp_key" "$old_key" "$old_list"
			die "downloaded signing key from $FEED_URL/breakfree.pem is not a valid PEM public key"
		fi
		chmod 644 "$tmp_key"
		mv -f "$tmp_key" /etc/apk/keys/breakfree.pem
		printf '%s/packages/%s/packages.adb\n' "$FEED_URL" "$feed_isa" > /etc/apk/repositories.d/breakfree.list
		if ! update_lists; then
			if [ -n "$old_list" ]; then mv -f "$old_list" /etc/apk/repositories.d/breakfree.list; else rm -f /etc/apk/repositories.d/breakfree.list; fi
			if [ -n "$old_key" ]; then mv -f "$old_key" /etc/apk/keys/breakfree.pem; else rm -f /etc/apk/keys/breakfree.pem; fi
			die "apk update failed for feed $FEED_URL (arch: $arch, isa: $feed_isa)"
		fi
		rm -f "$old_key" "$old_list"
	else
		mkdir -p /etc/opkg/keys
		feeds_file="/etc/opkg/customfeeds.conf"
		old_feeds=""
		old_keyid_file=""
		old_key_bak=""
		if [ -f "$feeds_file" ]; then
			old_feeds=$(mktemp /tmp/breakfree-oldfeeds.XXXXXX)
			cp -p "$feeds_file" "$old_feeds"
		fi
		if [ -f /etc/breakfree/feed-keyid ]; then
			old_keyid_file=$(mktemp /tmp/breakfree-oldkeyid.XXXXXX)
			cp -p /etc/breakfree/feed-keyid "$old_keyid_file"
		fi
		tmp_key=$(mktemp /tmp/breakfree-usign.XXXXXX)
		if ! fetch "$FEED_URL/breakfree.usign.pub" "$tmp_key"; then
			rm -f "$tmp_key" "$old_feeds" "$old_keyid_file"
			die "cannot fetch $FEED_URL/breakfree.usign.pub"
		fi
		if ! grep -q '^untrusted comment:' "$tmp_key"; then
			rm -f "$tmp_key" "$old_feeds" "$old_keyid_file"
			die "downloaded signing key from $FEED_URL/breakfree.usign.pub is not a valid usign public key"
		fi
		keyid=$(usign -F -p "$tmp_key" 2>/dev/null || true)
		if [ -z "$keyid" ]; then
			rm -f "$tmp_key" "$old_feeds" "$old_keyid_file"
			die "failed to read key fingerprint from $FEED_URL/breakfree.usign.pub"
		fi
		if [ -f "/etc/opkg/keys/$keyid" ]; then
			old_key_bak=$(mktemp /tmp/breakfree-oldkey.XXXXXX)
			cp -p "/etc/opkg/keys/$keyid" "$old_key_bak"
		fi
		chmod 644 "$tmp_key"
		mv -f "$tmp_key" "/etc/opkg/keys/$keyid"
		mkdir -p /etc/breakfree
		printf '%s\n' "$keyid" > /etc/breakfree/feed-keyid

		tmp_feeds=$(mktemp /tmp/breakfree-feeds.XXXXXX)
		if [ -f "$feeds_file" ]; then
			grep -v '^src/gz breakfree ' "$feeds_file" > "$tmp_feeds" || true
		fi
		printf 'src/gz breakfree %s/opkg/%s\n' "$FEED_URL" "$feed_isa" >> "$tmp_feeds"
		mv -f "$tmp_feeds" "$feeds_file"

		if ! update_lists; then
			if [ -n "$old_feeds" ]; then
				mv -f "$old_feeds" "$feeds_file"
			else
				rm -f "$feeds_file"
			fi
			if [ -n "$old_key_bak" ]; then
				mv -f "$old_key_bak" "/etc/opkg/keys/$keyid"
			else
				rm -f "/etc/opkg/keys/$keyid"
			fi
			if [ -n "$old_keyid_file" ]; then
				mv -f "$old_keyid_file" /etc/breakfree/feed-keyid
			else
				rm -f /etc/breakfree/feed-keyid
			fi
			die "opkg update failed for feed $FEED_URL (arch: $arch, isa: $feed_isa)"
		fi
		rm -f "$old_feeds" "$old_key_bak" "$old_keyid_file"
	fi
	PKG_UPDATED=1
}

if [ "$INSTALL_MODE" = "upgrade" ] && [ -n "$FEED_URL" ]; then
	do_upgrade_installed
fi

avail_mb() { df -Pk "$1" 2>/dev/null | awk 'NR==2 { print int($4 / 1024) }'; }

# Fail before changing anything when the requested packages cannot fit.
# Sizes in MB: packed = package download, full = unpacked. Flash filesystems compress, so real use is in between.
check_space() {
	packed=12; full=30; dl=1	# breakfree + LuCI + geodata; engine sizes are for the largest architecture
	case "$CORE_PKG" in xray|both) command -v xray >/dev/null 2>&1 || { packed=$((packed + 14)); full=$((full + 37)); dl=$((dl + 14)); } ;; esac
	case "$CORE_PKG" in sing-box|both) command -v sing-box >/dev/null 2>&1 || { packed=$((packed + 30)); full=$((full + 91)); dl=$((dl + 30)); } ;; esac
	[ "$NO_DNSCRYPT" -eq 1 ] || command -v dnscrypt-proxy >/dev/null 2>&1 || { packed=$((packed + 5)); full=$((full + 13)); }
	[ "$dl" -ge 24 ] || dl=24	# geodata is staged in /tmp after the packages are removed from it
	free=$(avail_mb /)
	tmp_free=$(avail_mb /tmp)
	[ "$FORCE" -eq 0 ] || return 0
	if [ -n "$free" ] && [ "$free" -lt "$packed" ]; then
		die "not enough flash: ${free} MB free, at least ${packed} MB needed for this set of components (use --force to try anyway)"
	fi
	if [ -n "$tmp_free" ] && [ "$tmp_free" -lt "$dl" ]; then
		die "not enough RAM in /tmp: ${tmp_free} MB free, at least ${dl} MB needed for downloads (use --force to try anyway)"
	fi
	if [ -n "$free" ] && [ "$free" -lt "$full" ]; then
		say "warning: ${free} MB of flash is free, unpacked components take up to ${full} MB; this works only if your flash filesystem compresses files"
	fi
}
[ -z "$FEED_URL" ] || check_space

# Configure signed breakfree feed BEFORE optional dnscrypt-proxy2 install so unsupported
# architectures fail fast before mutating any router packages.
if [ -n "$FEED_URL" ]; then
	configure_feed_safely
fi

if [ "$INSTALL_MODE" != "upgrade" ] && [ "$NO_DNSCRYPT" -eq 0 ] && ! command -v dnscrypt-proxy >/dev/null 2>&1; then
	foreign_dns=$(has_foreign_dns || true)
	if [ -n "$foreign_dns" ]; then
		say "detected existing DNS ($foreign_dns); skipping dnscrypt-proxy2 install and keeping your DNS untouched"
	else
		say "clean stock DNS detected; installing optional dnscrypt-proxy2 (dnsmasq stays untouched until you enable Encrypted DNS)"
		ensure_pkg_update
		pkg_install_official dnscrypt-proxy2 || say "warning: dnscrypt-proxy2 not found in official OpenWrt $PKG_MGR feeds; breakfree will use local dnsmasq"
	fi
fi

# Install optional proxy core and standalone nfqws2 if requested (or auto-restore from preserved config)
case "$CORE_PKG" in
	xray) ensure_pkg_update; pkg_install_breakfree xray-core || missing xray-core ;;
	sing-box) ensure_pkg_update; pkg_install_breakfree sing-box || missing sing-box ;;
	both) ensure_pkg_update; pkg_install_breakfree xray-core || missing xray-core; pkg_install_breakfree sing-box || missing sing-box ;;
	none)
		if [ "$FRESH_INSTALL" -eq 0 ] && ! command -v xray >/dev/null 2>&1 && ! command -v sing-box >/dev/null 2>&1; then
			say "note: preserved config found but no proxy core is installed; re-run with --core xray or --core sing-box if needed"
		fi
		;;
esac
if [ "$WITH_NFQWS2" -eq 0 ] && [ "$FRESH_INSTALL" -eq 0 ] && [ "$(uci -q get breakfree.zapret.enabled 2>/dev/null || echo 0)" = "1" ] && ! command -v nfqws2 >/dev/null 2>&1 && [ ! -x /usr/bin/nfqws2 ]; then
	say "preserved config has zapret2 enabled; restoring standalone nfqws2"
	WITH_NFQWS2=1
fi
if [ "$WITH_NFQWS2" -eq 1 ]; then
	ensure_pkg_update
	pkg_install_breakfree nfqws2 || missing nfqws2
fi
if [ "$FRESH_INSTALL" -eq 0 ] && uci -q show breakfree 2>/dev/null | grep -q "\.protocol='amneziawg'"; then
	WITH_AWG=1
fi
if [ "$WITH_AWG" -eq 1 ]; then
	ensure_pkg_update
	pkg_install_breakfree breakfree-awg || missing breakfree-awg
fi

ensure_pkg_update

if [ -n "$FEED_URL" ]; then
	if [ "$WITH_LUCI" -eq 1 ]; then
		pkgs="breakfree luci-app-breakfree"
		if [ -n "$LANG_CODE" ] && [ "$LANG_CODE" != "none" ]; then
			pkgs="$pkgs luci-i18n-breakfree-$LANG_CODE"
		fi
		# shellcheck disable=SC2086
		pkg_install_breakfree $pkgs
	else
		pkg_install_breakfree breakfree
	fi
elif [ -n "$LOCAL_DIR" ]; then
	if [ "$PKG_MGR" = "apk" ]; then
		core_pat='breakfree-[0-9]*.apk'
		luci_pat='luci-app-breakfree-*.apk'
		i18n_pat='luci-i18n-breakfree-*.apk'
	else
		core_pat='breakfree_*.ipk'
		luci_pat='luci-app-breakfree_*.ipk'
		i18n_pat='luci-i18n-breakfree-*.ipk'
	fi
	core_pkg=$(find "$LOCAL_DIR" -maxdepth 1 -name "$core_pat" | sort | tail -n 1)
	[ -n "$core_pkg" ] || die "no $core_pat found in $LOCAL_DIR"
	if [ "$WITH_LUCI" -eq 1 ]; then
		luci_pkg=$(find "$LOCAL_DIR" -maxdepth 1 -name "$luci_pat" | sort | tail -n 1)
		[ -n "$luci_pkg" ] || die "no $luci_pat found in $LOCAL_DIR"
		i18n_pkgs=""
		if [ -n "$LANG_CODE" ] && [ "$LANG_CODE" != "none" ]; then
			i18n_pkgs=$(find "$LOCAL_DIR" -maxdepth 1 -name "luci-i18n-breakfree-${LANG_CODE}[_-]*.${PKG_EXT}" | sort | tr '\n' ' ')
			[ -n "$i18n_pkgs" ] || missing "luci-i18n-breakfree-$LANG_CODE"
		elif [ -z "$LANG_CODE" ]; then
			i18n_pkgs=$(find "$LOCAL_DIR" -maxdepth 1 -name "$i18n_pat" | sort | tr '\n' ' ')
		fi
		# shellcheck disable=SC2086
		pkg_install_local "$core_pkg" "$luci_pkg" $i18n_pkgs
	else
		pkg_install_local "$core_pkg"
	fi
else
	[ -n "$RELEASE_BASE" ] || die "specify --dir <pkg-dir> or set BREAKFREE_RELEASE_BASE"
	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT INT TERM
	fetch "$RELEASE_BASE/SHA256SUMS" "$tmp/SHA256SUMS" || die "cannot fetch SHA256SUMS"
	core_re="^breakfree[-_][0-9][A-Za-z0-9._-]*\\.${PKG_EXT}\$"
	luci_re="^luci-app-breakfree[-_][0-9][A-Za-z0-9._-]*\\.${PKG_EXT}\$"
	i18n_re="^luci-i18n-breakfree-[A-Za-z0-9._-]+\\.${PKG_EXT}\$"
	core_name=$(awk -v re="$core_re" '$2 ~ re && index($2, "..") == 0 {print $2}' "$tmp/SHA256SUMS" | head -n 1)
	[ -n "$core_name" ] || die "breakfree .$PKG_EXT missing from SHA256SUMS"
	fetch "$RELEASE_BASE/$core_name" "$tmp/$core_name" || die "cannot download $core_name"
	pkgs="$tmp/$core_name"
	awk -v f="$core_name" '$2 == f' "$tmp/SHA256SUMS" > "$tmp/verify.sums"
	if [ "$WITH_LUCI" -eq 1 ]; then
		luci_name=$(awk -v re="$luci_re" '$2 ~ re && index($2, "..") == 0 {print $2}' "$tmp/SHA256SUMS" | head -n 1)
		[ -n "$luci_name" ] || die "luci-app-breakfree .$PKG_EXT missing from SHA256SUMS"
		fetch "$RELEASE_BASE/$luci_name" "$tmp/$luci_name" || die "cannot download $luci_name"
		pkgs="$pkgs $tmp/$luci_name"
		awk -v f="$luci_name" '$2 == f' "$tmp/SHA256SUMS" >> "$tmp/verify.sums"
		if [ -n "$LANG_CODE" ] && [ "$LANG_CODE" != "none" ]; then
			i18n_re="^luci-i18n-breakfree-${LANG_CODE}[-_][0-9][A-Za-z0-9._-]*\\.${PKG_EXT}\$"
		fi
		if [ "$LANG_CODE" != "none" ]; then
			if [ -n "$LANG_CODE" ] && ! awk '{print $2}' "$tmp/SHA256SUMS" | grep -Eq "$i18n_re"; then
				missing "luci-i18n-breakfree-$LANG_CODE"
			fi
			for i18n_name in $(awk -v re="$i18n_re" '$2 ~ re && index($2, "..") == 0 {print $2}' "$tmp/SHA256SUMS"); do
				fetch "$RELEASE_BASE/$i18n_name" "$tmp/$i18n_name" || die "cannot download $i18n_name"
				pkgs="$pkgs $tmp/$i18n_name"
				awk -v f="$i18n_name" '$2 == f' "$tmp/SHA256SUMS" >> "$tmp/verify.sums"
			done
		fi
	fi
	(cd "$tmp" && sha256sum -c verify.sums) || die "checksum verification failed"
	# shellcheck disable=SC2086
	pkg_install_local $pkgs
fi

chmod 600 /etc/config/breakfree 2>/dev/null || true
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache 2>/dev/null || true

# Apply opinionated hardware/feature defaults on fresh installs only (never overwrite user choices on upgrade)
if [ "$FRESH_INSTALL" -eq 1 ] && command -v uci >/dev/null 2>&1 && [ -f /etc/config/breakfree ]; then
	cfg_changed=0
	if [ -d /proc/sys/net/ipv6 ] && ip -6 route show default 2>/dev/null | grep -q '^default'; then
		say "IPv6 default route detected; keeping IPv6 proxying enabled"
	else
		uci set breakfree.main.ipv6='0'
		cfg_changed=1
		say "no IPv6 default route detected; disabling IPv6 proxying (re-enable in Settings -> Network if needed)"
	fi
	if [ "$WITH_NFQWS2" -eq 1 ] && { command -v nfqws2 >/dev/null 2>&1 || [ -x /usr/bin/nfqws2 ] || [ -x /opt/zapret2/nfq2/nfqws2 ]; }; then
		uci set breakfree.zapret.enabled='1'
		if [ "$PRESET" = "ru" ]; then
			uci set breakfree.zapret.strategy_preset='tls_quic_messengers'
			say "enabled Zapret2 (preset tls_quic_messengers)"
		else
			uci set breakfree.zapret.strategy_preset='tls_multisplit'
			say "enabled Zapret2 (preset tls_multisplit)"
		fi
		cfg_changed=1
	fi
	if [ "$PRESET" = "ru" ]; then
		# RU lists and direct rule, and Selective starter rules (disabled until the user adds a proxy node)
		uci batch <<-'EOF'
			set breakfree.ru_cidr_v4='rule_list'
			set breakfree.ru_cidr_v4.name='RU CIDR (IPv4)'
			set breakfree.ru_cidr_v4.enabled='1'
			set breakfree.ru_cidr_v4.url='https://raw.githubusercontent.com/ipverse/rir-ip/master/country/ru/ipv4-aggregated.txt'
			set breakfree.ru_cidr_v4.format='ips'
			set breakfree.ru_cidr_v4.auto_update='1'
			set breakfree.ru_cidr_v4.update_interval_hours='24'
			set breakfree.ru_cidr_v6='rule_list'
			set breakfree.ru_cidr_v6.name='RU CIDR (IPv6)'
			set breakfree.ru_cidr_v6.enabled='1'
			set breakfree.ru_cidr_v6.url='https://raw.githubusercontent.com/ipverse/rir-ip/master/country/ru/ipv6-aggregated.txt'
			set breakfree.ru_cidr_v6.format='ips'
			set breakfree.ru_cidr_v6.auto_update='1'
			set breakfree.ru_cidr_v6.update_interval_hours='24'
			add_list breakfree.zapret.exclude_list='ru_cidr_v4'
			add_list breakfree.zapret.exclude_list='ru_cidr_v6'
			set breakfree.r_ru_direct='rule'
			set breakfree.r_ru_direct.name='RU Direct'
			set breakfree.r_ru_direct.enabled='1'
			set breakfree.r_ru_direct.profile='global_proxy'
			set breakfree.r_ru_direct.order='10'
			set breakfree.r_ru_direct.action='direct'
			set breakfree.r_ru_direct.kill_switch='0'
			set breakfree.r_ru_direct.fakedns='0'
			add_list breakfree.r_ru_direct.entry='domain:ru'
			add_list breakfree.r_ru_direct.entry='domain:xn--p1ai'
			add_list breakfree.r_ru_direct.entry='domain:su'
			add_list breakfree.r_ru_direct.remote_list='ru_cidr_v4'
			add_list breakfree.r_ru_direct.remote_list='ru_cidr_v6'
			set breakfree.r_ai='rule'
			set breakfree.r_ai.name='AI (Claude, OpenAI, Gemini, Hugging Face, ...)'
			set breakfree.r_ai.enabled='0'
			set breakfree.r_ai.profile='selective'
			set breakfree.r_ai.order='10'
			set breakfree.r_ai.action='proxy'
			set breakfree.r_ai.kill_switch='1'
			set breakfree.r_ai.fakedns='1'
			add_list breakfree.r_ai.entry='geosite:anthropic'
			add_list breakfree.r_ai.entry='geosite:openai'
			add_list breakfree.r_ai.entry='geosite:google-gemini'
			add_list breakfree.r_ai.entry='geosite:xai'
			add_list breakfree.r_ai.entry='geosite:perplexity'
			add_list breakfree.r_ai.entry='geosite:huggingface'
			add_list breakfree.r_ai.entry='geosite:cursor'
			add_list breakfree.r_ai.entry='geosite:github-copilot'
			set breakfree.r_youtube='rule'
			set breakfree.r_youtube.name='YouTube'
			set breakfree.r_youtube.enabled='0'
			set breakfree.r_youtube.profile='selective'
			set breakfree.r_youtube.order='20'
			set breakfree.r_youtube.action='proxy'
			set breakfree.r_youtube.kill_switch='0'
			set breakfree.r_youtube.fakedns='1'
			add_list breakfree.r_youtube.entry='geosite:youtube'
			set breakfree.r_discord='rule'
			set breakfree.r_discord.name='Discord'
			set breakfree.r_discord.enabled='0'
			set breakfree.r_discord.profile='selective'
			set breakfree.r_discord.order='30'
			set breakfree.r_discord.action='proxy'
			set breakfree.r_discord.kill_switch='0'
			set breakfree.r_discord.fakedns='1'
			add_list breakfree.r_discord.entry='geosite:discord'
			set breakfree.r_telegram='rule'
			set breakfree.r_telegram.name='Telegram'
			set breakfree.r_telegram.enabled='0'
			set breakfree.r_telegram.profile='selective'
			set breakfree.r_telegram.order='40'
			set breakfree.r_telegram.action='proxy'
			set breakfree.r_telegram.kill_switch='0'
			set breakfree.r_telegram.fakedns='1'
			add_list breakfree.r_telegram.entry='geosite:telegram'
			add_list breakfree.r_telegram.entry='geoip:telegram'
			set breakfree.r_whatsapp='rule'
			set breakfree.r_whatsapp.name='WhatsApp'
			set breakfree.r_whatsapp.enabled='0'
			set breakfree.r_whatsapp.profile='selective'
			set breakfree.r_whatsapp.order='50'
			set breakfree.r_whatsapp.action='proxy'
			set breakfree.r_whatsapp.kill_switch='0'
			set breakfree.r_whatsapp.fakedns='1'
			add_list breakfree.r_whatsapp.entry='geosite:whatsapp'
			set breakfree.r_social='rule'
			set breakfree.r_social.name='Social (Instagram, Facebook, X)'
			set breakfree.r_social.enabled='0'
			set breakfree.r_social.profile='selective'
			set breakfree.r_social.order='60'
			set breakfree.r_social.action='proxy'
			set breakfree.r_social.kill_switch='0'
			set breakfree.r_social.fakedns='1'
			add_list breakfree.r_social.entry='geosite:instagram'
			add_list breakfree.r_social.entry='geosite:facebook'
			add_list breakfree.r_social.entry='geosite:twitter'
			set breakfree.r_media='rule'
			set breakfree.r_media.name='Media (Netflix, Spotify)'
			set breakfree.r_media.enabled='0'
			set breakfree.r_media.profile='selective'
			set breakfree.r_media.order='70'
			set breakfree.r_media.action='proxy'
			set breakfree.r_media.kill_switch='0'
			set breakfree.r_media.fakedns='1'
			add_list breakfree.r_media.entry='geosite:netflix'
			add_list breakfree.r_media.entry='geosite:spotify'
		EOF
		cfg_changed=1
		say "configured Russia preset (RU CIDR IPv4/IPv6 and starter Selective rules)"
	fi
	if [ "$cfg_changed" -eq 1 ]; then
		uci commit breakfree
		chmod 600 /etc/config/breakfree 2>/dev/null || true
	fi
	if [ "$PRESET" = "ru" ] && [ -f /usr/share/breakfree/rulelist.uc ]; then
		say "fetching initial RU CIDR IPv4 + IPv6 lists..."
		ucode /usr/share/breakfree/rulelist.uc update ru_cidr_v4 >/dev/null 2>&1 || say "warning: initial RU CIDR IPv4 fetch failed (will retry on schedule)"
		ucode /usr/share/breakfree/rulelist.uc update ru_cidr_v6 >/dev/null 2>&1 || say "warning: initial RU CIDR IPv6 fetch failed (will retry on schedule)"
	fi
fi

# Fetch geosite.dat + geoip.dat whenever missing (covers both fresh installs and post-sysupgrade restores)
geo_fetched=0
if [ -f /usr/share/breakfree/geodata.uc ]; then
	asset_dir=$(uci -q get breakfree.main.v2ray_asset_dir 2>/dev/null || echo /usr/share/v2ray)
	if [ ! -s "$asset_dir/geosite.dat" ] || [ ! -s "$asset_dir/geoip.dat" ]; then
		say "fetching geosite.dat + geoip.dat..."
		if ucode /usr/share/breakfree/geodata.uc update >/dev/null 2>&1; then
			geo_fetched=1
		else
			say "warning: geodata fetch failed (retry in Settings -> Geodata -> Update now)"
		fi
	fi
fi

# Auto-restore Encrypted DNS ONLY after sysupgrade (restore mode), never during in-place upgrade
if [ "$SETUP_DNS" -eq 0 ] && [ "$NO_DNSCRYPT" -eq 0 ] && [ "$INSTALL_MODE" = "restore" ] && [ -f /etc/breakfree/dns-pre-setup.json ]; then
	say "previously managed Encrypted DNS detected after sysupgrade; restoring Encrypted DNS setup..."
	SETUP_DNS=1
fi

dns_reloaded=0
if [ "$SETUP_DNS" -eq 1 ] && [ -f /usr/share/breakfree/dns.uc ]; then
	say "running safe opt-in Encrypted DNS setup..."
	if setup_dns; then
		dns_reloaded=1
	fi
fi
if [ "$dns_reloaded" -eq 0 ] && { [ "$FRESH_INSTALL" -eq 1 ] || [ "$geo_fetched" -eq 1 ]; } && [ -x /etc/init.d/breakfree ]; then
	/etc/init.d/breakfree reload >/dev/null 2>&1 || true
fi
finish installation

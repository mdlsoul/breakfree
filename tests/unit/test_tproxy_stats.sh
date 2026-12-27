#!/bin/sh
# When tproxy.sh resets, keeps and removes the traffic totals (inet breakfree_stats), with a fake nft.
# Real packets and the real nft are covered by tests/integration/packets.sh.
#
# shellcheck shell=sh

set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/run/fw4.d"

# Tables are files in $TMP/tables, every call is logged. $TMP/fail holds a pattern of calls that fail.
cat > "$TMP/bin/nft" <<EOF
#!/bin/sh
echo "\$*" >> "$TMP/calls"
if [ -s "$TMP/fail" ] && echo "\$*" | grep -q -f "$TMP/fail"; then exit 1; fi
case "\$1 \$2" in
	"-f "*) touch "$TMP/tables/breakfree" "$TMP/tables/breakfree_stats" ;;
	"list table"|"reset counters") for t in "\$@"; do :; done; [ -e "$TMP/tables/\$t" ] ;;
	"delete table") rm "$TMP/tables/\$4" 2>/dev/null ;;
esac
EOF
printf '#!/bin/sh\nexit 1\n' > "$TMP/bin/ip"
printf '#!/bin/sh\necho "$*" >> "%s/log"\n' "$TMP" > "$TMP/bin/logger"
chmod +x "$TMP/bin/"*
sed "s|^RUN=.*|RUN=\"$TMP/run\"|" "$ROOT/breakfree/files/usr/share/breakfree/tproxy.sh" > "$TMP/tproxy.sh"

die() { echo "test_tproxy_stats: $1" >&2; cat "$TMP/calls" "$TMP/log" >&2; exit 1; }
prepare() { # a loaded table for the current core config
	rm -rf "$TMP/tables" "$TMP/run"; mkdir -p "$TMP/tables" "$TMP/run/fw4.d"
	echo '{}' > "$TMP/run/core.json"
	core=$(sha256sum "$TMP/run/core.json" | cut -d' ' -f1)
	echo "# core $core" > "$TMP/run/tproxy.nft"
	cp "$TMP/run/tproxy.nft" "$TMP/run/fw4.d/20-tproxy.nft"
	touch "$TMP/tables/breakfree" "$TMP/tables/breakfree_stats"
	: > "$TMP/calls"; : > "$TMP/log"; : > "$TMP/fail"
}
run() { rc=0; PATH="$TMP/bin:$PATH" BREAKFREE_FW4_LOCKED=1 sh "$TMP/tproxy.sh" "$1" || rc=$?; }
resets() { grep -c '^reset counters table inet breakfree_stats$' "$TMP/calls" || true; }

prepare; run started
[ $rc = 0 ] && [ "$(resets)" = 1 ] && [ ! -s "$TMP/log" ] || die "a starting core does not reset the totals"
[ "$(cat "$TMP/run/core.running.sha256")" = "$core" ] || die "the running core is not recorded"

prepare; : > "$TMP/run/tproxy-pending"; run started
[ $rc = 0 ] && [ "$(grep -nE '^(-f|reset)' "$TMP/calls" | cut -d: -f2 | cut -c1-2 | tr '\n' ' ')" = "-f re " ] || die "no reset after the waiting table"

prepare; : > "$TMP/run/tproxy-pending"; echo '^-f' > "$TMP/fail"; run started
[ $rc = 1 ] && [ "$(resets)" = 0 ] && [ -e "$TMP/run/table-refused" ] && [ ! -e "$TMP/run/core.running.sha256" ] || die "a refused table resets the totals or lets the core start"

prepare; echo '^reset' > "$TMP/fail"; run started
[ $rc = 0 ] && [ -s "$TMP/log" ] && [ ! -e "$TMP/tables/breakfree_stats" ] && [ -e "$TMP/tables/breakfree" ] || die "old totals stay after a failed reset"

prepare; rm "$TMP/tables/breakfree_stats"; run started
[ $rc = 0 ] && [ ! -s "$TMP/log" ] || die "a missing traffic table is an error"

prepare; run load
[ $rc = 0 ] && [ "$(resets)" = 0 ] || die "loading the rules resets the totals"

for cmd in crashed unload uninstall; do
	prepare; run $cmd
	[ $rc = 0 ] && [ -z "$(ls "$TMP/tables")" ] || die "$cmd leaves a table"
done
prepare; echo '^delete table inet breakfree_stats' > "$TMP/fail"; run uninstall
[ $rc != 0 ] || die "uninstall does not notice a table that stays"

#!/bin/sh
# One-command host verification for breakfree: runs tests/unit/run.sh with
# strict requirements (no silent skips for website build, msgfmt, or Go),
# adds Go -race and desktop/mobile website layout checks in light & dark themes,
# and runs actionlint when runnable in PATH.
#
# shellcheck shell=sh

set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
FAST=0
SHOTS_DIR=""

usage() {
	cat <<'EOF'
Usage: sh scripts/check.sh [--fast] [--shots DIR]

Options:
  --fast         Run unit tests, version parity, PO check, and website build
                 only (skip Go -race and Chromium desktop/mobile layout checks).
  --shots DIR    Save desktop/mobile screenshots under DIR/light and DIR/dark.
  -h, --help     Show this help message.
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--fast) FAST=1 ;;
		--shots)
			[ "$#" -ge 2 ] || { echo "error: --shots requires a directory" >&2; exit 2; }
			SHOTS_DIR="$2"
			shift
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			echo "error: unknown option: $1" >&2
			usage >&2
			exit 2
			;;
	esac
	shift
done

if [ "$FAST" -eq 1 ] && [ -n "$SHOTS_DIR" ]; then
	echo "error: --shots cannot be used together with --fast" >&2
	exit 2
fi

step() {
	printf '\n==> %s\n' "$1"
}

find_chromium() {
	if [ -n "${CHROMIUM:-}" ]; then
		command -v "$CHROMIUM" >/dev/null 2>&1 && { printf '%s\n' "$CHROMIUM"; return 0; }
		return 1
	fi
	for bin in chromium google-chrome chromium-browser; do
		if command -v "$bin" >/dev/null 2>&1; then
			printf '%s\n' "$bin"
			return 0
		fi
	done
	return 1
}

CHROME=""
if [ "$FAST" -eq 0 ]; then
	CHROME=$(find_chromium) || { echo "error: chromium or google-chrome is required for layout checks" >&2; exit 1; }
fi

SITE_DIR=$(mktemp -d)
cleanup() {
	rm -rf "$SITE_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

step "Host unit tests, PO compile, version parity, Go tests & website build"
BREAKFREE_SITE_OUT="$SITE_DIR" \
BREAKFREE_REQUIRE_SITE=1 \
BREAKFREE_REQUIRE_MSGFMT=1 \
BREAKFREE_REQUIRE_GO=1 \
BREAKFREE_GO_RACE=$([ "$FAST" -eq 0 ] && echo 1 || echo 0) \
	sh "$ROOT/tests/unit/run.sh"

if [ "$FAST" -eq 0 ]; then
	step "Website desktop/mobile layout check (light & dark)"
	if [ -n "$SHOTS_DIR" ]; then
		mkdir -p "$SHOTS_DIR/light" "$SHOTS_DIR/dark"
		CHROMIUM="$CHROME" node "$ROOT/site/check-layout.mjs" "$SITE_DIR" "$SHOTS_DIR/light" light
		CHROMIUM="$CHROME" node "$ROOT/site/check-layout.mjs" "$SITE_DIR" "$SHOTS_DIR/dark" dark
	else
		CHROMIUM="$CHROME" node "$ROOT/site/check-layout.mjs" "$SITE_DIR" "" light
		CHROMIUM="$CHROME" node "$ROOT/site/check-layout.mjs" "$SITE_DIR" "" dark
	fi
fi

if command -v actionlint >/dev/null 2>&1 && actionlint -version >/dev/null 2>&1; then
	step "GitHub Actions workflow lint (actionlint)"
	(cd "$ROOT" && actionlint -color)
else
	printf '\nSKIP  actionlint not runnable in PATH\n'
fi

printf '\nAll host checks passed.\n'

#!/bin/sh
# Classify changed repo paths into CI job flags (run_qemu, run_site).
# Reads newline-delimited paths from stdin (or positional arguments).
# Fail-safe allowlist: skips QEMU only when every changed file is known
# not to affect router packages, installer/build scripts, or QEMU tests.
#
# shellcheck shell=sh

set -eu

run_qemu=false
run_site=false
count=0

classify() {
	p=${1#./}
	[ -n "$p" ] || return 0
	count=$((count + 1))
	case "$p" in
		docs/*|site/*|skills/*|README.md|README.ru.md)
			run_site=true
			;;
		CHANGELOG.md|AGENTS.md|SECURITY.md|LICENSE|.gitignore|.github/workflows/release.yml|scripts/release-notes.py|scripts/check.sh|tests/unit/*)
			;;
		*)
			run_qemu=true
			run_site=true
			;;
	esac
}

if [ "$#" -gt 0 ]; then
	for arg in "$@"; do
		classify "$arg"
	done
else
	while IFS= read -r line || [ -n "$line" ]; do
		line=$(printf '%s' "$line" | tr -d '\r')
		classify "$line"
	done
fi

if [ "$count" -eq 0 ]; then
	run_qemu=true
	run_site=true
fi

printf 'run_qemu=%s\nrun_site=%s\n' "$run_qemu" "$run_site"

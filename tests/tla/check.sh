#!/usr/bin/env bash
# Model-checks the daemon's response caches with TLC. Each shipped model must
# hold; each mutant (a known way to get the cache key wrong) must be refuted.
#   TLA2TOOLS=/path/to/tla2tools.jar tests/tla/check.sh
# tla2tools.jar: https://github.com/tlaplus/tlaplus/releases (v1.7.4 or later).
set -euo pipefail
cd "$(dirname "$0")"
jar="${TLA2TOOLS:?set TLA2TOOLS to tla2tools.jar}"
meta="$(mktemp -d)"
trap 'rm -rf "$meta"' EXIT
failed=0

tlc() { # spec cfg -> TLC's output
	java -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers 2 -deadlock -metadir "$meta/$2" -config "$2" "$1" 2>&1 || true
}

expect() { # holds|refuted spec cfg
	local out
	out="$(tlc "$2" "$3")"
	if printf '%s\n' "$out" | grep -q "Model checking completed. No error has been found."; then got=holds
	elif printf '%s\n' "$out" | grep -q "is violated"; then got=refuted
	else got=error; fi
	if [ "$got" = "$1" ]; then
		printf 'ok    %-32s %s (%s)\n' "$3" "$got" "$(printf '%s\n' "$out" | grep -Eo '[0-9,]+ distinct states found' | head -n 1)"
	else
		printf 'FAIL  %-32s expected %s, got %s\n' "$3" "$1" "$got"
		printf '%s\n' "$out" | tail -n 30
		failed=1
	fi
}

expect holds   ListCache.tla     ListCache.cfg
expect refuted ListCache.tla     ListCache-no-rev-bump.cfg
expect refuted ListCache.tla     ListCache-no-second.cfg
expect refuted ListCache.tla     ListCache-health-outside-guard.cfg
expect refuted ListCache.tla     ListCache-reaches-hit.cfg
expect holds   SnapshotCache.tla SnapshotCache.cfg
expect refuted SnapshotCache.tla SnapshotCache-ptr-unheld.cfg
expect refuted SnapshotCache.tla SnapshotCache-reaches-hit.cfg
exit "$failed"

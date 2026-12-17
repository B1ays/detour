#!/bin/sh
# ucode has no hoisting: a top-level function called from code above its declaration (in another function's body too,
# a callback run much later) is "access to undeclared variable" at run time - in the daemon a crash of the callback
# (detourd learn_domains, guarded_call). Lists every such use; exit 1 when there is one.
# usage: tools/check-forward-refs.sh [file ...]   (default: the CLI, the daemon and the modules)
cd "$(dirname "$0")/.."
R=packages/detour/root
[ $# -gt 0 ] || set -- $R/usr/sbin/detour $R/usr/sbin/detourd $R/usr/share/ucode/detour/*.uc
bad=0
for f in "$@"; do
	awk -v F="$f" '
	FNR == NR {
		if (match($0, /^(export )?function [A-Za-z0-9_]+\(/)) {
			s = substr($0, RSTART, RLENGTH); sub(/^(export )?function /, "", s); sub(/\($/, "", s)
			if (!(s in d)) d[s] = FNR
		}
		next
	}
	{
		l = $0; sub(/\/\/.*/, "", l)
		for (n in d) if (FNR < d[n] && !(n in seen) && match(l, "(^|[^A-Za-z0-9_.])" n "\\(")) {
			printf "%s:%d: %s() used above its declaration (line %d)\n", F, FNR, n, d[n]; seen[n] = 1; bad = 1
		}
	}
	END { exit bad }' "$f" "$f" || bad=1
done
exit $bad

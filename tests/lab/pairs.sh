#!/bin/sh
# On the PC (Git Bash): the lab suite on two lab pairs at once, each a router and a client VM of its own
# (start-owrt.ps1 / start-client.ps1 -Pair N; SSH of pair N: port 2222 + 10 * (N - 1)). The repo on :8765 and the stubs
# are shared: the stubs keep a state, so all the tests of one stub are in one group, and so are the speed tests.
#   sh tests/lab/pairs.sh            the whole suite
#   sh tests/lab/pairs.sh -n         only show the groups
# Do not change tests/ or feed/ while it runs.
cd "$(dirname "$0")/../.." || exit 1
KEY=${LAB_KEY:-$HOME/qemu-owrt/lab_ed25519}; OUT=${LAB_OUT:-/tmp/detour-pairs}
SETUP="t1-lifecycle t2-routing t10-engines"
# group 1: the Telegram and subscription stubs (t9 t18 t22 t23 t30 t36), the speed tests (t18 t25 t47 t55), others to
# fill it up; group 2: the rest, with the WARP stub (t15 t16 t17 t63)
G1="t9 t18 t22 t23 t30 t36 t25 t47 t55 t3 t14 t49 t13 t27 t35 t45 t51 t50 t1b"

ALL=$(sh tests/lab/all.sh --list) || exit 1
A=; B=
for t in $ALL; do
	case " $SETUP " in *" $t "*) A="$A $t"; B="$B $t"; continue ;; esac
	case " $G1 " in *" ${t%%-*} "*) A="$A $t" ;; *) B="$B $t" ;; esac
done
echo "pair 1:$A"; echo "pair 2:$B"
[ "$1" = -n ] && exit 0

mkdir -p "$OUT"
run() {   # run <pair> <tests>
	p=$1; shift
	ssh -i "$KEY" -p $((2212 + 10 * p)) -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
		-o ServerAliveInterval=30 root@127.0.0.1 "lab tests/lab/all.sh $*" > "$OUT/pair$p.log" 2>&1 < /dev/null
	echo "pair $p: exit $?" >> "$OUT/pair$p.log"
}
T0=$(date +%s)
run 1 $A & run 2 $B & wait
rc=0
for p in 1 2; do
	echo "---- pair $p ($OUT/pair$p.log)"
	grep -E "^  *FAIL|^========" "$OUT/pair$p.log"
	grep -q "^========" "$OUT/pair$p.log" || { echo "  did not finish: $(tail -n 1 "$OUT/pair$p.log")"; rc=1; }
	grep -q "; failed:" "$OUT/pair$p.log" && rc=1
done
echo "==== both pairs in $(( ($(date +%s) - T0) / 60 )) min: $([ $rc = 0 ] && echo PASS || echo FAIL)"
exit $rc

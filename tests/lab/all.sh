#!/bin/sh
# run the lab acceptance suite in order; needs on the PC: the repo served on :8765 and the stubs
# tests/stub/tg_stub.py 8766 (Telegram), warp_stub.py 8767 (WARP API), sub_stub.py 8768 (subscriptions)
#   lab tests/lab/all.sh                 every test, in order
#   lab tests/lab/all.sh 10 15 t25       only these (a number, "tN" or the full name), in the suite's order
#   lab tests/lab/all.sh --from 20       from this test on
#   lab tests/lab/all.sh --list          the names
ALL="t0-compile t1-lifecycle t2-routing t3-dns t4-auth t9-notify t10-engines t11-links t13-backup t14-lists t15-luci-actions t16-chain t17-warp-dme t18-subs t21-ports t22-exits-ui t23-notify-subs t24-failclosed t25-exit-add t26-block-open-site t27-traffic t28-devices-dns t29-overview t30-engine-choice t31-lists-memory t32-direct-policy t33-review-stage1 t34-review-stage2 t35-packages t36-logging t37-awg-server t38-socks t39-idle-engines t40-warp-pool t41-nlbwmon t42-flows-follow t43-big-lists t44-failback t45-diag t46-balance t47-adapt t48-failed t49-ads t50-chains t51-lists-faults t52-fail-closed t53-trusttunnel t54-exit-diag t55-speed-settings t56-composite t62-list-overlap t63-warp-mask t64-line-down t1b-uninstall-full"
# not in the run: a reboot of the router (t5), a 5-minute wait for the watchdog (t6), SSH set up by hand (t8) - run them
# alone. CI checks that every tests/lab/t*.sh is in ALL or here
EXCL="t5-boot t6-watchdog t8-ssh"

key() { k=${1%.sh}; k=${k#t}; echo "t${k%%-*}"; }   # "10", "t10", "t10-engines" -> "t10"
FROM=; WANT=
while [ $# -gt 0 ]; do
	case "$1" in
	--list) for t in $ALL; do echo $t; done; exit 0 ;;
	--from) FROM=$(key "$2"); shift ;;
	*) WANT="$WANT $(key "$1") " ;;
	esac
	shift
done
for w in $WANT $FROM; do
	echo " $ALL " | grep -q " $w-" || { echo "no test $w (all.sh --list)"; exit 1; }
done

# packages the tests remove and add again (dnsproxy, qrencode, detour ...) come from a cache on the root fs, not the
# internet every time; "apk update" (tools/dev-push.sh) still refreshes the indexes in it
[ -e /etc/apk/cache ] || { mkdir -p /root/apk-cache && ln -s /root/apk-cache /etc/apk/cache; }

up() { cut -d. -f1 /proc/uptime; }
T0=$(up); n=0; nf=0; ns=0; failed=; skipped=
on=${FROM:+0}
for t in $ALL; do
	k=$(key $t)
	[ "$k" = "$FROM" ] && on=
	[ -n "$on" ] && continue
	[ -n "$WANT" ] && ! echo "$WANT" | grep -q " $k " && continue
	echo "######## $t"
	[ $t = t2-routing ] && apk add -q detour
	s=$(up)
	r=$(lab tests/lab/$t.sh 2>&1 | grep -E "FAIL|RESULT|-- diag|  skip")
	echo "$r"
	echo "   ($(( $(up) - s )) s)"
	n=$((n + 1))
	if echo "$r" | grep -q "RESULT: SKIP"; then ns=$((ns + 1)); skipped="$skipped $t"
	else echo "$r" | grep -q "RESULT: PASS" || { nf=$((nf + 1)); failed="$failed $t"; }; fi
done
echo "======== $((n - nf - ns))/$n passed${skipped:+, skipped:$skipped} in $(( ($(up) - T0) / 60 )) min $(( ($(up) - T0) % 60 )) s${failed:+; failed:$failed}"

#!/bin/sh
# Big lists (ruslik-router: ~140 000 ranges in interval sets) must not slow a policy switch. Changing an element of a
# map or a set makes nft read the elements of every interval set first (seconds with big lists); a switch rewrites
# the policy's chain instead, which does not. Measured: the time of a pin (it switches at once, in the call).
. /tmp/lab-lib.sh
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $(date +%T) $*"; FAIL=1; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
lu_wait() { i=0; while pgrep -f libexec/detour/lists-update >/dev/null && [ $i -lt 120 ]; do sleep 1; i=$((i+1)); done; }
cleanup() {
	uci -q delete detour.t43; uci -q delete detour.t43l; uci commit detour; ubus call detour reload >/dev/null; lu_wait
	rm -f /tmp/t43.list /tmp/detour/lists/t43l.* /tmp/detour/lists/.*t43l*   # a list of an earlier run is not read again
}
cleanup
active() { ubus call detour status | jsonfilter -e '@.policies[@.name="t43"].active'; }
healthy() { [ "$(ubus call detour status | jsonfilter -e "@.exits[@.name=\"$1\"].healthy")" = true ]; }
ms() { cut -d' ' -f1 /proc/uptime | tr -d .; }   # centiseconds

waitfor true "healthy warp && healthy alt && echo true" 60 || { bad "warp and alt are not both healthy: $(ubus call detour status | jsonfilter -e '@.exits[*].healthy')"; }

echo "== a policy with a list of 60 000 ranges"
# 198.18.0.0/15 (benchmarking addresses): single addresses two apart, so none merge into a range
awk 'BEGIN { for (i = 0; i < 60000; i++) printf "198.%d.%d.%d\n", 18 + int(i / 32768), int(i / 128) % 256, (i % 128) * 2 }' > /tmp/t43.list
uci -q batch <<'U'
set detour.t43=policy
set detour.t43.id=43
add_list detour.t43.exit=warp
add_list detour.t43.exit=alt
set detour.t43l=list
set detour.t43l.policy=t43
set detour.t43l.kind=cidr
set detour.t43l.file=/tmp/t43.list
set detour.t43l.min_lines=1
commit detour
U
ubus call detour reload >/dev/null; sleep 1; lu_wait
n=$(nft list set inet detour lst4_p43 | tr ',' '\n' | grep -c '[0-9]\.[0-9]')
[ "$n" -ge 59000 ] && ok "lst4_p43: $n ranges" || bad "lst4_p43 has $n ranges"
waitfor warp active 20 && ok "the policy goes through warp" || bad "active: '$(active)'"

echo "== a switch with big lists"
t0=$(ms); R=$(ubus call detour pin '{"policy":"t43","exit":"alt"}'); t1=$(ms)
d=$(( (t1 - t0) * 10 ))
[ "$(active)" = alt ] && ok "switched to alt" || bad "active: '$(active)' ($R)"
[ $d -lt 1000 ] && ok "the switch took $d ms" || bad "the switch took $d ms"
nft list chain inet detour pol43 | grep -q "jump exit$(uci get detour.alt.id)" && ok "pol43 -> the exit of alt" || bad "pol43: $(nft list chain inet detour pol43)"
t0=$(ms); ubus call detour unpin '{"policy":"t43"}' >/dev/null; t1=$(ms)
d=$(( (t1 - t0) * 10 ))
[ "$(active)" = warp ] && [ $d -lt 1000 ] && ok "back to warp in $d ms" || bad "unpin: active '$(active)', $d ms"

cleanup
nft list chain inet detour pol43 >/dev/null 2>&1 && bad "pol43 left behind" || ok "cleanup: pol43 is gone"
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

#!/bin/sh
# Going back to the first exit (stage 1 of the plan):
#  - an exit that works again gets the traffic back only after main.rise seconds of good checks; one that fails
#    meanwhile starts the wait anew - a flapping exit does not drag the policy back and forth;
#  - failback 'stay': the policy stays on the exit in use while it works; a pin moves it at once;
#  - the checks over time (exit_history) and a WireGuard exit's handshake (exit_history, exit_diag).
. /tmp/lab-lib.sh
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
act() { ubus call detour status | jsonfilter -e '@.policies[@.name="vpn"].active'; }
sw() { ubus call detour status | jsonfilter -e '@.switches'; }
tl() { ubus call detour status | jsonfilter -e '@.exits[@.name="warp"].trust_left'; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
RISE=20
cleanup() {
	uci -q delete detour.vpn.failback; uci set detour.main.rise=0; uci commit detour
	ubus call detour unpin '{"policy":"vpn"}' >/dev/null 2>&1
	ifup wgx1; ifup wgx2; ubus call detour reload >/dev/null; waitfor warp act 30
}
cleanup
uci set detour.main.rise=$RISE; uci commit detour; ubus call detour reload >/dev/null
waitfor warp act 30 || bad "precondition: vpn is not on warp ($(act))"

echo "== A. a flapping first exit does not drag the policy back"
s0=$(sw)
ifdown wgx1; waitfor alt act 20 && ok "down: to alt" || bad "no failover ($(act))"
ifup wgx1; sleep 10
[ "$(act)" = alt ] && ok "warp works again, the policy waits on alt (trusted in $(tl) s)" || bad "went back at once ($(act))"
ifdown wgx1; sleep 3; ifup wgx1; t=$(date +%s); sleep 6
[ "$(act)" = alt ] && ok "warp failed again: still alt" || bad "moved after the flap ($(act))"
left=$(tl)
[ -n "$left" ] && [ "$left" -gt $((RISE - 10)) ] && ok "the wait started anew ($left s left)" || bad "the wait did not restart (trust_left '$left')"
waitfor warp act 40 && d=$(( $(date +%s) - t )) || d=-1
[ $d -ge $((RISE - 2)) ] && ok "back on warp $d s after it came up for good" || bad "back after $d s (want about $RISE)"
[ $(( $(sw) - s0 )) -eq 2 ] && ok "two switches in all (warp -> alt -> warp)" || bad "switches: $(( $(sw) - s0 ))"

echo "== B. failback stay, a pin"
uci set detour.vpn.failback=stay; uci commit detour; ubus call detour reload >/dev/null
ifdown wgx1; waitfor alt act 20 || bad "no failover ($(act))"
ifup wgx1; sleep $((RISE + 8))
[ "$(act)" = alt ] && ok "stay: still alt while it works" || bad "went back ($(act))"
ubus call detour pin '{"policy":"vpn","exit":"warp"}' >/dev/null
waitfor warp act 5 && ok "a pin moves it at once" || bad "pin: $(act)"
ubus call detour unpin '{"policy":"vpn"}' >/dev/null; sleep 4
[ "$(act)" = warp ] && ok "unpinned: stays on warp (it works)" || bad "after unpin: $(act)"
ifdown wgx2; ifdown wgx1; sleep 6; ifup wgx2; waitfor alt act 20 && ok "first down, the next one that works is taken without waiting" || bad "all down then alt: $(act)"
ifup wgx1

echo "== C. the checks over time, the handshake"
waitfor warp act 40 >/dev/null; sleep 2   # wgx1 was just brought up again: its first handshake
h=$(ubus call detour exit_history '{"name":"warp"}')
n=$(echo "$h" | jsonfilter -e '@.raw[*]' | wc -l)
[ "$n" -gt 3 ] && ok "exit_history: $n checks in 10 min" || bad "exit_history: $h"
echo "$h" | jsonfilter -e '@.raw[*][1]' | grep -qx -- -1 && ok "failed checks are in it" || bad "no failed check in the history"
[ -n "$(echo "$h" | jsonfilter -e '@.minutes[0][0]')" ] && ok "by minutes too" || bad "no minutes"
# the week and the month: by hours, only when asked (up to 720 of them); kept over a restart (RAM) and a reboot (flash)
[ -z "$(echo "$h" | jsonfilter -e '@.hours')" ] && ok "no hours unless asked" || bad "hours without long"
hl=$(ubus call detour exit_history '{"name":"warp","long":true}')
c=$(echo "$hl" | jsonfilter -e '@.hours[*]' | awk -F, '{ s += $3 + $4 } END { print s + 0 }')
[ "$c" -ge "$n" ] && ok "by hours: $c checks" || bad "hours: $(echo "$hl" | jsonfilter -e '@.hours')"
m0=$(echo "$hl" | jsonfilter -e '@.minutes[*]' | wc -l)
/etc/init.d/detour restart; sleep 6
hr=$(ubus call detour exit_history '{"name":"warp","long":true}')
m1=$(echo "$hr" | jsonfilter -e '@.minutes[*]' | wc -l); c1=$(echo "$hr" | jsonfilter -e '@.hours[*]' | awk -F, '{ s += $3 + $4 } END { print s + 0 }')
[ "$m1" -ge "$m0" ] && [ "$c1" -ge "$c" ] && ok "a restart of the daemon keeps them ($m1 minutes, $c1 checks by hours)" || bad "after restart: minutes $m0 -> $m1, hours $c -> $c1"
[ ! -e /tmp/detour/probes.json ] && jsonfilter -i /etc/detour/probes.json -e '@.exits.warp.ht[0]' | grep -q . && ! jsonfilter -i /etc/detour/probes.json -e '@.exits.warp.mt' | grep -q . \
	&& ok "on flash: the hours only" || bad "probes.json: $(head -c 300 /etc/detour/probes.json)"
a=$(echo "$h" | jsonfilter -e '@.handshake.age')
[ -n "$a" ] && [ "$a" -lt 180 ] && ok "handshake $a s ago" || bad "handshake: '$a'"
v=$(ubus call detour exit_diag '{"name":"warp"}' | jsonfilter -e '@.verdict')
[ "$v" = hs_fresh ] && ok "exit_diag of a WireGuard exit: hs_fresh" || bad "exit_diag: $v"

cleanup
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

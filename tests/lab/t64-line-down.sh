#!/bin/sh
# Short failures must not be made longer by Detour:
#  A. a policy that goes back up its list keeps the open connections (they end on the exit they are on); when that
#     exit goes down later, they are dropped
#  B. one address (1.1.1.1) silent through an exit: the second one keeps it up; both silent: down
#  C. the provider's line out: nothing answers past the exits either - no switch, no reset, told in the log;
#     the exits come back with the line. A line whose check never answered does not hold a switch
#  E. a WARP exit through which only Cloudflare answers is told
. /tmp/lab-lib.sh
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
CL=$LAB_CL; D=9.9.9.9
cl() { ssh -i /etc/enodia-lab/client_ed25519 -y root@$CL "$@" 2>/dev/null </dev/null; }
st() { ubus call detour status | jsonfilter -e "$1"; }
act() { st '@.policies[@.name="vpn"].active'; }
up() { st "@.exits[@.name=\"$1\"].healthy"; }
sw() { st '@.switches'; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
fid() { conntrack -L -p icmp -s $CL -d $D -o id 2>/dev/null | sed -n 's/.*id=\([0-9]*\).*/\1/p' | sort | tr '\n' ' '; }
fmark() { conntrack -L -p icmp -s $CL -d $D 2>/dev/null | sed -n 's/.*mark=\([0-9]*\).*/\1/p' | head -1; }
# the exits' answers are blocked in their netns, the line's check at the router's output
block() { ip netns exec ex$1 nft add table ip t64; ip netns exec ex$1 nft add chain ip t64 in '{ type filter hook input priority -5; }'; ip netns exec ex$1 nft add rule ip t64 in iifname wgex ip daddr "$2" drop; }
unblock() { ip netns exec ex$1 nft delete table ip t64 2>/dev/null; }
lineout() { nft add table inet t64; nft add chain inet t64 out '{ type filter hook output priority -5; }'; nft add rule inet t64 out ip daddr 10.0.2.2 tcp dport 8765 drop; }
linein() { nft delete table inet t64 2>/dev/null; }
P1=$(uci -q get detour.warp.probe); HADD=$(uci -q get detour.vpn.dst)
cleanup() {
	unblock 1; unblock 2; linein; cl "killall ping"
	uci set detour.warp.probe="$P1"; uci -q delete detour.main.line_check; uci -q delete detour.main.probe_second; uci -q delete detour.main.probe_timeout
	for x in sbx xrx; do uci -q delete detour.$x.enabled; done
	uci -q delete detour.warp.warp; uci -q delete detour.warp.warp_check
	uci -q del_list detour.vpn.dst=$D; uci commit detour; ubus call detour reload >/dev/null
	[ -f /tmp/t64.pid ] && kill $(cat /tmp/t64.pid) 2>/dev/null; rm -rf /tmp/t64.pid /tmp/t64w
	ip -n ex1 addr del 1.1.1.1/32 dev lo 2>/dev/null
}
cleanup
# ex1 answers for 1.1.1.1 itself (HTTP), and at 10.200.1.2:8099 (the second address)
ip -n ex1 addr add 1.1.1.1/32 dev lo
mkdir -p /tmp/t64w; echo hi > /tmp/t64w/index.html
ip netns exec ex1 sh -c 'uhttpd -f -h /tmp/t64w -p 0.0.0.0:80 -p 0.0.0.0:8099 >/dev/null 2>&1 & echo $! > /tmp/t64.pid'
uci -q del_list detour.vpn.dst=$D; uci add_list detour.vpn.dst=$D
uci set detour.warp.probe='http://1.1.1.1/'; uci set detour.main.probe_timeout=4
uci -q delete detour.main.probe_second; uci add_list detour.main.probe_second='http://10.200.1.2:8099/'
uci -q delete detour.main.line_check; uci add_list detour.main.line_check='http://10.0.2.2:8765/'
for x in sbx xrx; do uci set detour.$x.enabled=0; done   # they answer past the test's blocks: the line would "work"
uci commit detour; ubus call detour reload >/dev/null
waitfor warp act 30 && ok "start: vpn on warp" || bad "precondition: $(act)"

echo "== A. going back keeps the open connections"
ifdown wgx1; waitfor alt act 25 || bad "no failover ($(act))"
conntrack -D -d $D >/dev/null 2>&1
cl "nohup ping -c 300 $D >/dev/null 2>&1 </dev/null &"; sleep 3
A0=$(fid); M0=$(fmark)
[ -n "$A0" ] && ok "a connection through alt (id $A0)" || bad "no flow"
m=$(lmark); ifup wgx1; waitfor warp act 40 && ok "back on warp" || bad "did not go back ($(act))"
sleep 2; [ "$(fid)" = "$A0" ] && [ "$(fmark)" = "$M0" ] && ok "the connection stayed on alt" || bad "flow: '$A0' $M0 -> '$(fid)' $(fmark)"
ifdown wgx2; waitfor false "up alt" 25; sleep 2
[ -n "$(fmark)" ] && [ "$(fmark)" != "$M0" ] && ok "alt went down: the connection moved to warp" || bad "after alt went down: mark '$(fmark)' (was $M0)"
ifup wgx2; waitfor true "up alt" 30; cl "killall ping"

echo "== B. the second address"
s0=$(sw); block 1 1.1.1.1; sleep 16
[ "$(up warp)" = true ] && [ "$(sw)" = "$s0" ] && ok "1.1.1.1 silent, the second address answers: still up, no switch" || bad "up=$(up warp) switches $s0 -> $(sw)"
unblock 1; sleep 3; m=$(lmark); block 1 '{ 1.1.1.1, 10.200.1.2 }'
waitfor alt act 60 && ok "both silent: down, the policy moved to alt" || bad "active: $(act)"
lwait $m 'exit warp: the line works' 40 && ok "why: $(lsince $m | grep -o 'exit warp: the line.*' | head -1)" || bad "no reason in the log"
unblock 1; waitfor warp act 40 || bad "did not come back"

echo "== C. the line out"
sleep 8; conntrack -D -d $D >/dev/null 2>&1; cl "nohup ping -c 300 $D >/dev/null 2>&1 </dev/null &"; sleep 3
A0=$(fid); s0=$(sw); m=$(lmark)
lineout; block 1 '{ 1.1.1.1, 10.200.1.2 }'; block 2 10.200.2.2
lwait $m 'line: no answer past the exits' 30 && ok "told: the line is out" || bad "the line's failure not noticed"
waitfor false "up warp" 50; waitfor false "up alt" 50; sleep 3
[ "$(act)" = warp ] && [ "$(sw)" = "$s0" ] && ok "every exit down: the policy stays, no switch" || bad "active $(act), switches $s0 -> $(sw)"
[ "$(st '@.wan')" = down ] && ok "status: wan down" || bad "wan: $(st '@.wan')"
linein; unblock 2; sleep 5   # the other exit first: the policy must wait for its own
unblock 1; waitfor true "up warp" 20; sleep 14
[ "$(act)" = warp ] && [ "$(sw)" = "$s0" ] && ok "the line is back: still warp, no switch" || bad "after: active $(act), switches $s0 -> $(sw)"
[ -n "$A0" ] && [ "$(fid)" = "$A0" ] && ok "the open connection lived through it" || bad "flow '$A0' -> '$(fid)'"
lsince $m | grep -q 'line: works again' && ok "told: works again" || bad "the return not told"

echo "== D. a line whose check never answered does not hold the switch"
uci -q delete detour.main.line_check; uci add_list detour.main.line_check='http://10.255.255.1:9/'; uci commit detour
/etc/init.d/detour restart; sleep 8; waitfor warp act 30 || bad "precondition: $(act)"
block 1 '{ 1.1.1.1, 10.200.1.2 }'
waitfor alt act 70 && ok "moved to alt" || bad "held: $(act)"
unblock 1

echo "== E. a WARP that reaches nothing but Cloudflare"
uci set detour.warp.warp=1; uci set detour.warp.warp_check=0; uci commit detour
/etc/init.d/detour restart; sleep 8; waitfor true "up warp" 30
m=$(lmark); block 1 10.200.1.2
lwait $m 'WARP warp: connected, but nothing outside Cloudflare' 300 && ok "told in the log" || bad "not noticed"
[ "$(up warp)" = true ] && [ "$(st '@.exits[@.name="warp"].outside')" = false ] && ok "status: up, outside false" || bad "up=$(up warp) outside=$(st '@.exits[@.name="warp"].outside')"
unblock 1; lwait $m 'outside Cloudflare answer again' 60 && ok "told when it is over" || bad "the return not told"
cleanup; sleep 3
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

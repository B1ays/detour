#!/bin/sh
# Stage 2/3 acceptance against the INSTALLED package (no hand-made rules):
# policy -> exit, domain via dnsmasq nftset, failover/fail-back, pin (A-11), all-down fail-closed,
# fw4 reload survival, reload in place keeps domain sets, router's own traffic, underlay exemption.
CL=192.168.1.145
cl() { ssh -y -i /root/.ssh/id_dropbear root@$CL "$@" 2>/dev/null; }
excnt() { ip netns exec ex$1 nft list chain ip exnat cnt 2>/dev/null | sed -n 's/.*packets \([0-9]*\).*/\1/p' | head -n1; }
# every leak counter (1.1.1.0/24 and the ifconfig.me addresses), summed
leak() { nft list chain inet labwatch post 2>/dev/null | sed -n 's/.*packets \([0-9]*\).*/\1/p' | awk '{s+=$1} END{print s+0}'; }
# kill-switch drops of exit 1, summed over the test: a rules reload flushes the chain and its counter (ksacc before each)
KS=0; ksnow() { nft list chain inet detour ks1 2>/dev/null | sed -n 's/.*packets \([0-9]*\).*/\1/p' | awk '{s+=$1} END{print s+0}'; }
ksacc() { KS=$((KS + $(ksnow))); }
# where a drop happened (the counter since the last reload): printed per section, not a check of its own
KSS=0; kssec() { _k=$(ksnow); [ "$_k" -gt "$KSS" ] && echo "  .. ks1 +$((_k - KSS)) before section $1"; KSS=$_k; }
probe() { cl "curl -s -m 6 -o /dev/null -w '%{http_code}' ${1:-https://1.1.1.1/cdn-cgi/trace}"; }
act() { ubus call detour status | jsonfilter -e '@.policies[@.name="vpn"].active'; }
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
expect() { if [ "$2" = "$3" ]; then ok "$1 ($2)"; else bad "$1: got '$2' want '$3'"; fi; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
# measure: run probe, report "http exitA+ exitB+ leak+"
meas() { a1=$(excnt 1); a2=$(excnt 2); l0=$(leak); r=$(probe "$1"); echo "$r $(( $(excnt 1) - a1 > 0 ? 1 : 0 )) $(( $(excnt 2) - a2 > 0 ? 1 : 0 )) $(( $(leak) - l0 ))"; }

echo "== setup: lab exits, detour config"
for N in 1 2; do lab tests/lab/l2-exit.sh $N >/dev/null 2>&1; uci set network.wgx$N.fwmark='0x10000000'; done
uci commit network; ifdown wgx1; ifdown wgx2; ifup wgx1; ifup wgx2
waitfor 2 "n=0; for N in 1 2; do ping -c 1 -W 1 -I wgx\$N 10.200.\$N.2 >/dev/null 2>&1 && n=\$((n+1)); done; echo \$n" 20 || echo "  .. a lab tunnel does not answer"
uci -q batch <<'U'
delete detour.warp
delete detour.alt
delete detour.vpn
set detour.warp=exit
set detour.warp.id=1
set detour.warp.iface=wgx1
set detour.warp.probe=10.200.1.2
set detour.alt=exit
set detour.alt.id=2
set detour.alt.iface=wgx2
set detour.alt.probe=10.200.2.2
set detour.vpn=policy
set detour.vpn.id=1
add_list detour.vpn.exit=warp
add_list detour.vpn.exit=alt
add_list detour.vpn.dst=1.1.1.0/24
add_list detour.vpn.dst=10.199.1.2
add_list detour.vpn.domain=ifconfig.me
commit detour
U
reload_config; waitfor warp act 30 || echo "  .. vpn not on warp yet: '$(act)'"
nft -f - <<'N'
table inet labwatch
delete table inet labwatch
table inet labwatch {
	set ifme { type ipv4_addr; }
	chain post {
		type filter hook postrouting priority 0;
		oifname "eth1" ip saddr 192.168.1.145 ip daddr { 1.1.1.0/24 } counter
		oifname "eth1" ip saddr 192.168.1.145 ip daddr @ifme counter
	}
}
N
expect "config clean" "$(detour check | tail -1 | grep -o "[0-9]* errors")" "0 errors"
expect "active exit" "$(act)" "warp"
conntrack -F >/dev/null 2>&1

# drops while the setup brings the exits up are the kill-switch at work, not a finding: counted from here on
KS=$((0 - $(ksnow))); KSS=$(ksnow)
kssec A; echo "== A. policy subnet -> warp (exit1), nothing via WAN"
expect "1.1.1.1 via exit1" "$(meas)" "200 1 0 0"
# seen now and then right after a fresh boot ("000 1 0 0": into exit1, no answer back): what the path looked like
if [ $FAIL = 1 ]; then
	echo "  -- diag: wgx1"; wg show wgx1 | grep -E 'endpoint|handshake|transfer'
	echo "  -- diag: routes"; ip route | grep -E '10\.199|10\.200|via 10\.0\.2\.2'; ip rule | grep -i detour
	echo "  -- diag: ex1"; ip netns exec ex1 curl -s -m 6 -o /dev/null -w 'ex1 -> 1.1.1.1: %{http_code}\n' https://1.1.1.1/
	echo "  -- diag: flows"; conntrack -L -d 1.1.1.1 2>/dev/null | head -5
	echo "  -- diag: again"; expect "1.1.1.1 via exit1 (second try)" "$(meas)" "200 1 0 0"
fi

kssec B; echo "== B. domain via dnsmasq nftset; AAAA suppressed"
A=$(cl "nslookup ifconfig.me 192.168.1.1" | awk '/^Address: [0-9.]+$/{print $2}' | head -n1)
nft add element inet labwatch ifme "{ $A }" 2>/dev/null
expect "dom4_p1 has $A" "$(nft list set inet detour dom4_p1 | grep -c "$A")" "1"
expect "AAAA suppressed" "$(cl "nslookup -type=AAAA ifconfig.me 192.168.1.1" | grep 'Address: [0-9a-f]*:' | grep -vcE 'Address: (::|100::)$')" "0"
expect "AAAA is the discard prefix, not the host itself" "$(cl "nslookup -type=AAAA ifconfig.me 192.168.1.1" | grep -c 'Address: 100::$')" "1"
# the router's own HTTPS to a policy domain (lists, subscriptions, notifications): with "::" curl reached
# its own uhttpd on [::]:443 and failed on the certificate (seen on the BE7000 with cdn.jsdelivr.net)
expect "router's own https to a policy domain uses IPv4" "$(curl -s -m 10 -o /dev/null -w '%{remote_ip}' https://ifconfig.me/ | grep -c '^[0-9.]*$')" "1"
# ifconfig.me answers through the lab's upstream (the PC, a Detour router with its own VPN): now and then a TLS
# handshake stalls there ("000 1 0 0": into exit1, nothing back) - one more try; a leak or a wrong exit fails at once
r=$(meas https://ifconfig.me/ip); [ "$r" = "000 1 0 0" ] && { echo "  .. ifconfig.me: no answer through exit1, once more"; sleep 2; r=$(meas https://ifconfig.me/ip); }
expect "ifconfig.me via exit1" "$r" "200 1 0 0"

kssec C; echo "== C. failover: ifdown wgx1"
t=$(date +%s); ifdown wgx1
waitfor alt act 15 && ok "switched to alt in $(( $(date +%s) - t )) s" || bad "no failover ($(act))"
expect "1.1.1.1 via exit2" "$(meas)" "200 0 1 0"

kssec C2; echo "== C2. server dead, tunnel interface still up (probe path, no hotplug)"
ifup wgx1; waitfor warp act 20 || bad "precondition: not back on warp ($(act))"; sleep 2
t=$(date +%s); ip -n ex1 link set wgex down
waitfor alt act 20 && ok "probe-path failover to alt in $(( $(date +%s) - t )) s (wgx1 still up: $(cat /sys/class/net/wgx1/operstate))" || bad "no probe-path failover ($(act))"
expect "1.1.1.1 via exit2, no leak" "$(meas)" "200 0 1 0"
ip -n ex1 link set wgex up; ip -n ex1 addr replace 10.200.1.2/30 dev wgex; ip -n ex1 route replace 192.168.1.0/24 dev wgex
waitfor warp act 25 && ok "server back -> warp" || bad "no return ($(act))"
ifdown wgx1; waitfor alt act 15 || true

kssec D; echo "== D. fail-back: ifup wgx1"
t=$(date +%s); ifup wgx1
waitfor warp act 20 && ok "back to warp in $(( $(date +%s) - t )) s" || bad "no fail-back ($(act))"
expect "1.1.1.1 via exit1" "$(meas)" "200 1 0 0"

kssec E; echo "== E. pin (A-11): manual choice holds while warp is healthy"
detour pin vpn alt >/dev/null; sleep 5
expect "pinned stays on alt" "$(act)" "alt"
expect "1.1.1.1 via exit2" "$(meas)" "200 0 1 0"
ifdown wgx2; waitfor warp act 15 && ok "pinned exit down -> auto (warp)" || bad "pinned down: $(act)"
ifup wgx2; waitfor alt act 20 && ok "pinned exit back -> alt again" || bad "no return to pin: $(act)"
detour unpin vpn >/dev/null; waitfor warp act 10 && ok "unpinned -> warp" || bad "unpin: $(act)"

kssec F; echo "== F. all exits down: fail-closed"
ifdown wgx1; ifdown wgx2; sleep 6
r=$(meas); expect "blocked, no leak" "${r%% *} ${r##* }" "000 0"
ifup wgx1; ifup wgx2; waitfor warp act 25 || true; sleep 2
r=$(meas); [ "$r" = "200 1 0 0" ] || { echo "  .. first try: $r act=$(act); retry in 3 s"; ubus call detour status | jsonfilter -e '@.events[*]' | tail -6; sleep 3; r=$(meas); }
expect "recovered" "$r" "200 1 0 0"

kssec G; echo "== G. fw4 reload does not touch our table"
fw4 reload >/dev/null 2>&1; sleep 1
expect "after fw4 reload" "$(meas)" "200 1 0 0"

kssec H; echo "== H. reload in place keeps dnsmasq-filled sets"
cl "nslookup ifconfig.me 192.168.1.1" >/dev/null   # something to keep
n0=$(nft list set inet detour dom4_p1 | grep -c expires)
[ "$n0" -gt 0 ] || bad "precondition: dom4_p1 is empty before the reload"
ksacc; KSS=0; uci add_list detour.vpn.dst=9.9.9.9; uci commit detour; reload_config
waitfor 1 "nft list set inet detour dst4_p1 | grep -c 9.9.9.9" 15 && ok "new dst applied" || bad "9.9.9.9 not in dst4_p1"
expect "dom4_p1 kept ($n0 entries)" "$(nft list set inet detour dom4_p1 | grep -c expires)" "$n0"
ksacc; KSS=0; uci del_list detour.vpn.dst=9.9.9.9; uci commit detour; reload_config
waitfor 0 "nft list set inet detour dst4_p1 | grep -c 9.9.9.9" 15

kssec I; echo "== I. router's own traffic follows the policy"
a1=$(excnt 1); c=$(curl -s -m 6 -o /dev/null -w '%{http_code}' https://1.1.1.1/cdn-cgi/trace)
expect "router -> 1.1.1.1 via exit1" "$c $(( $(excnt 1) - a1 > 0 ? 1 : 0 ))" "200 1"

kssec J; echo "== J. underlay: WG endpoint 10.199.1.2 is in the policy list, tunnel still up"
expect "wg fwmark" "$(wg show wgx1 fwmark)" "0x10000000"
hs=$(wg show wgx1 latest-handshakes | awk '{print $2}'); expect "handshake recent" "$(( $(date +%s) - hs < 180 ? 1 : 0 ))" "1"

kssec L; echo "== L. LAN DNS interception (client asks 8.8.8.8 directly) and DoT block"
nft flush set inet detour dom4_p1; killall -HUP dnsmasq; sleep 1
cl "nslookup ifconfig.me 8.8.8.8" >/dev/null
expect "dom4_p1 filled via redirected query" "$(nft list set inet detour dom4_p1 | grep -c expires)" "1"
dot() { nft list chain inet detour dotblock | grep -o 'packets [0-9]*' | awk '{print $2+0}' | head -n1; }
d0=$(dot)
cl "timeout 6 curl -s -m 4 telnet://9.9.9.9:853 </dev/null"; d1=$(dot)
expect "DoT :853 rejected" "$(( d1 > d0 ? 1 : 0 ))" "1"

kssec M; echo "== M. /etc/init.d/detour-fw restart: no leak window"
# one ssh session sends a request every ~0.2 s while the table is rebuilt (separate ssh calls were too slow to
# overlap the restarts); the restarts start once its requests are going out
l0=$(leak); a1=$(excnt 1)
cl "i=0; while [ \$i -lt 60 ]; do curl -s -m 1 -o /dev/null https://1.1.1.1/cdn-cgi/trace & sleep 0.2; i=\$((i+1)); done; wait" &
waitfor 1 "[ \$(excnt 1) -gt $a1 ] && echo 1" 15 || bad "precondition: the client's requests do not go out"
ksacc; KSS=0; for i in 1 2 3; do /etc/init.d/detour-fw restart; /etc/init.d/detour-fw reload; done; wait
expect "leaks during restart" "$(( $(leak) - l0 ))" "0"
expect "still routed" "$(meas)" "200 1 0 0"

kssec N; echo "== N. removed exit/policy: chains and sets are cleaned up"
uci -q batch <<'U'
set detour.tmpx=exit
set detour.tmpx.id=7
set detour.tmpx.iface=wgx2
set detour.tmpp=policy
set detour.tmpp.id=9
add_list detour.tmpp.exit=tmpx
add_list detour.tmpp.dst=203.0.113.0/24
commit detour
U
ksacc; KSS=0; reload_config
waitfor 4 "nft list table inet detour | grep -cE 'chain (exit7|ks7)|set (dst4_p9|dom4_p9)'" 20
expect "created" "$(nft list table inet detour | grep -cE 'chain (exit7|ks7)|set (dst4_p9|dom4_p9)')" "4"
uci delete detour.tmpx; uci delete detour.tmpp; uci commit detour; ksacc; KSS=0; reload_config
waitfor 0 "nft list table inet detour | grep -cE 'chain (exit7|ks7)|set (dst4_p9|dom4_p9)'" 20 && ok "removed" || bad "chains/sets of the removed exit/policy still there"
waitfor 0 "ip rule show | grep -c 'lookup detour_tmpx'" 20 && ok "its rule removed" || bad "the rule of tmpx still there"
expect "its table name released" "$(grep -c 'detour_tmpx' /etc/iproute2/rt_tables)" "0"
expect "no config/nft errors" "$(ubus call detour status | jsonfilter -e '@.errors[*]' | wc -l)" "0"

kssec L; echo "== L. the tables are named, the rules and tables of other programs are left alone"
NX=$(uci show detour | grep -c '=exit$')
expect "a named table per exit" "$(grep -c '[[:space:]]detour_' /etc/iproute2/rt_tables)" "$NX"
expect "a rule per exit, looking up its table" "$(ip rule show | grep -c 'lookup detour_')" "$NX"
# another program's rule at a priority of the old fixed range, with a mark in our bits, and its own table
ip rule add priority 11003 fwmark 0x7f0000/0xff0000 lookup 4242
ip route add unreachable default table 4242
ksacc; KSS=0; ubus call detour reload >/dev/null
expect "the other rule is kept" "$(ip rule show | grep -c '^11003:.*lookup 4242')" "1"
expect "its table is kept" "$(ip route show table 4242 | grep -c unreachable)" "1"
expect "our rules unchanged" "$(ip rule show | grep -c 'lookup detour_')" "$NX"
ip rule del priority 11003 lookup 4242; ip route flush table 4242
# the daemon and the CLI at once, one with an exit the other does not have: a rule outlived its table's name (t1b)
cat > /tmp/t2-race.uc <<'U'
import * as core from 'detour.core';
import * as net from 'detour.net';
const cfg = core.load();
if (ARGV[0] == 'more') push(cfg.exits, { name: 'racex', id: 250, device: 'racex', enabled: true });
for (let i = 0; i < 25; i++) net.sync_rules(cfg);
U
R="ucode -L /usr/share/ucode /tmp/t2-race.uc"
$R more & RP=$!; $R less; wait $RP; $R less; rm -f /tmp/t2-race.uc
expect "two at once: no rule left without its table" "$(ip rule show | grep -c 'fwmark 0xfa0000/')" "0"
expect "a rule per exit still" "$(ip rule show | grep -c 'lookup detour_')" "$NX"
# a command of the daemon while children of its event loop end: the answer is whole (it came back empty)
cat > /tmp/t2-loop.uc <<'U'
import * as uloop from 'uloop';
import * as core from 'detour.core';
uloop.init(); core.in_loop();
let n = 0, bad = 0, t;
t = uloop.timer(10, function() {
	for (let i = 1; i < 4; i++) uloop.process('/bin/sh', [ '-c', sprintf('i=0; while [ $i -lt %d ]; do i=$((i+1)); done', i * 300) ], {}, () => {});
	const w = 'i=0; while [ $i -lt 2000 ]; do i=$((i+1)); done; ', r = core.run(w + 'echo a; ' + w + 'echo b; exit 7');
	if (r.out != 'a\nb\n' || r.code != 7) bad++;
	if (++n >= 40) uloop.end(); else t.set(10);
});
uloop.run();
print(bad);
U
expect "40 commands while other children end: wrong answers" "$(ucode -L /usr/share/ucode /tmp/t2-loop.uc)" "0"; rm -f /tmp/t2-loop.uc

kssec K; echo "== K. kill-switch counters"
ksacc; KSS=0; expect "ks1 drops over the test" "$KS" "0"
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

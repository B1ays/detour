#!/bin/sh
# "Directly" is a kind of policy (action direct), next to the VPN ones and "Block": what it covers leaves the
# classification unmarked, so it goes through the provider and the policies below it never take it; placed below
# a VPN policy it no longer wins. Needs t2-routing's exits and its "vpn" policy (1.1.1.0/24 through warp = exit 1).
CL=192.168.1.145
cl() { ssh -y -i /root/.ssh/id_dropbear root@$CL "$@" 2>/dev/null; }
excnt() { ip netns exec ex$1 nft list chain ip exnat cnt 2>/dev/null | sed -n 's/.*packets \([0-9]*\).*/\1/p' | head -n1; }
leak() { nft list chain inet labwatch post 2>/dev/null | sed -n 's/.*packets \([0-9]*\).*/\1/p' | head -n1; }
. /tmp/lab-lib.sh
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
inset() { nft get element inet detour $1 "{ $2 }" >/dev/null 2>&1 && echo yes || echo no; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
# a list's state is written before its run ends (the sets, dnsmasq's restart, the flows reset): read once the run is over
st() { pgrep -f libexec/detour/lists-update >/dev/null && return; jsonfilter -i /tmp/detour/lists/$1.status -e "@.$2" 2>/dev/null; }
reload() { R=$(ubus call detour reload); echo "$R" | grep -q '"ok": true' || bad "reload: $R"; conntrack -F >/dev/null 2>&1; sleep 1; }
# an address from the client: its own packets through wgx1 (exit 1), through the WAN (eth1) - counted on the router before
# NAT, so the router's probes through exit 1 do not count; the curl must get an answer one way or the other
meas() { xwatch wgx1 $1; xwatch eth1 $1; a=$(xcnt wgx1 $1); l=$(xcnt eth1 $1)
	c=$(cl "curl -s -m 6 -o /dev/null -w '%{http_code}' https://$1/")
	[ -n "$c" ] && [ "$c" != 000 ] || { echo "no answer ($c)"; return; }
	echo "$(( $(xcnt wgx1 $1) - a > 0 ? 1 : 0 )) $(( $(xcnt eth1 $1) - l > 0 ? 1 : 0 ))"; }
# up to 3 tries (the first packets after a rules reload may still be in the WireGuard handshake): want <ip> <expected>
mwant() { M1=; for i in 1 2 3; do m=$(meas $1); [ -n "$M1" ] || M1=$m; [ "$m" = "$2" ] && return 0; done; return 1; }
cleanup() {
	for s in tdir tdl; do uci -q delete detour.$s; done
	uci -q delete detour.main.dns_policy; uci set detour.main.dns=off
	uci commit detour; ubus call detour reload >/dev/null
	nft delete table inet labwatch 2>/dev/null; xclear
}
cleanup
[ "$(uci -q get detour.vpn.id)" = 1 ] && [ -n "$(uci -q get detour.warp)" ] || { echo "needs t2-routing's config"; echo "RESULT: FAIL"; exit 1; }
# the lab exit behind warp (a namespace that counts what it carries) is gone after a reboot: as t2 makes it
if ! ip netns list | grep -q '^ex1'; then
	lab tests/lab/l2-exit.sh 1 >/dev/null 2>&1; uci set network.wgx1.fwmark='0x10000000'; uci commit network
	ifdown wgx1; ifup wgx1
fi
i=0; until [ "$(ubus call detour status | jsonfilter -e "@.exits[@.name='warp'].healthy")" = true ] || [ $i -ge 40 ]; do sleep 1; i=$((i + 1)); done
[ "$(ubus call detour status | jsonfilter -e "@.policies[@.name='vpn'].active")" = warp ] || bad "the vpn policy is not on warp: $(ubus call detour status | jsonfilter -e "@.policies[@.name='vpn']")"
nft -f - <<'N'
table inet labwatch
delete table inet labwatch
table inet labwatch {
	chain post {
		type filter hook postrouting priority 0;
		oifname "eth1" ip saddr 192.168.1.145 ip daddr { 1.1.1.0/24 } counter
	}
}
N
MAC=$(ip neigh show 192.168.1.145 | awk '{ for (i = 1; i < NF; i++) if ($i == "lladdr") print $(i + 1) }' | head -n1)
DID=1; while uci show detour | grep -q "\.id='$DID'$"; do DID=$((DID + 1)); done
echo "client $MAC, direct policy id $DID"

echo "== a direct policy above the VPN one: its address goes through the provider"
uci -q batch <<U
set detour.tdir=policy
set detour.tdir.id=$DID
set detour.tdir.action=direct
set detour.tdir.label='Напрямую'
add_list detour.tdir.dst=1.1.1.1
commit detour
U
uci reorder detour.tdir=0; uci commit detour
reload
mwant 1.1.1.1 "0 1" && ok "1.1.1.1: the WAN, not exit 1" || bad "1.1.1.1 above: $M1 (exit1 wan)"
mwant 1.1.1.2 "1 0" && ok "1.1.1.2 (only in the VPN policy): exit 1" || bad "1.1.1.2: $M1"
[ "$(ubus call detour status | jsonfilter -e "@.policies[@.name='tdir'].action")" = direct ] && ok "status: action direct" || bad "status"
R=$(ubus call detour site_explain '{"target":"1.1.1.1"}')
[ "$(echo "$R" | jsonfilter -e '@.goes.to')" = direct ] && [ "$(echo "$R" | jsonfilter -e '@.goes.policy')" = tdir ] \
	&& [ "$(echo "$R" | jsonfilter -e '@.matches[1].policy')" = vpn ] && ok "check a site: directly by tdir, the VPN policy lost" || bad "explain: $R"

echo "== below the VPN policy: the VPN policy takes it first"
uci reorder detour.tdir=99; uci commit detour
reload
mwant 1.1.1.1 "1 0" && ok "1.1.1.1: exit 1" || bad "1.1.1.1 below: $M1"
R=$(ubus call detour site_explain '{"target":"1.1.1.1"}'); [ "$(echo "$R" | jsonfilter -e '@.goes.to')" = exit ] && ok "check a site: through the VPN policy" || bad "explain below: $R"

echo "== a device in the direct policy: all its traffic directly, its IPv6 not refused"
uci -q delete detour.tdir.dst; uci add_list detour.tdir.device="$MAC"; uci commit detour
uci reorder detour.tdir=0; uci commit detour
reload
mwant 1.1.1.1 "0 1" && ok "the client's 1.1.1.1: the WAN" || bad "device: $M1"
nft list chain inet detour v6block | grep -q "dev_p$DID return" && ok "v6block: the device returns before the VPN rules" || bad "v6block: $(nft list chain inet detour v6block | grep "p$DID")"

echo "== a site: the policy's domain set, no AAAA suppression"
uci -q delete detour.tdir.device; uci add_list detour.tdir.domain=example.com; uci commit detour
reload
grep -q "nftset=/example.com/4#inet#detour#dom4_p$DID$" /tmp/dnsmasq.*.d/detour.conf && ok "dnsmasq: IPv4 set only" || bad "conf: $(grep example.com /tmp/dnsmasq.*.d/detour.conf)"
grep -q "address=/example.com/" /tmp/dnsmasq.*.d/detour.conf && bad "AAAA suppressed for a direct site" || ok "AAAA left alone"
A=$(cl "nslookup example.com 192.168.1.1" | awk '/^Address: [0-9.]+$/{print $2}' | head -n1)
[ -n "$A" ] && [ "$(inset dom4_p$DID $A)" = yes ] && ok "example.com ($A) in dom4_p$DID" || bad "dom4_p$DID: '$A'"

echo "== the site taken off the policy: its addresses leave the set at once, not after the timeout"
uci -q delete detour.tdir.domain; uci add_list detour.tdir.dst=192.0.2.1; uci commit detour
reload
# forgotten in the background (detour dom-forget), soon after the reload has answered
waitfor no "inset dom4_p$DID $A" 30 && ok "$A no longer in dom4_p$DID" || bad "$A still in dom4_p$DID"
R=$(ubus call detour site_explain '{"target":"example.com"}')
[ "$(echo "$R" | jsonfilter -e '@.goes.policy')" != tdir ] && ok "the check no longer names the policy" || bad "site_explain: $(echo "$R" | head -c 300)"
logread | tail -30 | grep -q 'domains taken off a policy: 1, their addresses forgotten' && ok "logged" || bad "no log line"

echo "== a site the policy's list still has stays in its set; so does one a top-level parent keeps"
uci -q batch <<U
set detour.tdl=list
set detour.tdl.policy=tdir
add_list detour.tdl.url=http://10.0.2.2:8765/tests/stub/lists/domains.txt
del_list detour.tdir.dst=192.0.2.1
add_list detour.tdir.domain=example.com
commit detour
U
reload
waitfor true "st tdl ok" 60 && grep -qx example.com /tmp/detour/lists/tdl.data && ok "the list has example.com" || bad "list tdl: $(cat /tmp/detour/lists/tdl.status 2>/dev/null)"
A=$(cl "nslookup example.com 192.168.1.1" | awk '/^Address: [0-9.]+$/{print $2}' | head -n1)
[ -n "$A" ] && [ "$(inset dom4_p$DID $A)" = yes ] && ok "example.com ($A) in dom4_p$DID" || bad "dom4_p$DID: '$A'"
uci del_list detour.tdir.domain=example.com; uci add_list detour.tdir.dst=192.0.2.1; uci commit detour
reload; sleep 8
[ "$(inset dom4_p$DID $A)" = yes ] && ok "taken off by hand, still in the list: $A stays" || bad "$A forgotten although the list has it"
logread | tail -30 | grep -q 'domains taken off a policy: 1 (1 still in its lists, kept)' && ok "logged as kept" || bad "log: $(logread | grep 'taken off' | tail -1)"
uci -q delete detour.tdl; uci -q batch <<U
add_list detour.tdir.domain=example.com
add_list detour.tdir.domain=com
commit detour
U
reload
cl "nslookup example.com 192.168.1.1" >/dev/null
waitfor yes "inset dom4_p$DID $A" 15 || true
# the last such line, not their count: the log ring drops old lines (dnsmasq restarts write many)
n0=$(logread | grep 'domains taken off a policy' | tail -1)
uci del_list detour.tdir.domain=example.com; uci commit detour
reload; sleep 8
[ "$(inset dom4_p$DID $A)" = yes ] && ok "\"com\" in the policy keeps example.com's $A" || bad "$A forgotten although \"com\" is in the policy"
[ "$(logread | grep 'domains taken off a policy' | tail -1)" = "$n0" ] && ok "nothing forgotten" || bad "forgotten: $(logread | grep 'taken off' | tail -1)"
uci del_list detour.tdir.domain=com; uci commit detour; reload

echo "== not a policy for the router's DNS, no 'no valid exit'"
uci set detour.main.dns=tunnel; uci set detour.main.dns_policy=tdir; uci commit detour
detour check 2>&1 | grep -q "dns_policy \"tdir\" is not a valid policy" && ok "dns_policy refuses a direct policy" || bad "dns_policy: $(detour check 2>&1 | head -3)"
detour check 2>&1 | grep -q "policy tdir: no valid exit" && bad "a direct policy reported without exits" || ok "no exit is not an error for it"

echo "== cleanup"
cleanup
[ -z "$(uci -q get detour.tdir)" ] && ! nft list table inet detour | grep -q "_p$DID " && ok "removed, its sets gone" || bad "left"
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

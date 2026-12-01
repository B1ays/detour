#!/bin/sh
# A policy spread over its exits (balance): 256 buckets of a hash of the key given out by weight (rendezvous hashing).
# Each address (key dst) through one exit, the same every time; weights set the shares; an exit that fails gives only
# its buckets to the others and takes exactly those back when it works; the key "conn" spreads one address too; a pin
# takes everything.
CL=192.168.1.145
cl() { ssh -y -i /root/.ssh/id_dropbear root@$CL "$@" 2>/dev/null; }
. /tmp/lab-lib.sh
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
sp() { ubus call detour status | jsonfilter -e '@.policies[@.name="vpn"].spread[*]' | tr '\n' ' '; }
share() { ubus call detour status | jsonfilter -e "@.policies[@.name=\"vpn\"].shares.$1"; }
# the client's flows to 198.18.0.x: "<address>:<port> <exit>" (the exit its mark says)
flows() { ubus call detour connections '{"ip":"192.168.1.145"}' | ucode -l fs -e 'let j = json(fs.stdin.read("all")); for (let x in j.items ?? []) if (match(x.dst, /^198\.18\.0\./)) print(x.dst, " ", x.exit_label ?? "-", "\n");' | sort -u; }
send() { cl "for i in $(seq -s ' ' $1 $2); do nc -w 1 198.18.0.\$i 80 </dev/null >/dev/null 2>&1 & done; wait"; }
fresh() { conntrack -D -d 198.18.0.0/24 >/dev/null 2>&1; true; }
hw() { ubus call detour status | jsonfilter -e '@.exits[@.name="warp"].healthy' -e '@.exits[@.name="alt"].healthy' | tr '\n' ' '; }
apply() { uci commit detour; ubus call detour reload >/dev/null; sleep 3; }
cleanup() {
	for o in balance balance_key exit_weight; do uci -q delete detour.vpn.$o; done
	uci -q del_list detour.vpn.dst=198.18.0.0/24; uci commit detour
	ubus call detour unpin '{"policy":"vpn"}' >/dev/null 2>&1; ifup wgx1; ifup wgx2
	ubus call detour reload >/dev/null; fresh
}
cleanup
# the tests before bounce the tunnels: both must work (and keep working) before the shares are counted
waitfor "true true " hw 90; sleep 5
uci set detour.vpn.balance=1; uci set detour.vpn.balance_key=dst; uci add_list detour.vpn.dst=198.18.0.0/24; apply

echo "== 256 buckets, by the address"
waitfor "warp alt " sp 30 && ok "spread over warp and alt (shares $(share warp)% / $(share alt)%)" || bad "spread: '$(sp)'"
R=$(nft list chain inet detour pol1)
echo "$R" | grep -q 'jhash ip daddr mod 256 seed 0x6465746f vmap' && [ "$(echo "$R" | grep -o 'goto exit' | wc -l)" = 256 ] && ok "pol1: 256 buckets by ip daddr" || bad "pol1: $(echo "$R" | head -c 300)"
send 1 40; sleep 2
F=$(flows); nw=$(echo "$F" | grep -c ' warp$'); na=$(echo "$F" | grep -c ' alt$')
[ "$nw" -ge 8 ] && [ "$na" -ge 8 ] && ok "40 addresses: $nw through warp, $na through alt" || bad "split: warp $nw alt $na"
[ "$(echo "$F" | awk '{print $1}' | sort | uniq -d | wc -l)" = 0 ] && ok "each address through one exit" || bad "an address on both"
B1=$F

echo "== an exit fails: only its addresses move, and they come back to it"
ifdown wgx1
waitfor "alt " sp 20 && ok "spread: alt alone" || bad "spread: '$(sp)'"
sleep 1
[ "$(flows | grep -c ' warp$')" = 0 ] && ok "the flows through warp are reset" || bad "warp flows left"
fresh; send 1 40; sleep 2
[ "$(flows | grep -c ' warp$')" = 0 ] && ok "everything through alt meanwhile" || bad "warp used while down"
ifup wgx1
waitfor "warp alt " sp 60 && ok "warp works again" || bad "back: '$(sp)'"
fresh; send 1 40; sleep 2
F2=$(flows)
moved=$(echo "$B1" | while read a x; do echo "$F2" | grep -q "^$a " && ! echo "$F2" | grep -qx "$a $x" && echo "$a"; done)
[ -z "$moved" ] && ok "every address back on the exit it had before the failure" || bad "moved: $moved"

echo "== weights"
uci add_list detour.vpn.exit_weight=warp=3; apply
# 3:1 is 75%, give or take what 256 buckets and a hash allow
sleep 4; s=$(share warp)
[ -n "$s" ] && [ "$s" -ge 65 ] && [ "$s" -le 85 ] && ok "warp ×3: $s% / alt $(share alt)%" || bad "shares: warp $s alt $(share alt)"
nw=$(nft list chain inet detour pol1 | grep -o 'goto exit1' | wc -l)
[ "$nw" -ge 170 ] && [ "$nw" -le 215 ] && ok "$nw of 256 buckets to warp" || bad "buckets of warp: $nw"
uci -q delete detour.vpn.exit_weight; apply

echo "== the key"
uci -q delete detour.vpn.balance_key; apply
nft list chain inet detour pol1 | grep -q 'jhash ip saddr . ip daddr mod 256' && ok "default: by device and site" || bad "key: $(nft list chain inet detour pol1 | head -c 200)"
uci set detour.vpn.balance_key=conn; apply
nft list chain inet detour pol1 | grep -q 'jhash ip saddr . ip daddr . th sport . th dport mod 256' && ok "by connection" || bad "conn key"
fresh; cl "for i in \$(seq 1 30); do nc -w 1 198.18.0.7 80 </dev/null >/dev/null 2>&1 & done; wait"; sleep 2
c=$(ubus call detour connections '{"ip":"192.168.1.145"}' | ucode -l fs -e 'let j = json(fs.stdin.read("all")); for (let x in j.items ?? []) if (x.dst == "198.18.0.7") print(x.exit_label ?? "-", "\n");' | sort | uniq -c | wc -l)
[ "$c" = 2 ] && ok "one address, 30 connections: through both exits" || bad "one address went through $c exit(s)"
uci set detour.vpn.balance_key=dst; apply

echo "== a pin takes everything"
ubus call detour pin '{"policy":"vpn","exit":"alt"}' >/dev/null
waitfor "alt " sp 10 && nft list chain inet detour pol1 | grep -q 'jump exit2' && ! nft list chain inet detour pol1 | grep -q jhash && ok "pinned alt: alone" || bad "pin: '$(sp)'"
ubus call detour unpin '{"policy":"vpn"}' >/dev/null
waitfor "warp alt " sp 10 && ok "unpinned: shared again" || bad "unpin: '$(sp)'"

echo "== in order again"
uci -q delete detour.vpn.balance; apply
[ -z "$(sp)" ] && ! nft list chain inet detour pol1 | grep -q jhash && ok "balance off: one exit, no spread" || bad "after off: '$(sp)'"

cleanup
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

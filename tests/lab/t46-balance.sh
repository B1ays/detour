#!/bin/sh
# A policy spread over its exits (balance): every working exit takes a share - each address through one of them, the
# same one every time; an exit that fails leaves the set (its flows reset, its addresses go to the others) and comes
# back when it works; a pin takes everything.
CL=192.168.1.145
cl() { ssh -y -i /root/.ssh/id_dropbear root@$CL "$@" 2>/dev/null; }
. /tmp/lab-lib.sh
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
sp() { ubus call detour status | jsonfilter -e '@.policies[@.name="vpn"].spread[*]' | tr '\n' ' '; }
# the client's flows to 198.18.0.x: "<address> <exit>" (the exit its mark says)
flows() { ubus call detour connections '{"ip":"192.168.1.145"}' | ucode -l fs -e 'let j = json(fs.stdin.read("all")); for (let x in j.items ?? []) if (match(x.dst, /^198\.18\.0\./)) print(x.dst, " ", x.exit_label ?? "-", "\n");' | sort -u; }
send() { cl "for i in $(seq -s ' ' $1 $2); do nc -w 1 198.18.0.\$i 80 </dev/null >/dev/null 2>&1 & done; wait"; }
cleanup() {
	uci -q delete detour.vpn.balance; uci -q del_list detour.vpn.dst=198.18.0.0/24; uci commit detour
	ubus call detour unpin '{"policy":"vpn"}' >/dev/null 2>&1; ifup wgx1; ifup wgx2
	ubus call detour reload >/dev/null; conntrack -D -d 198.18.0.0/24 >/dev/null 2>&1; true
}
cleanup
uci set detour.vpn.balance=1; uci add_list detour.vpn.dst=198.18.0.0/24; uci commit detour; ubus call detour reload >/dev/null

echo "== both exits take a share"
# the tests before bounce the tunnels: both must work (and keep working) before the shares are counted
hw() { ubus call detour status | jsonfilter -e '@.exits[@.name="warp"].healthy' -e '@.exits[@.name="alt"].healthy' | tr '\n' ' '; }
waitfor "true true " hw 90; sleep 5
waitfor "warp alt " sp 30 && ok "spread over warp and alt" || bad "spread: '$(sp)'"
nft list chain inet detour pol1 | grep -q 'jhash ip daddr mod 2 seed 0x6465746f vmap { 0 : goto exit1, 1 : goto exit2 }' && ok "pol1: jhash over 2 exits" || bad "pol1: $(nft list chain inet detour pol1)"
send 1 24; sleep 2
F=$(flows)
nw=$(echo "$F" | grep -c ' warp$'); na=$(echo "$F" | grep -c ' alt$')
[ "$nw" -ge 3 ] && [ "$na" -ge 3 ] && ok "24 addresses: $nw through warp, $na through alt" || bad "split: warp $nw alt $na: $F"
[ "$(echo "$F" | awk '{print $1}' | sort | uniq -d | wc -l)" = 0 ] && ok "each address through one exit" || bad "an address on both: $(echo "$F" | awk '{print $1}' | sort | uniq -d)"
B1=$(echo "$F" | grep -E '^198\.18\.0\.[1-8] ')
conntrack -D -d 198.18.0.0/24 >/dev/null 2>&1; send 1 8; sleep 2
F2=$(flows | grep -E '^198\.18\.0\.[1-8] ')
# each address seen both times has the same exit (an nc that lost the race is simply not counted)
moved=$(echo "$B1" | while read a x; do echo "$F2" | grep -q "^$a " && ! echo "$F2" | grep -qx "$a $x" && echo "$a"; done)
[ -n "$B1" ] && [ -z "$moved" ] && ok "the same addresses again: the same exits" || bad "moved: $moved ($(echo "$F2" | tr '\n' ';') / was $(echo "$B1" | tr '\n' ';'))"

echo "== an exit fails: its addresses go to the other, its flows are reset"
send 1 24; sleep 1
ifdown wgx1
waitfor "alt " sp 20 && ok "spread: alt alone" || bad "spread: '$(sp)'"
sleep 1
[ "$(flows | grep -c ' warp$')" = 0 ] && ok "the flows through warp are reset" || bad "warp flows left: $(flows | grep ' warp$' | head -3)"
send 1 24; sleep 2
[ "$(flows | grep -c ' warp$')" = 0 ] && [ "$(flows | grep -c ' alt$')" -ge 20 ] && ok "every address through alt now" || bad "after: $(flows | awk '{print $2}' | sort | uniq -c | tr '\n' ' ')"
ifup wgx1
waitfor "warp alt " sp 40 && ok "warp works again: it takes its share" || bad "back: '$(sp)'"

echo "== a pin takes everything"
ubus call detour pin '{"policy":"vpn","exit":"alt"}' >/dev/null
waitfor "alt " sp 10 && nft list chain inet detour pol1 | grep -q 'jump exit2' && ! nft list chain inet detour pol1 | grep -q jhash && ok "pinned alt: alone" || bad "pin: '$(sp)' $(nft list chain inet detour pol1 | grep -v -e '{' -e '}')"
ubus call detour unpin '{"policy":"vpn"}' >/dev/null
waitfor "warp alt " sp 10 && ok "unpinned: shared again" || bad "unpin: '$(sp)'"

echo "== in order again"
uci -q delete detour.vpn.balance; uci commit detour; ubus call detour reload >/dev/null; sleep 3
[ -z "$(sp)" ] && ! nft list chain inet detour pol1 | grep -q jhash && ok "balance off: one exit, no spread" || bad "after off: '$(sp)'"

cleanup
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

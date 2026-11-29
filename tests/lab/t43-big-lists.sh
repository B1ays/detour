#!/bin/sh
# Big lists (ruslik-router: ~140 000 ranges) must slow neither the router's DNS nor a policy switch. Changing an
# element of any set or map makes nft read the elements of every interval set first (seconds with big lists): the
# address lists are hash sets per prefix length, and a switch rewrites the policy's chain. Measured: adding an
# address to a domain set (dnsmasq does it for every answer) and the time of a pin (it switches in the call).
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
n=$(lcount 4 43)
[ "$n" -ge 59000 ] && ok "lst4_p43_*: $n addresses" || bad "lst4_p43_* hold $n addresses"
waitfor warp active 20 && ok "the policy goes through warp" || bad "active: '$(active)'"

echo "== an address added to a domain set (what dnsmasq does for every answer of a domain list)"
t0=$(ms); nft add element inet detour dom4_p43 '{ 192.0.2.43 }'; t1=$(ms)
d=$(( (t1 - t0) * 10 ))
[ $d -lt 500 ] && ok "added in $d ms" || bad "adding to dom4_p43 took $d ms (dnsmasq would wait as long for every address)"
nft delete element inet detour dom4_p43 '{ 192.0.2.43 }' 2>/dev/null
[ "$(inlist 43 198.18.5.6)" = yes ] && [ "$(inlist 43 198.18.5.7)" = no ] && ok "lookups: 198.18.5.6 in the list, 198.18.5.7 not" || bad "inlist: $(inlist 43 198.18.5.6) $(inlist 43 198.18.5.7)"

echo "== the site check with big lists (it looked each prefix length's set up with nft: seconds each)"
t0=$(date +%s); R=$(ubus -t 60 call detour site_explain '{"target":"198.18.5.6"}'); t1=$(date +%s)
echo "$R" | grep -q '"address_list"' && echo "$R" | grep -q '"t43l"' && ok "198.18.5.6: address list t43l, in $((t1 - t0)) s" || bad "site_explain: $(echo "$R" | head -c 400)"
[ $((t1 - t0)) -le 5 ] || bad "the site check took $((t1 - t0)) s"
R=$(ubus -t 60 call detour site_explain '{"target":"198.18.5.7"}')
echo "$R" | grep -q '"address_list"' && bad "198.18.5.7 is not in the list: $(echo "$R" | head -c 300)" || ok "198.18.5.7: not in the list"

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

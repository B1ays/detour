#!/bin/sh
# A balanced policy that follows the speed of its exits (balance_adapt): warp is held to about 8 Mbit/s (a policer on
# what comes in through wgx1), the speed tests show it, and warp's share falls - but not below a tenth; without the
# limit it rises again; with adapt off the weights alone split. The download: build/lab/big.bin of the checkout the
# feed serves (60 MB of anything, not in git: dd if=/dev/urandom of=build/lab/big.bin bs=1M count=60).
. /tmp/lab-lib.sh
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
until_true() { i=0; while [ $i -lt $2 ]; do eval "$1" && return 0; sleep 1; i=$((i+1)); done; return 1; }
st() { ubus call detour status; }
share() { st | jsonfilter -e "@.policies[@.name=\"vpn\"].shares.$1"; }
speed() { st | jsonfilter -e "@.exits[@.name=\"$1\"].speed.$2"; }
hw() { st | jsonfilter -e '@.exits[@.name="warp"].healthy' -e '@.exits[@.name="alt"].healthy' | tr '\n' ' '; }
apply() { uci commit detour; ubus call detour reload >/dev/null; sleep 3; }
# about $1 MB/s in through wgx1 (the rest dropped: TCP slows down to it)
shape() {
	nft delete table inet labshape 2>/dev/null
	[ -n "$1" ] && nft -f - <<EOF
table inet labshape {
	chain in {
		type filter hook prerouting priority -300
		iifname "wgx1" limit rate over $1 mbytes/second drop
	}
}
EOF
	true
}
cleanup() {
	for o in balance balance_adapt balance_test exit_weight; do uci -q delete detour.vpn.$o; done
	uci -q delete detour.main.speed_url; uci -q delete detour.main.adapt_hold; uci commit detour
	shape; ubus call detour reload >/dev/null
}
BIG=http://10.0.2.2:8765/build/lab/big.bin
[ "$(curl -s -I -o /dev/null -w '%{http_code}' $BIG)" = 200 ] || { echo "  FAIL no $BIG on the PC (see the top of this file)"; echo "RESULT: FAIL"; exit 1; }
cleanup
waitfor "true true " hw 90; sleep 5
uci set detour.main.speed_url=$BIG; uci set detour.main.adapt_hold=30
uci set detour.vpn.balance=1; uci set detour.vpn.balance_adapt=1; uci set detour.vpn.balance_test=1
L0=$(logread | grep -c 'policy vpn: the shares follow the speed')
shape 1; apply

echo "== a slow exit"
# (a speed of an earlier run may be known: warp's must come down to what the limit lets through)
until_true '[ "$(speed warp src)" = test ] && [ "$(speed alt src)" = test ] && [ "$(speed warp mbps | cut -d. -f1)" -lt 20 ]' 150 && ok "tested: warp $(speed warp mbps | cut -c1-5) Mbit/s, alt $(speed alt mbps | cut -c1-5) Mbit/s" || bad "tests: warp '$(speed warp src)' $(speed warp mbps), alt '$(speed alt src)'"
until_true 's=$(share warp); [ -n "$s" ] && [ "$s" -lt 35 ]' 90 && ok "warp's share fell: $(share warp)% / alt $(share alt)%" || bad "shares: warp $(share warp) alt $(share alt)"
s=$(share warp); [ -n "$s" ] && [ "$s" -ge 7 ] && ok "warp keeps at least a tenth ($s%)" || bad "floor: $s"
[ "$(logread | grep -c 'policy vpn: the shares follow the speed')" -gt "$L0" ] && ok "told in the log" || bad "no event"
w=$(st | jsonfilter -e '@.policies[@.name="vpn"].adapt_weights.warp'); a=$(st | jsonfilter -e '@.policies[@.name="vpn"].adapt_weights.alt')
[ -n "$w" ] && [ -n "$a" ] && [ "$w" -lt "$a" ] && ok "weights from the speed: warp $w, alt $a" || bad "weights: '$w' '$a'"
n=$(nft list chain inet detour pol1 | grep -o 'goto exit' | wc -l)
[ "$n" = 256 ] && ok "still 256 buckets" || bad "buckets: $n"

echo "== the same speed: the shares stay"
s1=$(share warp); sleep 40; s2=$(share warp)
[ "$s1" = "$s2" ] && ok "unchanged over the next tests ($s2%)" || bad "moved: $s1 -> $s2"
ubus call detour reload >/dev/null; sleep 3
s3=$(share warp); [ "$s3" = "$s2" ] && ok "a reload keeps them ($s3%)" || bad "after a reload: $s2 -> $s3"

echo "== fast again"
shape
until_true 's=$(share warp); [ -n "$s" ] && [ "$s" -ge 40 ]' 180 && ok "warp's share back: $(share warp)% (warp $(speed warp mbps) Mbit/s)" || bad "shares: warp $(share warp) alt $(share alt), warp $(speed warp mbps) Mbit/s"

echo "== adapt off: the weights alone"
uci -q delete detour.vpn.balance_adapt; uci -q delete detour.vpn.balance_test; apply
s=$(share warp); [ -n "$s" ] && [ "$s" -ge 40 ] && [ "$s" -le 60 ] && ok "even again: $s% / $(share alt)%" || bad "shares: $s"
[ -z "$(st | jsonfilter -e '@.policies[@.name="vpn"].adapt_weights')" ] && ok "no speed weights" || bad "speed weights left"

cleanup
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

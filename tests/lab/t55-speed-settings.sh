#!/bin/sh
# Settings of the speed test (detourd SPEED_SOURCES, speed_urls, speed_n, speed_t): an own address (custom), an
# older speed_url without a source still taken, downloads at once and the length, a chosen company (no own address
# then), an unknown source: the default (Cloudflare).
. /tmp/lab-lib.sh
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
cleanup() { for o in speed_source speed_url speed_streams speed_time; do uci -q delete detour.main.$o; done; uci commit detour; }
cleanup
BIG=$(wget -qO- http://10.0.2.2:8765/feed/ | grep -o 'xray-core-[^"]*\.apk' | head -n1)
[ -n "$BIG" ] || bad "precondition: no big file in the PC's feed"
U=http://10.0.2.2:8765/feed/$BIG
sp() { ubus -t 60 call detour exit_speed '{"name":"sbx"}'; }

echo "== an own address, 2 downloads, 6 s"
uci set detour.main.speed_source=custom; uci set detour.main.speed_url=$U; uci set detour.main.speed_streams=2; uci set detour.main.speed_time=6; uci commit detour
R=$(sp)
[ "$(echo "$R" | jsonfilter -e '@.ok')" = true ] && ok "measured: $(echo "$R" | jsonfilter -e '@.mbps') Mbit/s" || bad "speed: $R"
[ "$(echo "$R" | jsonfilter -e '@.host')" = 10.0.2.2 ] && ok "from the own address" || bad "host: $(echo "$R" | jsonfilter -e '@.host')"
[ "$(echo "$R" | jsonfilter -e '@.streams')" = 2 ] && ok "2 downloads at once" || bad "streams: $(echo "$R" | jsonfilter -e '@.streams')"
s=$(echo "$R" | jsonfilter -e '@.s'); [ "${s%.*}" -ge 5 ] && [ "${s%.*}" -le 7 ] && ok "about 6 s ($s)" || bad "length: $s"

echo "== older settings: speed_url without a source"
uci -q delete detour.main.speed_source; uci -q delete detour.main.speed_streams; uci -q delete detour.main.speed_time; uci commit detour
R=$(sp)
[ "$(echo "$R" | jsonfilter -e '@.host')" = 10.0.2.2 ] && ok "still the own address" || bad "host: $(echo "$R" | jsonfilter -e '@.host')"
[ "$(echo "$R" | jsonfilter -e '@.streams')" = 4 ] && ok "4 downloads by default" || bad "streams: $(echo "$R" | jsonfilter -e '@.streams')"

echo "== a preset source: the own address is not used"
uci set detour.main.speed_source=selectel; uci set detour.main.speed_time=5; uci commit detour
R=$(sp); h=$(echo "$R" | jsonfilter -e '@.host')
[ "$h" != 10.0.2.2 ] && ok "not the own address ($(echo "$R" | jsonfilter -e '@.ok') ${h:-no source answered})" || bad "own address used with a preset"
echo "$R" | jsonfilter -e '@.host' | grep -qx 'speedtest.selectel.ru' || [ "$(echo "$R" | jsonfilter -e '@.ok')" = false ] && ok "Selectel or nothing" || bad "host: $h"
uci set detour.main.speed_source=bogus; uci commit detour
R=$(sp); [ "$(echo "$R" | jsonfilter -e '@.host')" = speed.cloudflare.com ] && ok "an unknown source: Cloudflare (the default)" || bad "bogus: $R"
uci -q delete detour.main.speed_source; uci -q delete detour.main.speed_url; uci commit detour
R=$(sp); [ "$(echo "$R" | jsonfilter -e '@.host')" = speed.cloudflare.com ] && ok "nothing set: Cloudflare" || bad "default: $R"

cleanup
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

#!/bin/sh
# Stage 5 exit diagnosis and its actions: a WireGuard exit connected through another exit (its tunnel's mark takes
# that exit's table: the handshake goes into sbtun), a circle and removing the exit others ride refused; the exit it
# rides down -> "via_down" offering "directly"; a try kept when the exit then answers, put back when it does not;
# a try the daemon did not finish undone at its start; TLS fragmentation rendered into the Xray config.
. /tmp/lab-lib.sh
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
hl() { ubus call detour status | jsonfilter -e "@.exits[@.name=\"$1\"].healthy"; }
txb() { cat /sys/class/net/$1/statistics/tx_bytes 2>/dev/null || echo 0; }
fwm() { wg show wgx1 fwmark; }
viaw() { uci -q get detour.warp.via; }
tstate() { ubus call detour exit_try_state "{\"name\":\"$1\"}" | jsonfilter -e '@.state'; }
cleanup() {
	uci -q delete detour.warp.via; uci -q delete detour.xr.fragment; uci set detour.sb.enabled=1; uci commit detour
	rm -f /etc/detour/try.json; /etc/init.d/detour reload
}
lab tests/lab/restart-sb.sh >/dev/null 2>&1
for N in 1 2; do lab tests/lab/l2-exit.sh $N >/dev/null 2>&1; done
cleanup; ifup wgx1; ifup wgx2
waitfor true "hl sbx" 60 && waitfor true "hl warp" 60 || echo "  .. the lab exits are not up"
SBX=$(uci get detour.sbx.id)
WANT=$(printf '0x%x' $(( 0x10000000 | (SBX << 16) )))

echo "== a WireGuard exit through another exit"
R=$(ubus call detour exit_set_via '{"name":"warp","via":"sbx"}')
[ "$(viaw)" = sbx ] && ok "warp: via sbx in its section" || bad "set_via: $R"
waitfor $WANT fwm 15 && ok "the tunnel's mark: $WANT (underlay + exit sbx)" || bad "mark: $(fwm), want $WANT"
[ "$(uci -q get network.wgx1.fwmark)" = $WANT ] && ok "kept in network UCI" || bad "uci fwmark: $(uci -q get network.wgx1.fwmark)"
# a new handshake (the interface started again from UCI): it goes into sing-box's tun
ifup wgx1; sleep 3
a=$(txb sbtun)
waitfor 1 "ping -I wgx1 -c 1 -W 2 10.200.1.2 >/dev/null 2>&1 && echo 1" 20 && ok "the tunnel answers through sbx" || bad "no answer through the tunnel"
[ $(( $(txb sbtun) - a )) -gt 0 ] && ok "its packets went into sbtun (+$(( $(txb sbtun) - a )) bytes)" || bad "nothing into sbtun"
[ "$(fwm)" = $WANT ] && ok "the mark stays after the interface started again" || bad "mark after ifup: $(fwm)"
ubus call detour exit_set_via '{"name":"sbx","via":"warp"}' | grep -q circle && ok "a circle refused" || bad "circle accepted"
ubus call detour exit_remove '{"name":"sbx"}' | grep -q 'connect through it' && ok "removing the exit warp rides refused" || bad "remove not refused"
[ "$(uci -q get detour.sbx)" = exit ] || { bad "sbx is gone"; exit 1; }
D=$(ubus call detour exit_diag '{"name":"warp"}')
[ "$(echo "$D" | jsonfilter -e '@.via')" = sbx ] && ok "diag knows it rides sbx ($(echo "$D" | jsonfilter -e '@.verdict'))" || bad "diag: $D"

echo "== the exits it could connect through: a choice, ranked"
# sbx's server (plain HTTP on 10.199.1.2): kernel tunnels test a TCP connection to it, proxy exits cannot
D=$(ubus call detour exit_diag '{"name":"xrx"}')
n=$(echo "$D" | jsonfilter -e '@.vias[*].name' | wc -l)
[ "$n" -ge 2 ] && ok "$n exits offered ($(echo "$D" | jsonfilter -e '@.vias[*].name' | tr '\n' ' '))" || bad "vias: $D"
[ "$(echo "$D" | jsonfilter -e '@.vias[0].checked')" = true ] && ok "the first one checked ($(echo "$D" | jsonfilter -e '@.vias[0].ms') ms)" || bad "first not checked: $D"
echo "$D" | jsonfilter -e '@.vias[*].name' | grep -qx warp && ok "warp (riding sbx) still offered for xrx" || bad "warp missing"
[ "$(echo "$D" | jsonfilter -e '@.vias[@.name="warp"].chained')" = true ] && ok "warp marked as a chain" || bad "chained flag"

echo "== the exit it rides goes down -> via_down, try directly: kept"
uci set detour.sb.enabled=0; uci commit detour; /etc/init.d/detour reload
waitfor false "hl sbx" 40 && ok "sbx down" || bad "sbx still up"
D=$(ubus call detour exit_diag '{"name":"warp"}')
[ "$(echo "$D" | jsonfilter -e '@.verdict')" = via_down ] && [ "$(echo "$D" | jsonfilter -e '@.actions[0].id')" = direct ] && ok "via_down, the action: directly" || bad "diag: $D"
R=$(ubus call detour exit_try '{"name":"warp","action":"direct"}')
[ "$(echo "$R" | jsonfilter -e '@.state')" = running ] && ok "the try started" || bad "try: $R"
waitfor kept "tstate warp" 60 && ok "kept: it answers directly" || bad "try state: $(ubus call detour exit_try_state '{"name":"warp"}')"
[ -z "$(viaw)" ] && [ "$(fwm)" = 0x10000000 ] && ok "no via, the underlay mark alone" || bad "via=$(viaw) mark=$(fwm)"
[ ! -f /etc/detour/try.json ] && ok "the way back is gone from flash" || bad "try.json left"

echo "== a try that does not help is put back"
R=$(ubus call detour exit_try '{"name":"warp","action":"via","to":"sbx"}')
waitfor sbx viaw 15 && ok "applied: via sbx (sbx is down)" || bad "not applied: $R"
[ -f /etc/detour/try.json ] && ok "the way back waits on flash" || bad "no try.json"
waitfor reverted "tstate warp" 90 && ok "no answer: put back" || bad "try state: $(ubus call detour exit_try_state '{"name":"warp"}')"
[ -z "$(viaw)" ] && waitfor 0x10000000 fwm 10 && ok "as it was: directly, the underlay mark" || bad "via=$(viaw) mark=$(fwm)"
waitfor true "hl warp" 60 && ok "warp works again" || bad "warp down after the put back"

echo "== a try the daemon did not finish is undone at its start"
uci set detour.sb.enabled=1; uci commit detour; /etc/init.d/detour reload
ubus call detour exit_set_via '{"name":"warp","via":"alt"}' >/dev/null
printf '{"name":"warp","undo":["exit-set-via","warp","-"],"t":%s}' $(date +%s) > /etc/detour/try.json
/etc/init.d/detour restart; sleep 2
waitfor "" viaw 40 && ok "undone at the start" || bad "via still $(viaw)"
waitfor 1 "[ -f /etc/detour/try.json ] || echo 1" 10 && ok "try.json removed" || bad "try.json left"

echo "== TLS fragmentation (Xray)"
R=$(ubus call detour exit_set_fragment '{"name":"xrx","on":true}')
[ "$(uci -q get detour.xr.fragment)" = 1 ] && ok "fragment on the engine" || bad "set_fragment: $R"
waitfor tlshello "jsonfilter -i /tmp/detour/engines/xr.json -e '@.outbounds[@.protocol=\"freedom\"].settings.fragment.packets' 2>/dev/null | head -n1" 30 \
	&& ok "a freedom hop with fragment in the config" || bad "config: $(jsonfilter -i /tmp/detour/engines/xr.json -e '@.outbounds[*].protocol' | tr '\n' ' ')"
F=$(jsonfilter -i /tmp/detour/engines/xr.json -e '@.outbounds[0].streamSettings.sockopt.dialerProxy')
[ -n "$F" ] && [ "$(jsonfilter -i /tmp/detour/engines/xr.json -e "@.outbounds[@.tag=\"$F\"].streamSettings.sockopt.mark")" = 268435456 ] && ok "the server dials through it, the hop has the underlay mark" || bad "dialer: $F"
xray run -test -c /tmp/detour/engines/xr.json >/dev/null 2>&1 && ok "xray accepts the config" || bad "xray -test"
ubus call detour exits_info | jsonfilter -e '@.exits[@.name="xrx"].fragment' | grep -qx true && ok "exits_info: fragment true" || bad "exits_info"
waitfor true "hl xrx" 60 && ok "xrx works with it" || bad "xrx down with fragmentation"
ubus call detour exit_set_fragment '{"name":"xrx","on":false}' >/dev/null
waitfor "" "jsonfilter -i /tmp/detour/engines/xr.json -e '@.outbounds[@.protocol=\"freedom\"].settings.fragment.packets' 2>/dev/null | head -n1" 30 && ok "off: no fragment hop" || bad "fragment hop left"

cleanup
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

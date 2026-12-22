#!/bin/sh
# Composite exits (exitui.group_*): two sing-box exits become one group - one engine for both servers, the members no
# exits any more (interface, zone gone), the policy takes the group; the group leaves a dead member at its next check
# (10 s here); a member's via and fragmentation its own; Xray's round_robin shares the connections among the members;
# refused: engines mixed, WireGuard, a member through its own group, a group in a group; a member ungrouped is an exit
# again; the group dissolved gives its members back. Servers: shadowsocks (sing-box) in netns ex1 and ex2, port 8460.
. /tmp/lab-lib.sh
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
healthy() { ubus call detour status | jsonfilter -e "@.exits[@.name='$1'].healthy"; }
running() { ps w | grep -v grep | grep -c "engines/$1.json"; }
rxb() { cat /sys/class/net/$1/statistics/rx_bytes 2>/dev/null || echo 0; }
get() { curl -s -m 6 --interface $1 -o /dev/null -w '%{http_code}' https://1.1.1.1/cdn-cgi/trace; }
T=/tmp/t56; D=/etc/enodia-lab
cleanup() {
	for g in grp grx; do [ "$(uci -q get detour.$g)" = exit ] && detour exit-remove $g >/dev/null 2>&1; done
	for n in ga gb xa xb; do [ "$(uci -q get detour.$n)" = exit ] && detour exit-remove $n >/dev/null 2>&1; uci -q delete detour.${n}_eng; done
	uci -q delete detour.pg; uci commit detour; /etc/init.d/detour reload >/dev/null 2>&1
	for n in 1 2; do kill $(cat $T/srv$n.pid 2>/dev/null) 2>/dev/null; done
	rm -rf $T
}
cleanup; mkdir -p $T
for n in 1 2; do ip netns list | grep -q "^ex$n " || sh /tmp/l2-exit.sh $n >/dev/null 2>&1; done
PW=$(ucode -e 'import * as fs from "fs"; const f = fs.open("/dev/urandom"); print(b64enc(f.read(16)));')
srv() {   # srv <n>: the shadowsocks server in ex<n>
	cat > $T/srv$1.json <<J
{ "log": {"level": "warn"}, "dns": { "servers": [ {"type": "udp", "tag": "q", "server": "10.0.2.3"} ] },
  "inbounds": [ {"type": "shadowsocks", "listen": "0.0.0.0", "listen_port": 8460, "method": "2022-blake3-aes-128-gcm", "password": "$PW"} ],
  "outbounds": [ {"type": "direct"} ], "route": { "default_domain_resolver": "q" } }
J
	(ip netns exec ex$1 sing-box run -c $T/srv$1.json > $T/srv$1.log 2>&1 & echo $! > $T/srv$1.pid)
}
srv 1; srv 2; sleep 2
mk() {   # mk <exit> <singbox|xray> <n>: an exit to the server in ex<n>
	if [ $2 = xray ]; then O='{ "protocol": "shadowsocks", "settings": { "servers": [ { "address": "10.199.'$3'.2", "port": 8460, "method": "2022-blake3-aes-128-gcm", "password": "'$PW'" } ] } }'
	else O='{ "type": "shadowsocks", "server": "10.199.'$3'.2", "server_port": 8460, "method": "2022-blake3-aes-128-gcm", "password": "'$PW'" }'; fi
	ucode -L /usr/share/ucode -e 'import * as e from "detour.engines"; const r = e.create_exit(ARGV[0], e.write_outbound(ARGV[0], json(ARGV[2])), null, uc(ARGV[0]), null, ARGV[1]); print(r.error ?? "ok");' -- $1 $2 "$O"
}
[ "$(mk ga singbox 1)" = ok ] && [ "$(mk gb singbox 2)" = ok ] && ok "two sing-box exits ga (ex1), gb (ex2)" || bad "exits not made"
uci -q batch <<U
set detour.pg=policy
set detour.pg.id=9
add_list detour.pg.exit=ga
add_list detour.pg.exit=gb
add_list detour.pg.exit_weight=gb=3
add_list detour.pg.dst=203.0.113.0/24
commit detour
U
/etc/init.d/detour reload >/dev/null 2>&1
waitfor true "healthy ga" 60 && waitfor true "healthy gb" 60 && ok "both healthy" || bad "ga $(healthy ga) gb $(healthy gb)"

echo "== a group of them"
detour exit-set-fragment gb on >/dev/null
ubus call detour pin '{"policy":"pg","exit":"gb"}' >/dev/null
R=$(detour group-create grp Group - 10 ga gb)
echo "$R" | grep -q '"exit_id"' && ok "group-create" || bad "group-create: $R"
[ -z "$(uci -q get detour.ga)" ] && [ -z "$(uci -q get detour.gb)" ] && [ -z "$(uci -q get network.ga)" ] && ok "the members are no exits any more" || bad "ga/gb left: $(uci -q get detour.ga) $(uci -q get network.ga)"
[ "$(uci -q get detour.ga_eng.group)" = grp ] && [ "$(uci -q get detour.gb_eng.group)" = grp ] && [ "$(uci -q get detour.gb_eng.fragment)" = 1 ] && ok "their servers kept, gb's fragmentation too" || bad "members: $(uci -q show detour.gb_eng)"
[ "$(uci -q get detour.pg.exit)" = grp ] && [ "$(uci -q get detour.pg.exit_weight)" = "" ] && ok "the policy takes the group once, the member's weight dropped (two members were in it)" || bad "policy: $(uci -q get detour.pg.exit) / $(uci -q get detour.pg.exit_weight)"
P=$(ubus call detour status | jsonfilter -e '@.policies[@.name="pg"].pinned')
[ "$P" = grp ] && ok "pinned to a member: now pinned to the group" || bad "pin: $P"
ubus call detour unpin '{"policy":"pg"}' >/dev/null
waitfor 1 "running grp_eng" 30 && [ $(running ga_eng) = 0 ] && [ $(running gb_eng) = 0 ] && ok "one engine for both" || bad "engines: grp $(running grp_eng) ga $(running ga_eng) gb $(running gb_eng)"
C=/tmp/detour/engines/grp_eng.json
[ "$(jsonfilter -i $C -e '@.outbounds[@.type="urltest"].interval')" = 10s ] && [ "$(jsonfilter -i $C -e '@.outbounds[@.tag="s2"].tls')" = "" ] && ok "urltest every 10 s (gb has no TLS: nothing to fragment)" || bad "config: $(head -c 400 $C)"
waitfor true "healthy grp" 60 && ok "the group healthy" || bad "grp not healthy"
waitfor 200 "get grptun" 20 && ok "traffic through the group" || bad "no traffic through grptun"
detour exit-info | grep -q '"kind": "composite"' && ok "exit-info: composite with members" || bad "exit-info"

echo "== a dead member: the group leaves it"
now() { ubus -t 10 call detour sub_state '{"name":"grp"}' | jsonfilter -e '@.now'; }
i=0; NOW=$(now); while [ -z "$NOW" ] && [ $i -lt 20 ]; do sleep 1; NOW=$(now); i=$((i+1)); done
case "$NOW" in 0|1) ok "the group uses member $NOW";; *) bad "sub_state: $NOW";; esac
K=$((NOW + 1)); kill $(cat $T/srv$K.pid); S0=$(date +%s)
for i in 1 2 3; do get grptun >/dev/null; done
waitfor 200 "get grptun" 40 && W=$(( $(date +%s) - S0 )) && [ $W -le 30 ] && ok "working again after $W s (check every 10 s)" || bad "still dead after $(( $(date +%s) - S0 )) s"
NEW=$(ubus -t 10 call detour sub_state '{"name":"grp"}' | jsonfilter -e '@.now')
[ "$NEW" != "$NOW" ] && ok "now through member $NEW" || bad "still $NEW"
[ "$(healthy grp)" = true ] && ok "Detour sees the group working" || bad "grp not healthy"
srv $K; sleep 2

echo "== diagnosis"
dg() { ubus -t 30 call detour exit_diag "{\"name\":\"$1\"}"; }
waitfor group_ok "dg grp | jsonfilter -e '@.verdict'" 30 && ok "group: all members answer" || bad "diag grp: $(dg grp)"
kill $(cat $T/srv2.pid); sleep 1
R=$(dg grp); [ "$(echo "$R" | jsonfilter -e '@.verdict')" = group_part ] && [ "$(echo "$R" | jsonfilter -e '@.members[1].ok')" = false ] && [ "$(echo "$R" | jsonfilter -e '@.members[0].ok')" = true ] && ok "one member down: group_part, gb the dead one" || bad "part: $R"
R=$(dg gb); V=$(echo "$R" | jsonfilter -e '@.verdict'); [ "$(echo "$R" | jsonfilter -e '@.server')" = 10.199.2.2 ] && [ -n "$V" ] && [ "$V" != unknown ] && ok "a member diagnosed on its own: $V" || bad "member diag: $R"
kill $(cat $T/srv1.pid); sleep 1
R=$(dg grp); [ "$(echo "$R" | jsonfilter -e '@.verdict')" = group_down ] && ok "both down: group_down" || bad "down: $R"
srv 1; srv 2; sleep 2
detour exit-pick grp ga >/dev/null; sleep 5
R=$(dg grp); [ "$(echo "$R" | jsonfilter -e '@.member')" = ga ] && ok "one member chosen: its own diagnosis ($(echo "$R" | jsonfilter -e '@.verdict'))" || bad "pick diag: $R"
R=$(detour exit-pick grp nosuch 2>&1); echo "$R" | grep -q 'no such member' && ok "pick: an unknown member refused" || bad "pick unknown: $R"
detour exit-pick grp - >/dev/null

echo "== a switch closes the connections through the member it leaves"
GC=$(ls /tmp/detour/engines/grp_eng.json 2>/dev/null || ls /tmp/detour/engines/grp*.json | head -1)
grep -q '"interrupt_exist_connections": *true' $GC && ok "by default on" || bad "default: $(grep -o 'urltest.\{0,200\}' $GC)"
detour group-set grp - - off >/dev/null; sleep 3
grep -q interrupt_exist_connections $GC && bad "off: still there" || ok "off: the connections stay"
R=$(detour group-set grp - - maybe 2>&1); echo "$R" | grep -q 'on or off' && ok "a wrong value refused" || bad "wrong: $R"
detour group-set grp - - on >/dev/null; sleep 3
grep -q '"interrupt_exist_connections": *true' $GC && ok "on again" || bad "on again"

echo "== a member through an exit that is switched off: the group goes on without it"
gst() { ubus call detour status | jsonfilter -e "@.exits[@.name='grp'].$1"; }
uci set detour.ga_eng.via=alt; uci set detour.alt.enabled=0; uci commit detour; /etc/init.d/detour reload >/dev/null 2>&1
waitfor 127.0.0.1 "jsonfilter -i $GC -e '@.outbounds[@.tag=\"s1\"].server'" 20 && [ -z "$(jsonfilter -i $GC -e '@.outbounds[@.tag="s1"].bind_interface')" ] && ok "ga's server out of reach, its place kept" || bad "s1: $(jsonfilter -i $GC -e '@.outbounds[@.tag="s1"]')"
waitfor 200 "get grptun" 40 && waitfor true "healthy grp" 40 && [ "$(now)" = 1 ] && ok "the group works through gb" || bad "grp $(healthy grp), now $(now)"
uci set detour.gb_eng.via=alt; uci commit detour; /etc/init.d/detour reload >/dev/null 2>&1
waitfor 0 "running grp_eng" 20 && [ "$(gst via_off)" = alt ] && ok "every member through it: the group stops" || bad "group: $(running grp_eng) $(gst via_off)"
uci -q delete detour.ga_eng.via; uci -q delete detour.gb_eng.via; uci -q delete detour.alt.enabled; uci commit detour; /etc/init.d/detour reload >/dev/null 2>&1
waitfor true "healthy grp" 60 && ok "back" || bad "grp not back"

echo "== refused"
mk xa xray 1 >/dev/null; mk xb xray 2 >/dev/null
R=$(detour group-create bad - - - xa sbx 2>&1); echo "$R" | grep -q 'one engine' && ok "engines mixed" || bad "mixed: $R"
R=$(detour group-add grp warp 2>&1); echo "$R" | grep -q 'only sing-box and Xray' && ok "a WireGuard exit" || bad "warp: $R"
R=$(detour exit-set-via ga grp 2>&1); echo "$R" | grep -q 'own group' && ok "a member through its own group" || bad "via: $R"
R=$(detour group-create bad - - - grp xa 2>&1); echo "$R" | grep -q 'only sing-box and Xray\|a group cannot' && ok "a group in a group" || bad "nested: $R"
R=$(detour group-create bad - round_robin - ga gb 2>&1); echo "$R" | grep -q 'not an exit' && ok "members are no exits" || bad "members again: $R"
R=$(detour group-create bad - round_robin - sbx sbx 2>&1); echo "$R" | grep -q 'two exits' && ok "one exit twice" || bad "twice: $R"

echo "== Xray: round_robin shares the connections"
R=$(detour group-create grx GroupX round_robin 10 xa xb); echo "$R" | grep -q '"exit_id"' && ok "group-create Xray round_robin" || bad "grx: $R"
uci set detour.pg.exit=grx; uci commit detour; /etc/init.d/detour reload >/dev/null 2>&1
waitfor true "healthy grx" 60 && ok "grx healthy" || bad "grx not healthy"
# round robin shares among the members the observatory has seen alive: two of its rounds (every 10 s here)
sleep 25
A0=$(rxb vex1); B0=$(rxb vex2); n=0
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do [ "$(get grxtun)" = 200 ] && n=$((n+1)); done
A=$(( $(rxb vex1) - A0 )); B=$(( $(rxb vex2) - B0 ))
# a request now and then times out here whatever the strategy (one in 20 with leastPing too, seen on the lab)
[ $n -ge 9 ] && [ $A -gt 20000 ] && [ $B -gt 20000 ] && ok "12 requests, both members carried some (ex1 $A B, ex2 $B B)" || bad "round robin: ok $n, ex1 $A, ex2 $B"
jsonfilter -i /tmp/detour/engines/grx_eng.json -e '@.routing.balancers[0].strategy.type' | grep -q roundRobin && ok "balancer roundRobin" || bad "strategy"
R=$(detour group-set grp round_robin - 2>&1); echo "$R" | grep -q 'sing-box only' && ok "sing-box: only best" || bad "group-set sb: $R"

echo "== ungroup, dissolve"
R=$(detour group-ungroup gb); echo "$R" | grep -q '"ungrouped"' && [ "$(uci -q get detour.gb)" = exit ] && [ -n "$(uci -q get network.gb)" ] && [ -z "$(uci -q get detour.gb_eng.group)" ] && ok "gb an exit again" || bad "ungroup: $R"
R=$(detour group-ungroup ga 2>&1); echo "$R" | grep -q 'last member' && ok "the last member stays" || bad "last: $R"
R=$(detour group-dissolve grx); echo "$R" | grep -q '"dissolved"' && [ "$(uci -q get detour.xa)" = exit ] && [ "$(uci -q get detour.xb)" = exit ] && [ -z "$(uci -q get detour.grx)" ] && [ -z "$(uci -q get detour.grx_eng)" ] && ok "grx dissolved: xa, xb exits again" || bad "dissolve: $R"
R=$(detour exit-remove grp); echo "$R" | grep -q '"removed": true' && [ -z "$(uci -q get detour.ga_eng)" ] && ok "the group removed with its member" || bad "remove: $R"
uci set detour.pg.exit=xa; uci commit detour
detour check >/dev/null 2>&1 && ok "detour check: no errors" || bad "check: $(detour check 2>&1 | head -3)"

cleanup
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

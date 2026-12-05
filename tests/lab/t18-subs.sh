#!/bin/sh
# Subscriptions against the lab stub (10.0.2.2:8768): base64 links (a dead server + the lab server) -> one exit
# with a urltest group that finds the working one; sing-box JSON format; UA/x-hwid sent; URL never on a command
# line; private URL refused without allow_private; failed download keeps the servers; works over a "via" exit.
CL=192.168.1.145
cl() { ssh -y -i /root/.ssh/id_dropbear root@$CL "$@" 2>/dev/null; }
. /tmp/lab-lib.sh
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
S=http://10.0.2.2:8768
txb() { cat /sys/class/net/$1/statistics/tx_bytes 2>/dev/null || echo 0; }
b64() { ucode -e 'print(b64enc(ARGV[0]))' "$1"; }
PW=$(cat /etc/enodia-lab/ss.pw)
lab tests/lab/restart-sb.sh >/dev/null   # with DNS in the netns (urltest probes resolve names)
cleanup() {
	for s in prov prov_sub prov_sub_eng prov2 prov2_sub prov2_sub_eng ps pu pu_sub pu_sub_eng; do uci -q delete detour.$s; done
	for n in prov_sub prov2_sub pu_sub; do uci -q delete network.$n; uci -q del_list firewall.vpn.network=$n; done
	uci commit; rm -f /etc/detour/engines/prov*.json /etc/detour/engines/pu_sub*; rm -rf /tmp/detour/subs
}
cleanup
DEAD="ss://$(b64 "2022-blake3-aes-128-gcm:$PW")@10.199.1.2:9999#dead"
GOOD="ss://$(b64 "2022-blake3-aes-128-gcm:$PW")@10.199.1.2:8443#good"
printf '%s\n%s\nnot-a-link\n' "$DEAD" "$GOOD" > /tmp/l.txt; curl -s --data-binary @/tmp/l.txt $S/set/links >/dev/null

echo "== base64 subscription"
uci -q batch <<U
set detour.prov=subscription
set detour.prov.url=$S/sub/SECRET-TOKEN-123/b64
set detour.prov.hwid=lab-hwid-1
set detour.prov.allow_private=1
commit detour
U
LS0=$(wget -qO- $S/log | wc -l)   # the stub keeps its log for its whole life: only this run's requests are looked at
R=$(detour sub-update prov)
echo "$R" | grep -q '"servers": 2' && ok "2 servers parsed (junk line skipped)" || bad "update: $R"
[ "$(uci -q get detour.prov_sub)" = exit ] && [ "$(uci -q get detour.prov_sub_eng.type)" = singbox ] && ok "exit + engine created" || bad "exit/engine"
wget -qO- $S/log | tail -n +$((LS0 + 1)) | grep -q '"ua": "v2rayNG/2.3.15", "hwid": "lab-hwid-1"' && ok "User-Agent and x-hwid sent" || bad "headers: $(wget -qO- $S/log)"
reload_config; sleep 10
[ "$(jsonfilter -i /tmp/detour/engines/prov_sub_eng.json -e '@.outbounds[2].type')" = urltest ] && ok "urltest group over 2 servers" || bad "no urltest"
sing-box check -c /tmp/detour/engines/prov_sub_eng.json && ok "sing-box accepts it" || bad "sing-box check"
waitfor true "ubus call detour status | jsonfilter -e '@.exits[@.name=\"prov_sub\"].healthy'" 120 && ok "exit prov healthy (urltest found the working server)" || bad "prov not healthy"
# speed: the subscription as a whole and one server of it (the group's check inbound, user sN), from the lab's PC
BIG=$(wget -qO- http://10.0.2.2:8765/feed/ | grep -o 'xray-core-[^"]*\.apk' | head -n1)   # ~12 MB, on the lab's PC
[ -n "$BIG" ] || bad "precondition: no big file in the PC's feed for the speed test"
uci set detour.main.speed_url=http://10.0.2.2:8765/feed/$BIG; uci commit detour
R=$(ubus -t 30 call detour exit_speed '{"name":"prov_sub"}'); echo "$R" | grep -q '"ok": true' && ok "speed of the subscription: $(echo "$R" | jsonfilter -e '@.mbps') Mbit/s" || bad "subscription speed: $R"
jsonfilter -i /tmp/detour/engines/prov_sub_eng.json -e '@.inbounds[@.tag="check"].type' | grep -qx socks && ok "sing-box group has its check inbound" || bad "no check inbound in the sing-box config"
R=$(ubus -t 30 call detour sub_speed '{"name":"prov_sub","index":1}'); echo "$R" | grep -q '"ok": true' && ok "speed of server 2 (good): $(echo "$R" | jsonfilter -e '@.mbps') Mbit/s" || bad "server speed: $R"
R=$(ubus -t 30 call detour sub_speed '{"name":"prov_sub","index":0}'); echo "$R" | grep -q '"ok": false' && ok "server 1 (dead): no speed, said so" || bad "dead server speed: $R"
uci -q delete detour.main.speed_url; uci commit detour
uci set detour.ps=policy; uci set detour.ps.id=8; uci add_list detour.ps.exit=prov_sub; uci add_list detour.ps.dst=9.9.9.0/24; uci commit detour; reload_config
waitfor prov_sub "ubus call detour status | jsonfilter -e '@.policies[@.name=\"ps\"].active'" 30
conntrack -D -d 9.9.9.9 >/dev/null 2>&1
xwatch provtun 9.9.9.9; xwatch eth1 9.9.9.9
# the engine may still be starting (its tunnel just made): no answer (000) is tried again, up to 4 times; an answer
# that did not come through the engine's tunnel fails at once, and nothing may go out through the WAN
w0=$(xcnt eth1 9.9.9.9)
for i in 1 2 3 4; do
	t0=$(xcnt provtun 9.9.9.9); r=$(cl "curl -s -m 10 -o /dev/null -w '%{http_code}' https://9.9.9.9/"); t1=$(xcnt provtun 9.9.9.9)
	[ -n "$r" ] && [ "$r" != 000 ] && break   # an answer: through the exit or not, judged below (no retry hides it)
	echo "  -- diag try $i: http=$r tx+$((t1 - t0)) wan+$(( $(xcnt eth1 9.9.9.9) - w0 )) act=$(ubus call detour status | jsonfilter -e '@.policies[@.name="ps"].active') healthy=$(ubus call detour status | jsonfilter -e '@.exits[@.name="prov_sub"].healthy')"; conntrack -L -d 9.9.9.9 2>/dev/null | head -2 | sed 's/^/  -- diag /'; conntrack -D -d 9.9.9.9 >/dev/null 2>&1; sleep 2
done
[ "$(xcnt eth1 9.9.9.9)" = "$w0" ] && ok "nothing of it through the WAN" || bad "9.9.9.9 through the WAN: +$(( $(xcnt eth1 9.9.9.9) - w0 ))"
[ -n "$r" ] && [ "$r" != 000 ] && [ $((t1 - t0)) -gt 0 ] && ok "policy traffic through the subscription exit (http $r)" || { bad "traffic: http=$r tx+$((t1 - t0)) (try $i)"; ip rule | grep -E '^1[01][0-9]{3}' | sed 's/^/  -- diag /'; conntrack -L -d 9.9.9.9 2>/dev/null | head -2 | sed 's/^/  -- diag /'; }
grep -rq 'SECRET-TOKEN-123' /tmp/detour/subs 2>/dev/null && bad "URL left in /tmp" || ok "subscription URL not left in files"
logread | grep -q 'SECRET-TOKEN-123' && bad "URL in the log" || ok "subscription URL not in the log"

echo "== provider down: previous servers kept"
uci set detour.prov.url=$S/nothing-here; uci commit detour
detour sub-update prov >/dev/null
[ "$(jsonfilter -i /tmp/detour/subs/prov.status -e '@.ok')" = false ] && [ "$(jsonfilter -i /etc/detour/engines/prov_sub.json -e '@[1].server_port')" = 8443 ] && ok "error reported, servers unchanged" || bad "after failure"

echo "== sing-box JSON format"
printf '{"outbounds":[{"type":"shadowsocks","tag":"x","server":"10.199.1.2","server_port":8443,"method":"2022-blake3-aes-128-gcm","password":"%s"},{"type":"direct","tag":"direct"},{"type":"selector","tag":"sel","outbounds":["x"]}]}' "$PW" > /tmp/j.json
curl -s --data-binary @/tmp/j.json $S/set/json >/dev/null
uci set detour.prov2=subscription; uci set detour.prov2.url=$S/sub/T2/json; uci set detour.prov2.allow_private=1; uci set detour.prov2.user_agent=sing-box; uci commit detour
R=$(detour sub-update prov2); echo "$R" | grep -q '"servers": 1' && ok "1 proxy outbound taken from a sing-box config (direct/selector dropped)" || bad "json: $R"

echo "== redirects: followed by Detour itself, hop by hop"
uci set detour.prov2.url=$S/redir/sub/T2/json; uci commit detour
R=$(detour sub-update prov2); echo "$R" | grep -q '"servers": 1' && ok "a redirect is followed" || bad "redirect: $R"
uci set detour.prov2.url=$S/redir/redir/redir/redir/redir/redir/sub/T2/json; uci commit detour
R=$(detour sub-update prov2); echo "$R" | grep -q 'download failed' && ok "more than 5 redirects: refused" || bad "redirect loop: $R"
uci set detour.prov2.url=$S/sub/T2/json; uci set detour.prov2.allow_private=1; uci commit detour

echo "== a private URL is refused unless allowed"
uci delete detour.prov2.allow_private; uci commit detour
R=$(detour sub-update prov2); echo "$R" | grep -q 'private network' && ok "refused" || bad "private: $R"

echo "== subscription over another exit (via)"
uci set detour.prov.url=$S/sub/SECRET-TOKEN-123/b64; uci set detour.prov.via=alt; uci commit detour
detour sub-update prov >/dev/null
[ "$(uci -q get detour.prov_sub_eng.via)" = alt ] && ok "engine via alt" || bad "via"
reload_config
waitfor wgx2 "jsonfilter -i /tmp/detour/engines/prov_sub_eng.json -e '@.outbounds[1].bind_interface' 2>/dev/null" 30
[ "$(jsonfilter -i /tmp/detour/engines/prov_sub_eng.json -e '@.outbounds[1].bind_interface')" = wgx2 ] && ok "servers dialled through wgx2" || bad "bind_interface"

echo "== the clients tried in turn until one gets servers; the one that did is asked first next time"
uci set detour.pu=subscription; uci set detour.pu.url=$S/sub/T4/ua; uci set detour.pu.allow_private=1; uci set detour.pu.hwid=auto; uci commit detour
nlog() { wget -qO- $S/log | jsonfilter -e "@[*].$1"; }
N0=$(nlog path | wc -l)
R=$(detour sub-update pu)
echo "$R" | grep -q '"servers": 2' && ok "servers got (a web page to the others)" || bad "pu: $R"
U=$(nlog ua | tail -n +$((N0 + 1)) | tr '\n' ' ')
case "$U" in "v2rayNG/2.3.15 "*"Happ/4.8.14 ") ok "tried: $U" ;; *) bad "clients tried: $U" ;; esac
[ "$(jsonfilter -i /tmp/detour/subs/pu.status -e @.ua)" = Happ/4.8.14 ] && ok "status: given to Happ" || bad "status ua: $(cat /tmp/detour/subs/pu.status)"
H=$(nlog hwid | tail -n 1); M=$(nlog model | tail -n 1)
echo "$H" | grep -qE '^[0-9a-f]{32}$' && [ -n "$M" ] && ok "hwid auto ($H) with the model ($M)" || bad "hwid '$H' model '$M'"
N0=$(nlog path | wc -l); detour sub-update pu >/dev/null
[ "$(nlog ua | tail -n +$((N0 + 1)) | head -n 1)" = Happ/4.8.14 ] && [ "$(nlog hwid | tail -n 1)" = "$H" ] && ok "next time: Happ first, the same hwid" || bad "second: $(nlog ua | tail -n +$((N0 + 1)) | tr '\n' ' ')"

echo "== filters: countries (a flag or a code at the start of the name) and words"
mk() { echo "ss://$(b64 "2022-blake3-aes-128-gcm:$PW")@10.199.1.2:8443#$1"; }
{ mk "🇩🇪 DE-1"; mk "🇳🇱 Amsterdam"; mk "RU Moscow test"; mk "no country"; } > /tmp/l.txt; curl -s --data-binary @/tmp/l.txt $S/set/links >/dev/null
names() { jsonfilter -i /etc/detour/engines/pu_sub.names.json -e '@[*]' 2>/dev/null | tr '\n' '|'; }
uci add_list detour.pu.country=DE; uci add_list detour.pu.country=NL; uci commit detour; detour sub-update pu >/dev/null
[ "$(names)" = "🇩🇪 DE-1|🇳🇱 Amsterdam|" ] && [ "$(jsonfilter -i /tmp/detour/subs/pu.status -e @.filtered)" = 2 ] && ok "only DE, NL: 2 left, 2 left out" || bad "countries: $(names) / $(cat /tmp/detour/subs/pu.status)"
uci -q delete detour.pu.country; uci add_list detour.pu.exclude_country=RU; uci add_list detour.pu.exclude=AMSTERDAM; uci commit detour; detour sub-update pu >/dev/null
[ "$(names)" = "🇩🇪 DE-1|no country|" ] && ok "not RU (a code at the start), not «amsterdam» (any case)" || bad "excluded: $(names)"
uci -q delete detour.pu.exclude_country; uci -q delete detour.pu.exclude; uci add_list detour.pu.country=JP; uci commit detour
R=$(detour sub-update pu)
[ "$(jsonfilter -i /tmp/detour/subs/pu.status -e @.code)" = all_filtered ] && [ "$(names)" = "🇩🇪 DE-1|no country|" ] && ok "none left: refused, the previous servers kept" || bad "all filtered: $R / $(names)"

echo "== the limit (max): the first servers of the list, the rest counted and said"
uci -q delete detour.pu.country; uci set detour.pu.max=2; uci commit detour; detour sub-update pu >/dev/null
[ "$(names)" = "🇩🇪 DE-1|🇳🇱 Amsterdam|" ] && [ "$(jsonfilter -i /tmp/detour/subs/pu.status -e @.over)" = 2 ] && jsonfilter -i /tmp/detour/subs/pu.status -e @.message | grep -q '2 over the limit of 2' \
	&& ok "max 2 of 4: the first 2, \"2 over the limit\"" || bad "limit: $(names) / $(cat /tmp/detour/subs/pu.status)"
uci -q delete detour.pu.max; uci commit detour; detour sub-update pu >/dev/null
[ "$(jsonfilter -i /tmp/detour/subs/pu.status -e @.over)" = 0 ] && [ "$(names | tr '|' '\n' | grep -c .)" = 4 ] && ok "no max: all 4 (the default is 100)" || bad "default limit: $(names)"

echo "== the choice of servers (LuCI): turned off by key, applied without a download, kept by updates"
keys() { ubus call detour sub_servers '{"name":"pu_sub"}' | jsonfilter -e "@.servers[$1].key"; }
jl() { ucode -e 'print(sprintf("%J", ARGV))' -- "$@"; }
[ "$(ubus call detour sub_servers '{"name":"pu_sub"}' | jsonfilter -e '@.servers[*].on' | grep -c true)" = 4 ] && ok "sub_servers: 4, all on" || bad "sub_servers: $(ubus call detour sub_servers '{"name":"pu_sub"}')"
K2=$(keys 1); N0=$(nlog path | wc -l)
R=$(ubus -t 60 call detour sub_select "{\"name\":\"pu_sub\",\"off\":$(jl "$K2")}")
[ "$(names)" = "🇩🇪 DE-1|RU Moscow test|no country|" ] && [ "$(jsonfilter -i /tmp/detour/subs/pu.status -e @.excluded)" = 1 ] && [ "$(nlog path | wc -l)" = "$N0" ] \
	&& ok "one turned off: 3 servers, \"1 not chosen\", no download" || bad "select: $R / $(names) / $(nlog path | wc -l) vs $N0"
[ "$(ubus call detour sub_servers '{"name":"pu_sub"}' | jsonfilter -e '@.servers[1].on')" = false ] && [ "$(uci -q get detour.pu.skip)" = "'$K2'" ] && ok "the choice kept (list skip), shown off" || bad "skip: $(uci -q get detour.pu.skip)"
{ cat /tmp/l.txt; mk "🇫🇮 New one"; } > /tmp/l2.txt; curl -s --data-binary @/tmp/l2.txt $S/set/links >/dev/null; detour sub-update pu >/dev/null
[ "$(names)" = "🇩🇪 DE-1|RU Moscow test|no country|🇫🇮 New one|" ] && ok "an update keeps it off; a new server of the provider comes in on" || bad "after update: $(names)"
R=$(detour sub-select pu_sub "$(jl "$(keys 0)" "$(keys 1)" "$(keys 2)" "$(keys 3)" "$(keys 4)")")
[ $? != 0 ] && echo "$R" | grep -q 'no server chosen' && [ "$(names | tr '|' '\n' | grep -c .)" = 4 ] && ok "all turned off: refused, the servers kept" || bad "all off: $R / $(names)"
detour sub-select pu_sub '[]' >/dev/null
[ "$(names | tr '|' '\n' | grep -c .)" = 5 ] && [ -z "$(uci -q get detour.pu.skip)" ] && ok "[]: all on again" || bad "all on: $(names)"
echo "== three states: auto, by hand (list manual: out of the automatic choice, still checked and choosable), off"
K1=$(keys 1); K3=$(keys 3); K4=$(keys 4)
R=$(ubus -t 60 call detour sub_select "{\"name\":\"pu_sub\",\"off\":$(jl "$K4"),\"manual\":$(jl "$K1" "$K3")}")
EJ=/tmp/detour/engines/pu_sub_eng.json
sleep 1
[ "$(names | tr '|' '\n' | grep -c .)" = 4 ] && [ "$(uci -q get detour.pu.manual)" = "'$K1' '$K3'" ] && [ "$(uci -q get detour.pu.skip)" = "'$K4'" ] \
	&& ok "2 by hand, 1 off: 4 servers in the exit, list manual + list skip" || bad "manual: $R / $(names) / $(uci -q get detour.pu.manual)"
[ "$(jsonfilter -i $EJ -e '@.outbounds[@.tag="out"].outbounds[*]' | tr '\n' ' ')" = "s1 s3 " ] && ok "urltest only over the auto ones (s1 s3)" || bad "urltest: $(jsonfilter -i $EJ -e '@.outbounds[@.tag="out"]')"
[ "$(jsonfilter -i $EJ -e '@.inbounds[@.tag="check"].users[*].username' | grep -c .)" = 4 ] && ok "the check users: all 4 (the ones by hand checked too)" || bad "check users"
[ "$(ubus call detour sub_servers '{"name":"pu_sub"}' | jsonfilter -e '@.servers[*].mode' | tr '\n' ' ')" = "auto manual auto manual off " ] && ok "sub_servers: mode of each" || bad "modes: $(ubus call detour sub_servers '{"name":"pu_sub"}' | jsonfilter -e '@.servers[*].mode')"
ubus call detour exits_info | jsonfilter -e '@.exits[@.name="pu_sub"].servers[1].manual' | grep -q true && ok "exits: a server by hand marked" || bad "exits manual flag"
P=$(ubus call detour exit_pick "{\"name\":\"pu_sub\",\"key\":$(jl "$K1" | sed 's/^\[//; s/\]$//')}")
sleep 1
[ "$(jsonfilter -i $EJ -e '@.outbounds[0].tag')" = out ] && [ -z "$(jsonfilter -i $EJ -e '@.outbounds[@.tag="out"].outbounds[*]')" ] && ok "a server by hand can be chosen (the exit runs only it)" || bad "pick manual: $P"
ubus call detour exit_pick '{"name":"pu_sub","key":""}' >/dev/null
R=$(detour sub-select pu_sub "{\"off\":$(jl "$K4"),\"manual\":$(jl "$(keys 0)" "$K1" "$(keys 2)" "$K3")}")
[ $? != 0 ] && echo "$R" | grep -q 'no server in the automatic choice' && [ "$(uci -q get detour.pu.manual)" = "'$K1' '$K3'" ] && ok "none left in auto: refused, the choice kept" || bad "none auto: $R"
if [ -x /usr/bin/xray ]; then
	uci set detour.pu.engine=xray; uci commit detour; detour sub-update pu >/dev/null; sleep 1
	XJ=/tmp/detour/engines/pu_sub_eng.json
	[ "$(jsonfilter -i $XJ -e '@.routing.balancers[0].selector[*]' | tr '\n' ' ')" = "s1 s3 " ] && [ "$(jsonfilter -i $XJ -e '@.observatory.subjectSelector[*]' | tr '\n' ' ')" = "s1 s3 " ] \
		&& [ "$(jsonfilter -i $XJ -e '@.inbounds[@.tag="check"].settings.accounts[*].user' | grep -c .)" = 4 ] && ok "Xray: balancer and observatory only over the auto ones, check users all" || bad "xray: $(jsonfilter -i $XJ -e '@.routing')"
	uci -q delete detour.pu.engine; uci commit detour
fi
detour sub-select pu_sub '[]' >/dev/null
[ -z "$(uci -q get detour.pu.manual)" ] && [ "$(names | tr '|' '\n' | grep -c .)" = 5 ] && ok "the old form (a list of the off ones): all in auto again" || bad "reset: $(uci -q get detour.pu.manual)"
echo "== rules of the automatic choice: countries (only), protocol, transport, protection, chain (left out)"
{ mk "🇩🇪 DE-1"; echo "vless://3f1c2b4a-1111-4222-8333-944455556666@10.199.1.2:8443?security=tls&sni=a.example&type=ws&path=%2Fx#🇳🇱 NL-ws";
  echo "trojan://$PW@10.199.1.2:8443?security=tls&sni=a.example&type=grpc&serviceName=g#🇹🇷 TR-grpc"; mk "no country"; } > /tmp/l3.txt
curl -s --data-binary @/tmp/l3.txt $S/set/links >/dev/null; detour sub-update pu >/dev/null; sleep 1
SV=$(ubus call detour sub_servers '{"name":"pu_sub"}')
[ "$(echo "$SV" | jsonfilter -e '@.servers[0].attrs.proto' -e '@.servers[0].attrs.transport' -e '@.servers[0].attrs.security' -e '@.servers[0].attrs.country' | tr '\n' ' ')" = "shadowsocks tcp none DE " ] \
	&& [ "$(echo "$SV" | jsonfilter -e '@.servers[1].attrs.proto' -e '@.servers[1].attrs.transport' -e '@.servers[1].attrs.security' -e '@.servers[1].attrs.country' | tr '\n' ' ')" = "vless ws tls NL " ] \
	&& [ "$(echo "$SV" | jsonfilter -e '@.servers[2].attrs.transport')" = grpc ] && [ "$(echo "$SV" | jsonfilter -e '@.servers[3].attrs.country')" = "" ] \
	&& ok "what each server is: protocol, transport, protection, country (from the parsed config and the name)" || bad "attrs: $SV"
R=$(ubus -t 60 call detour sub_select '{"name":"pu_sub","off":[],"manual":[],"rules":{"country":["de","NL"],"transport":["ws"]}}')
sleep 1
[ "$(uci -q get detour.pu.auto_country)" = "DE NL" ] && [ "$(uci -q get detour.pu.auto_no_transport)" = ws ] && ok "rules kept in the subscription (codes upper case)" || bad "rules uci: $R / $(uci -q show detour.pu | grep auto_)"
[ "$(jsonfilter -i $EJ -e '@.outbounds[@.tag="out"].outbounds[*]' | tr '\n' ' ')" = "s1 " ] && [ "$(names | tr '|' '\n' | grep -c .)" = 4 ] \
	&& ok "the group: only DE-1 (NL: ws left out; TR, no country: not chosen); all 4 still run" || bad "rules group: $(jsonfilter -i $EJ -e '@.outbounds[@.tag="out"]')"
[ "$(ubus call detour exits_info | jsonfilter -e '@.exits[@.name="pu_sub"].servers[*].manual' | tr '\n' ' ')" = "false true true true " ] && ok "exits: the left-out ones only by hand" || bad "exits manual: $(ubus call detour exits_info | jsonfilter -e '@.exits[@.name="pu_sub"].servers[*].manual')"
R=$(ubus -t 60 call detour sub_select '{"name":"pu_sub","off":[],"manual":[],"rules":{"country":["FI"]}}')
echo "$R" | grep -q 'no server in the automatic choice' && [ "$(uci -q get detour.pu.auto_country)" = "DE NL" ] && ok "rules that leave none: refused, the rules kept" || bad "none by rules: $R"
R=$(ubus -t 60 call detour sub_select '{"name":"pu_sub","off":[],"manual":[],"rules":{"proto":["shadowsocks"],"security":["tls"]}}')
echo "$R" | grep -q 'no server in the automatic choice' && ok "protocol + protection leaving none (no Shadowsocks, no TLS): refused" || bad "proto/security: $R"
R=$(ubus -t 60 call detour sub_select '{"name":"pu_sub","off":[],"manual":[],"rules":{"proto":["shadowsocks"]}}'); sleep 1
[ "$(jsonfilter -i $EJ -e '@.outbounds[@.tag="out"].outbounds[*]' | tr '\n' ' ')" = "s2 s3 " ] && [ -z "$(uci -q get detour.pu.auto_country)" ] && ok "no Shadowsocks: the group NL, TR; the country rule cleared" || bad "proto rule: $R / $(jsonfilter -i $EJ -e '@.outbounds[@.tag="out"]')"
{ cat /tmp/l3.txt; echo "vless://3f1c2b4a-1111-4222-8333-944455556666@10.199.1.2:8443?security=tls&sni=a.example&type=tcp#🇫🇮 FI-new"; } > /tmp/l4.txt
curl -s --data-binary @/tmp/l4.txt $S/set/links >/dev/null; detour sub-update pu >/dev/null; sleep 1
[ "$(jsonfilter -i $EJ -e '@.outbounds[@.tag="out"].outbounds[*]' | tr '\n' ' ')" = "s2 s3 s5 " ] && [ "$(uci -q get detour.pu.auto_no_proto)" = shadowsocks ] && ok "an update keeps the rules; a new server they let in is in the group" || bad "after update: $(jsonfilter -i $EJ -e '@.outbounds[@.tag="out"]')"
detour sub-select pu_sub '[]' >/dev/null
[ "$(uci -q get detour.pu.auto_no_proto)" = shadowsocks ] && ok "the old form keeps the rules" || bad "old form cleared the rules"
detour sub-select pu_sub '{"off":[],"manual":[],"rules":{}}' >/dev/null
[ -z "$(uci -q show detour.pu | grep auto_)" ] && ok "empty rules: cleared" || bad "rules left: $(uci -q show detour.pu | grep auto_)"
curl -s --data-binary @/tmp/l.txt $S/set/links >/dev/null; detour sub-update pu >/dev/null
# the "i" of a server: what it is and all its parameters, no secret in it (read access: no secrets)
I=$(ubus call detour sub_server_info '{"name":"pu_sub","index":0}')
[ "$(echo "$I" | jsonfilter -e @.name)" = "🇩🇪 DE-1" ] && [ "$(echo "$I" | jsonfilter -e @.server)" = 10.199.1.2 ] && [ "$(echo "$I" | jsonfilter -e @.port)" = 8443 ] \
	&& echo "$I" | jsonfilter -e @.proto | grep -q Shadowsocks && echo "$I" | jsonfilter -e '@.main[*]' | grep -q '"cipher", "2022-blake3-aes-128-gcm"' \
	&& ok "sub_server_info: name, address, protocol, cipher" || bad "info: $I"
echo "$I" | jsonfilter -e '@.params[*]' | grep -q '"password", "\*\*\*"' && ! echo "$I" | grep -qF "$PW" && ok "its password hidden" || bad "a secret in the info"
ubus call detour sub_server_info '{"name":"pu_sub","index":99}' | grep -q 'no such server' && ok "a wrong index refused" || bad "index 99 not refused"
[ "$(ls -l /etc/detour/engines/pu_sub.all.json | cut -c1-10)" = "-rw-------" ] && ok "the list of all the servers: mode 600" || bad "all.json mode"
curl -s --data-binary @/tmp/l.txt $S/set/links >/dev/null

cleanup; reload_config
[ ! -e /etc/detour/engines/pu_sub.all.json ] && ok "removed with the exit" || bad "all.json left"
xclear; echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

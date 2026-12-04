#!/bin/sh
# Chains of servers: a server reached through others (a provider's entry point, then the exit). Read from Xray
# configs (sockopt.dialerProxy, the old proxySettings Xray 26 refuses), from sing-box outbounds ("detour"), with
# TLS fragmentation (a freedom outbound with "fragment"); the engines dial through the hops (Xray dialerProxy,
# sing-box detour), the underlay mark on the hop dialed directly, the hops never in the balancer / urltest / the
# check inbound; a server only another's entry point is no server of its own; circles, missing tags, too long
# chains skipped with the reason; the key of "X through A" not that of X; the entry point's name resolved around
# the tunnel; an exit added from a full Xray config keeps its chain, exported as a config.
# Against real servers in netns ex2: the final (WS 8445) answers only from inside ex2 - reachable only through
# the entry points (XHTTP 8444, SOCKS 8446).
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
healthy() { waitfor true "ubus call detour status | jsonfilter -e '@.exits[@.name=\"$1\"].healthy'" ${2:-60}; }
check() { for i in 1 2 3; do R=$(ubus -t 30 call detour sub_check "{\"name\":\"$1\",\"index\":$2}"); echo "$R" | grep -q '"ok": true' && { echo ok; return; }; sleep 3; done; echo fail; }
uc() { ucode -L /usr/share/ucode -e "$1" -- "$2"; }
T=/tmp/t50; rm -rf $T; mkdir -p $T
U=$(cat /proc/sys/kernel/random/uuid)
ip netns list | grep -q '^ex2 ' || sh /tmp/l2-exit.sh 2 >/dev/null 2>&1
cleanup() {
	for n in txc_sub tsc_sub t50x; do [ "$(uci -q get detour.$n)" = exit ] && detour exit-remove $n >/dev/null 2>&1; done
	uci -q delete detour.txc; uci -q delete detour.tsc; uci -q delete detour.t50dns; uci commit detour
	for f in $T/srv.pid $T/h.pid; do kill $(cat $f 2>/dev/null) 2>/dev/null; done
	ip netns exec ex2 nft delete table inet t50 2>/dev/null
	rm -f /www/t50-*.json
}
cleanup

# the servers: the final (WS 8445, from inside ex2 only), the entry points XHTTP 8444 and SOCKS 8446; Xray 26's
# freedom refuses private targets unless allowed (the final is one)
cat > $T/srv.json <<J
{ "log": { "loglevel": "warning" }, "dns": { "servers": [ "10.0.2.3" ], "queryStrategy": "UseIPv4" },
  "inbounds": [
    { "listen": "10.199.2.2", "port": 8444, "protocol": "vless", "settings": { "clients": [ { "id": "$U" } ], "decryption": "none" },
      "streamSettings": { "network": "xhttp", "xhttpSettings": { "path": "/xh", "mode": "auto" } } },
    { "listen": "10.199.2.2", "port": 8445, "protocol": "vless", "settings": { "clients": [ { "id": "$U" } ], "decryption": "none" },
      "streamSettings": { "network": "ws", "wsSettings": { "path": "/ws" } } },
    { "listen": "10.199.2.2", "port": 8446, "protocol": "socks", "settings": { "auth": "noauth", "udp": false } } ],
  "outbounds": [ { "protocol": "freedom", "settings": { "domainStrategy": "UseIPv4", "finalRules": [ { "action": "allow", "ip": [ "10.199.2.2" ] } ] } } ] }
J
(ip netns exec ex2 xray run -c $T/srv.json > $T/srv.log 2>&1 & echo $! > $T/srv.pid)
ip netns exec ex2 nft add table inet t50
ip netns exec ex2 nft add chain inet t50 in '{ type filter hook input priority 0; }'
ip netns exec ex2 nft add rule inet t50 in tcp dport 8445 ip saddr != 10.199.2.2 drop
sleep 2

V() { echo '{ "protocol": "vless", "settings": { "vnext": [ { "address": "10.199.2.2", "port": '$1', "users": [ { "id": "'$U'", "encryption": "none" } ] } ] }, "streamSettings": { "network": "'$2'", "'$2'Settings": { "path": "'$3'" }'$4' }'$5' }'; }
FIN() { V 8445 ws /ws "$1" "$2"; }
ENT() { V 8444 xhttp /xh "" ', "tag": "entry"'; }

echo "== reading chains (Xray configs)"
cat > $T/xc.json <<J
[ { "remarks": "chain", "outbounds": [ $(FIN ', "sockopt": { "dialerProxy": "entry" }' ', "tag": "proxy"'), $(ENT), { "tag": "direct", "protocol": "freedom" } ] },
  { "remarks": "old", "outbounds": [ $(FIN '' ', "tag": "proxy", "proxySettings": { "tag": "entry" }'), $(ENT) ] },
  { "remarks": "direct", "outbounds": [ $(V 8444 xhttp /xh '' ', "tag": "proxy"') ] },
  { "remarks": "blocked", "outbounds": [ $(FIN '' ', "tag": "proxy"') ] } ]
J
R=$(uc 'import * as s from "detour.subs"; import * as fs from "fs"; const r = s.parse_body(fs.readfile(ARGV[0]), "xray");
print(join(",", r.names), " ", join(",", map(r.outbounds, (o) => length(o._chain ?? []))), " ", r.outbounds[1]._chain[0].streamSettings.network, " ", r.outbounds[1].proxySettings ?? "-", " ", join("|", r.skipped));' $T/xc.json)
case "$R" in "chain,old,direct,blocked 1,1,0,0 xhttp - ") ok "Xray: 4 servers, two through the entry point (the old proxySettings too), none of the hops a server";; *) bad "xray chains: $R";; esac
R=$(uc 'import * as s from "detour.subs"; import * as fs from "fs"; const r = s.parse_body(fs.readfile(ARGV[0])); print(join(",", r.names), " ", join("|", r.skipped));' $T/xc.json)
case "$R" in "blocked chain: sing-box has no XHTTP transport (in the chain), needs Xray|old: sing-box has no XHTTP transport (in the chain), needs Xray|direct: sing-box has no XHTTP transport, needs Xray") ok "sing-box: an XHTTP entry point needs Xray, said so";; *) bad "sing-box from xray chains: $R";; esac

P='import * as l from "detour.links"; import * as fs from "fs"; const c = json(fs.readfile(ARGV[0])); const r = l.xray_chain(c, c[0]); print(r.error ?? sprintf("%d", length(r.xray._chain ?? [])));'
echo "[ $(FIN ', "sockopt": { "dialerProxy": "a" }' ', "tag": "proxy"'), $(V 1 tcp / '' ', "tag": "a", "proxySettings": { "tag": "proxy" }') ]" > $T/c1.json
[ "$(uc "$P" $T/c1.json)" = "its chain goes round in a circle" ] && ok "a circle: refused" || bad "circle: $(uc "$P" $T/c1.json)"
echo "[ $(FIN ', "sockopt": { "dialerProxy": "nope" }' ', "tag": "proxy"') ]" > $T/c2.json
[ "$(uc "$P" $T/c2.json)" = 'it goes through "nope", which is not in the config' ] && ok "a missing tag: refused" || bad "missing: $(uc "$P" $T/c2.json)"
echo "[ $(FIN ', "sockopt": { "dialerProxy": "h1" }' ', "tag": "proxy"'), $(for k in 1 2 3 4; do V 1 tcp / ', "sockopt": { "dialerProxy": "h'$((k+1))'" }' ', "tag": "h'$k'"'; echo ,; done) $(V 1 tcp / '' ', "tag": "h5"') ]" > $T/c3.json
[ "$(uc "$P" $T/c3.json)" = "a chain of more than 4 servers" ] && ok "5 hops: refused" || bad "long: $(uc "$P" $T/c3.json)"
echo "[ $(V 443 tcp / ', "security": "tls", "tlsSettings": { "serverName": "x.example" }, "sockopt": { "dialerProxy": "h1" }' ', "tag": "proxy"'), $(V 1 tcp / ', "sockopt": { "dialerProxy": "h2" }' ', "tag": "h1"'), $(V 2 tcp / '' ', "tag": "h2"') ]" > $T/c4.json
[ "$(uc "$P" $T/c4.json)" = 2 ] && ok "3 servers in a row: 2 hops" || bad "3: $(uc "$P" $T/c4.json)"
echo "[ $(V 443 tcp / ', "security": "tls", "tlsSettings": { "serverName": "x.example" }, "sockopt": { "dialerProxy": "frag" }' ', "tag": "proxy"'), { \"tag\": \"frag\", \"protocol\": \"freedom\", \"settings\": { \"fragment\": { \"packets\": \"tlshello\", \"length\": \"100-200\", \"interval\": \"10-20\" } } } ]" > $T/c5.json
R=$(uc 'import * as l from "detour.links"; import * as fs from "fs"; const c = json(fs.readfile(ARGV[0])); const x = l.xray_chain(c, c[0]).xray; const o = l.from_xray(x).outbound;
const sb = l.for_singbox(o), xr = l.to_xray(o).xray; print(xr._chain[0].protocol, " ", xr._chain[0].settings.fragment.packets, " ", sb.tls.fragment, " ", sb._chain ?? "-");' $T/c5.json)
[ "$R" = "freedom tlshello true -" ] && ok "fragmentation: a freedom hop on Xray, tls.fragment on sing-box" || bad "fragment: $R"

echo '[ { "remarks": "X1", "outbounds": [ { "tag": "proxy", "protocol": "vless", "settings": { "vnext": [ { "address": "10.199.2.2", "port": 8444, "users": [ { "id": "x", "encryption": "none" } ] } ] }, "streamSettings": { "network": "xhttp", "xhttpSettings": { "path": "/x", "mode": "auto", "xPaddingBytes": "100-1000" } } } ] } ]' > $T/xh.json
R=$(uc 'import * as s from "detour.subs"; import * as fs from "fs"; const r = s.parse_body(fs.readfile(ARGV[0]), "xray"); print(r.outbounds[0].streamSettings.xhttpSettings.extra.xPaddingBytes);' $T/xh.json)
[ "$R" = "100-1000" ] && ok "XHTTP settings of an Xray config (xPaddingBytes) kept, in extra" || bad "xhttp settings: $R"

echo "== shapes of a real Xray subscription"
# a heading of the list (address "120"), Hysteria2 (Xray's "hysteria" v2, Salamander, QUIC settings), Reality with
# fragmentation in finalmask (only tcp fragments: tls.fragment on sing-box)
cat > $T/rs.json <<'J'
[ { "remarks": "Heading", "outbounds": [ { "tag": "proxy", "protocol": "vless", "settings": { "vnext": [ { "address": "120", "port": 1, "users": [ { "id": "x", "encryption": "none" } ] } ] } } ] },
  { "remarks": "HY", "outbounds": [ { "tag": "proxy", "protocol": "hysteria", "settings": { "address": "hy.example", "port": 443, "version": 2 },
      "streamSettings": { "network": "hysteria", "security": "tls", "tlsSettings": { "serverName": "hy.example", "fingerprint": "chrome" }, "hysteriaSettings": { "version": 2, "auth": "pw" },
        "finalmask": { "udp": [ { "type": "salamander", "settings": { "password": "ob" } } ], "quicParams": { "congestion": "bbr" } } } } ] },
  { "remarks": "FR", "outbounds": [ { "tag": "proxy", "protocol": "vless", "settings": { "vnext": [ { "address": "fr.example", "port": 443, "users": [ { "id": "x", "encryption": "none", "flow": "xtls-rprx-vision" } ] } ] },
      "streamSettings": { "network": "tcp", "security": "reality", "realitySettings": { "serverName": "a.example", "publicKey": "AAAA", "shortId": "01", "fingerprint": "firefox" },
        "finalmask": { "tcp": [ { "type": "fragment", "settings": { "packets": "tlshello", "lengths": [ "1-1" ], "delays": [ "0" ] } } ] } } } ] },
  { "remarks": "UDPM", "outbounds": [ { "tag": "proxy", "protocol": "vless", "settings": { "vnext": [ { "address": "u.example", "port": 443, "users": [ { "id": "x", "encryption": "none" } ] } ] },
      "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "serverName": "u.example" }, "finalmask": { "udp": [ { "type": "noise" } ] } } } ] } ]
J
R=$(uc 'import * as l from "detour.links"; import * as s from "detour.subs"; import * as fs from "fs"; const r = s.parse_body(fs.readfile(ARGV[0]), "xray");
const h = l.from_xray(r.outbounds[0]).outbound; print(join(",", r.names), " ", h.type, " ", h.obfs?.type, " ", h._x?.hyq?.congestion, " ", join("|", r.skipped));' $T/rs.json)
case "$R" in 'HY,FR,UDPM hysteria2 salamander bbr Heading: not a server (the address "120")') ok "Xray: a heading skipped, Hysteria2 read with its obfuscation and QUIC settings";; *) bad "real shapes (xray): $R";; esac
R=$(uc 'import * as l from "detour.links"; import * as s from "detour.subs"; import * as fs from "fs"; const r = s.parse_body(fs.readfile(ARGV[0]), "xray");
const x = l.to_xray(l.from_xray(r.outbounds[0]).outbound).xray; print(x.protocol, " ", x.settings.version, " ", x.streamSettings.hysteriaSettings.auth, " ", x.streamSettings.finalmask.udp[0].type, " ", x.streamSettings.finalmask.quicParams.congestion, " ", x.streamSettings.tlsSettings.fingerprint);' $T/rs.json)
[ "$R" = "hysteria 2 pw salamander bbr chrome" ] && ok "Hysteria2 back to Xray: the same server" || bad "hy2 to xray: $R"
R=$(uc 'import * as s from "detour.subs"; import * as fs from "fs"; const r = s.parse_body(fs.readfile(ARGV[0]));
print(join(",", r.names), " ", r.outbounds[0].type, " ", r.outbounds[0].obfs?.type, " ", r.outbounds[1].tls.reality.enabled, " ", r.outbounds[1].tls.fragment, " ", join("|", r.skipped));' $T/rs.json)
case "$R" in 'HY,FR hysteria2 salamander true true Heading: not a server (the address "120")|UDPM: '*', needs Xray') ok "sing-box: Hysteria2, Reality with tls.fragment for the fragments; other finalmask needs Xray";; *) bad "real shapes (sing-box): $R";; esac

echo "== reading chains (sing-box outbounds)"
cat > $T/sc.json <<J
{ "outbounds": [ { "type": "vless", "tag": "chain", "server": "10.199.2.2", "server_port": 8445, "uuid": "$U", "transport": { "type": "ws", "path": "/ws" }, "detour": "entry" },
  { "type": "socks", "tag": "entry", "server": "10.199.2.2", "server_port": 8446 },
  { "type": "vless", "tag": "blocked", "server": "10.199.2.2", "server_port": 8445, "uuid": "$U", "transport": { "type": "ws", "path": "/ws" } },
  { "type": "direct", "tag": "direct" } ] }
J
R=$(uc 'import * as s from "detour.subs"; import * as fs from "fs"; const r = s.parse_body(fs.readfile(ARGV[0])); print(join(",", r.names), " ", r.outbounds[0]._chain[0].type, " ", r.outbounds[0].detour ?? "-", " ", join("|", r.skipped));' $T/sc.json)
case "$R" in "chain,blocked socks - ") ok "sing-box outbounds: the entry point (detour) not a server of its own";; *) bad "sing-box chains: $R";; esac

echo "== the key, the DNS of the entry point"
R=$(uc 'import * as e from "detour.engines"; import * as l from "detour.links"; import * as fs from "fs"; const c = json(fs.readfile(ARGV[0])); const a = l.xray_chain(c, c[0]).xray, b = { ...a }; delete b._chain;
print(e.server_key(a, "x") != e.server_key(b, "x") ? "differ" : "same", " ", e.server_key(a, "x"));' $T/c4.json)
case "$R" in "differ x|10.199.2.2:443 via 10.199.2.2:1 10.199.2.2:2") ok "the key names the hops: $R";; *) bad "key: $R";; esac
echo '[ { "protocol": "vless", "settings": { "vnext": [ { "address": "final.t50.example", "port": 1, "users": [ { "id": "x" } ] } ] }, "_chain": [ { "protocol": "vless", "settings": { "vnext": [ { "address": "entry.t50.example", "port": 2, "users": [ { "id": "x" } ] } ] } } ] } ]' > $T/dns.json
uci -q batch <<U
set detour.t50dns=engine
set detour.t50dns.enabled=1
set detour.t50dns.outbound=$T/dns.json
U
R=$(ucode -L /usr/share/ucode -e 'import * as d from "detour.dns"; print(join(",", map(d.engine_hosts(), (h) => h.host)));')
uci -q delete detour.t50dns
echo "$R" | grep -q entry.t50.example && ok "the entry point's name is resolved around the tunnel" || bad "engine_hosts: $R"

echo "== a subscription of Xray configs with chains, on Xray"
cp $T/xc.json /www/t50-xc.json
uci -q batch <<U
set detour.txc=subscription
set detour.txc.url=http://127.0.0.1/t50-xc.json
set detour.txc.allow_private=1
set detour.txc.engine=xray
commit detour
U
R=$(detour sub-update txc)
echo "$R" | grep -q '"servers": 4' && ok "4 servers" || bad "txc: $R"
ubus call detour reload >/dev/null; sleep 5
X=/tmp/detour/engines/txc_sub_eng.json
[ "$(jsonfilter -i $X -e '@.outbounds[*].tag' | tr '\n' ' ')" = "s1 s2 s3 s4 c1-1 c2-1 " ] && ok "the outbounds: s1..s4, the hops c1-1 c2-1" || bad "tags: $(jsonfilter -i $X -e '@.outbounds[*].tag' | tr '\n' ' ')"
[ "$(jsonfilter -i $X -e '@.outbounds[@.tag="s1"].streamSettings.sockopt.dialerProxy')" = c1-1 ] && [ -z "$(jsonfilter -i $X -e '@.outbounds[@.tag="s1"].streamSettings.sockopt.mark')" ] \
	&& [ -n "$(jsonfilter -i $X -e '@.outbounds[@.tag="c1-1"].streamSettings.sockopt.mark')" ] && ok "s1 dials through c1-1, the mark on the hop" || bad "s1: $(jsonfilter -i $X -e '@.outbounds[0]')"
[ "$(jsonfilter -i $X -e '@.routing.balancers[0].selector[*]' | tr '\n' ' ')" = "s1 s2 s3 s4 " ] && [ "$(jsonfilter -i $X -e '@.observatory.subjectSelector[*]' | tr '\n' ' ')" = "s1 s2 s3 s4 " ] \
	&& ok "the balancer and the observatory: the servers only" || bad "selector: $(jsonfilter -i $X -e '@.routing.balancers[0].selector')"
grep -q proxySettings $X && bad "proxySettings in the config" || ok "no proxySettings (Xray 26 refuses it)"
grep -q _chain $X && bad "_chain left in the config" || ok "no _chain in the config"
xray run -test -c $X >/dev/null 2>&1 && ok "Xray accepts it" || bad "xray -test: $(xray run -test -c $X 2>&1 | tail -1)"
healthy txc_sub 90 && ok "healthy" || bad "txc not healthy"
R="$(check txc_sub 0) $(check txc_sub 1) $(check txc_sub 2) $(check txc_sub 3)"
[ "$R" = "ok ok ok fail" ] && ok "checks: through the entry point ok (both), the entry point itself ok, the final directly fails" || bad "checks: $R"
R=$(ubus call detour exits_info | jsonfilter -e '@.exits[@.name="txc_sub"].servers[0].chain[0]')
[ "$R" = "10.199.2.2:8444" ] && ok "LuCI: server 1 through 10.199.2.2:8444" || bad "chain for LuCI: $R"
# its "i" in the choice of servers: the server it goes through, described as the server itself is
I=$(ubus call detour sub_server_info '{"name":"txc_sub","index":0}')
[ "$(echo "$I" | jsonfilter -e '@.chain[0].server')" = 10.199.2.2 ] && [ "$(echo "$I" | jsonfilter -e '@.chain[0].port')" = 8444 ] && echo "$I" | jsonfilter -e '@.chain[0].proto' | grep -q . \
	&& [ -z "$(ubus call detour sub_server_info '{"name":"txc_sub","index":3}' | jsonfilter -e '@.chain[0]')" ] \
	&& ok "sub_server_info: server 1 through 10.199.2.2:8444 ($(echo "$I" | jsonfilter -e '@.chain[0].proto')), server 4 through none" || bad "info chain: $I"

echo "== sing-box outbounds with a chain, on sing-box"
cp $T/sc.json /www/t50-sc.json
uci -q batch <<U
set detour.tsc=subscription
set detour.tsc.url=http://127.0.0.1/t50-sc.json
set detour.tsc.allow_private=1
commit detour
U
R=$(detour sub-update tsc)
echo "$R" | grep -q '"servers": 2' && ok "2 servers" || bad "tsc: $R"
ubus call detour reload >/dev/null; sleep 5
S=/tmp/detour/engines/tsc_sub_eng.json
[ "$(jsonfilter -i $S -e '@.outbounds[@.tag="s1"].detour')" = c1-1 ] && [ -n "$(jsonfilter -i $S -e '@.outbounds[@.tag="c1-1"].routing_mark')" ] && [ -z "$(jsonfilter -i $S -e '@.outbounds[@.tag="s1"].routing_mark')" ] \
	&& ok "s1 dials through c1-1 (detour), the mark on the hop" || bad "sb s1: $(jsonfilter -i $S -e '@.outbounds')"
[ "$(jsonfilter -i $S -e '@.outbounds[@.tag="out"].outbounds[*]' | tr '\n' ' ')" = "s1 s2 " ] && [ "$(jsonfilter -i $S -e '@.inbounds[@.tag="check"].users[*].username' | tr '\n' ' ')" = "s1 s2 " ] \
	&& ok "urltest and the check inbound: the servers only" || bad "sb groups: $(jsonfilter -i $S -e '@.outbounds[@.tag="out"]')"
sing-box check -c $S >/dev/null 2>&1 && ok "sing-box accepts it" || bad "sing-box check: $(sing-box check -c $S 2>&1 | tail -1)"
healthy tsc_sub 90 && ok "healthy" || bad "tsc not healthy"
R="$(check tsc_sub 0) $(check tsc_sub 1)"
[ "$R" = "ok fail" ] && ok "checks: through the SOCKS entry point ok, directly fails" || bad "sb checks: $R"
R=$(ubus call detour sub_server_info '{"name":"tsc_sub","index":0}' | jsonfilter -e '@.chain[0].proto')
echo "$R" | grep -q SOCKS && ok "sub_server_info (sing-box): server 1 through a SOCKS entry point" || bad "sb info chain: $R"

echo "== an exit from a full Xray config with a chain"
echo "{ \"outbounds\": [ $(FIN ', "sockopt": { "dialerProxy": "entry" }' ', "tag": "proxy"'), $(ENT), { \"tag\": \"direct\", \"protocol\": \"freedom\" } ] }" > $T/xfull.json
R=$(uc 'import * as a from "detour.exitadd"; import * as fs from "fs"; const r = a.candidates(fs.readfile(ARGV[0])); print(length(r.candidates), " ", join(",", r.candidates[0].chain), " ", r.candidates[0].kind);' $T/xfull.json)
[ "$R" = "1 10.199.2.2:8444 xray" ] && ok "one candidate, through the entry point, on Xray" || bad "candidates: $R"
R=$(detour exit-add $T/xfull.json - t50x)
healthy t50x 90 && ok "t50x healthy (through the entry point)" || bad "t50x: $R"
R=$(detour exit-export t50x | jsonfilter -e '@.text')
[ "$(echo "$R" | jsonfilter -e '@.outbounds[0].streamSettings.sockopt.dialerProxy')" = hop-1 ] && [ "$(echo "$R" | jsonfilter -e '@.outbounds[1].tag')" = hop-1 ] 	&& ok "exported as an Xray config with its hop" || bad "export: $R"
R=$(uc 'import * as a from "detour.exitadd"; const r = a.candidates(ARGV[0]); print(length(r.candidates), " ", join(",", r.candidates[0].chain));' "$R")
[ "$R" = "1 10.199.2.2:8444" ] && ok "the export read back: one server through the entry point" || bad "re-import: $R"

echo "== cleanup"
cleanup
[ -z "$(uci show detour | grep -e txc -e tsc -e t50)" ] && ok "removed" || bad "left: $(uci show detour | grep -e txc -e tsc -e t50)"
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

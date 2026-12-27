#!/bin/sh
# TrustTunnel exits (tt.uc, engine type "trusttunnel"): the vendor's client as the engine of an exit.
# Server: trusttunnel_endpoint in netns tt1 (l2-tt.sh), self-signed, at 10.199.11.2:443 - that address is ALSO in
# policy px: the client's own connections are bound to their device (option bind = vtt1 here: the lab's server is not
# behind the default route) and must reach the server whatever the policies say.
# Needs: trusttunnel-client installed (Detour's feed), /tmp/trusttunnel_endpoint (static release build), the client VM.
CL=192.168.1.145
cl() { ssh -y -i /root/.ssh/id_dropbear root@$CL "$@" 2>/dev/null; }
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
expect() { if [ "$2" = "$3" ]; then ok "$1 ($2)"; else bad "$1: got '$2' want '$3'"; fi; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
st() { ubus call detour status | jsonfilter -e "@.exits[@.name=\"ttx\"].$1"; }
act() { ubus call detour status | jsonfilter -e '@.policies[@.name="px"].active'; }
epkts() { ip netns exec tt1 nft list chain inet ttcnt out | sed -n 's/.*packets \([0-9]*\).*/\1/p'; }
probe() { cl "curl -s -m 8 -o /dev/null -w '%{http_code}' https://1.0.0.1/cdn-cgi/trace"; }
T=/tmp/t53; mkdir -p $T; umask 077

# not installable everywhere (Detour's feed, the endpoint's release build): SKIP, not FAIL (all.sh)
{ [ -x /usr/bin/trusttunnel_client ] && [ -x /tmp/trusttunnel_endpoint ]; } || { echo "  skip trusttunnel-client or /tmp/trusttunnel_endpoint missing"; echo "RESULT: SKIP"; exit 0; }
LINK=$(sh /tmp/l2-tt.sh 1 | tail -1)
case "$LINK" in tt://*) ok "test server up" ;; *) bad "no server: $LINK"; exit 1 ;; esac
echo "$LINK" > $T/link
cd /etc/enodia-lab/tt1 && ip netns exec tt1 /tmp/trusttunnel_endpoint vpn.toml hosts.toml -c lab -a 10.199.11.2:443 -f toml > $T/ep.toml 2>/dev/null; cd /

echo "== parse: link, the endpoint's TOML, a client config"
expect "link kind" "$(detour exit-parse $T/link | jsonfilter -e '@.candidates[0].kind')" "trusttunnel"
expect "link server" "$(detour exit-parse $T/link | jsonfilter -e '@.candidates[0].server')" "tt1.lab"
expect "TOML kind" "$(detour exit-parse $T/ep.toml | jsonfilter -e '@.candidates[0].kind')" "trusttunnel"
expect "link = TOML" "$(detour link "$LINK" | md5sum)" "$(ucode -L /usr/share/ucode -e "import * as tt from 'detour.tt'; import * as fs from 'fs'; printf('%.J\\n', tt.from_toml(fs.readfile('$T/ep.toml')).outbound);" | md5sum)"
printf 'not a link\n' > $T/bad
[ -n "$(detour exit-parse $T/bad | jsonfilter -e '@.candidates[0].error' -e '@.error')" ] && ok "garbage refused" || bad "garbage parsed"
echo "tt://?AAEC" > $T/short
expect "incomplete link" "$(detour exit-parse $T/short | jsonfilter -e '@.candidates[0].error')" "tt://: no host name, address, user name, password"

echo "== add the exit"
detour exit-remove ttx >/dev/null 2>&1
r=$(detour exit-add $T/link - ttx)
expect "added" "$(echo "$r" | jsonfilter -e '@.added[0].kind')" "trusttunnel"
expect "engine type" "$(uci -q get detour.ttx_eng.type)" "trusttunnel"
uci -q batch <<'U'
set detour.ttx_eng.bind=vtt1
set detour.ttx.probe=https://1.0.0.1/cdn-cgi/trace
delete detour.px.exit
add_list detour.px.exit=ttx
delete detour.px.dst
add_list detour.px.dst=1.0.0.0/24
add_list detour.px.dst=10.199.11.2
commit detour
U
reload_config
DEV=$(uci -q get detour.ttx.device)
waitfor 1 "grep -c '^bound_if = \"vtt1\"' /tmp/detour/engines/ttx_eng.toml" 20 || true
waitfor 1 "ubus call service list '{\"name\":\"detour\"}' | grep -c '\"engine_ttx_eng\"'" 20 && ok "instance engine_ttx_eng" || bad "no engine instance ($(cat /tmp/detour/engines.err))"
F=/tmp/detour/engines/ttx_eng.toml
ls -l $F 2>/dev/null | grep -q '^-rw-------' && ok "client config mode 600" || bad "config: $(ls -l $F 2>&1)"
grep -q "^device_name = \"$DEV\"" $F && grep -q '^included_routes = \[\]' $F && grep -q '^killswitch_enabled = false' $F && grep -q '^bound_if = "vtt1"' $F && ok "config: own device, no routes, no kill-switch, bound to vtt1" || bad "config: $(grep -E 'device_name|included|killswitch|bound_if' $F)"
waitfor 1 "pidof trusttunnel_client | wc -w" 15; p=$(pidof trusttunnel_client)
[ -n "$p" ] && ok "client running (rss $(sed -n 's/^VmRSS:[ \t]*//p' /proc/$p/status))" || bad "client not running"
tr '\\0' '\\n' < /proc/$p/cmdline | grep -qx error && ok "client logs errors only" || bad "log level: $(tr '\\0' ' ' < /proc/$p/cmdline)"
grep -q 'GOMEMLIMIT' /proc/$p/environ 2>/dev/null && bad "Go limits on a C++ client" || ok "no Go limits"
waitfor true "st healthy" 40 && ok "ttx healthy" || bad "ttx not healthy ($(st up) $(st fails))"

echo "== traffic of policy px through TrustTunnel (its server is in px too)"
nft list set inet detour ttsrv4 | grep -q '10.199.11.2 . 443' && ok "its server past the policies (set ttsrv4)" || bad "ttsrv4: $(nft list set inet detour ttsrv4 | grep elements)"
# the client's own connections dropped on the router (on a router: the server's address in a policy of another exit,
# its kill-switch drops them; here the lab's private addresses never go by the policies - a drop of the router's own
# packets to the server stands in for it): the diagnosis says Detour drops them, not the provider
nft -f - <<'N'
table inet t53ks {
	chain post { type filter hook postrouting priority 0; meta skuid 0 ip daddr 10.199.11.2 tcp dport 443 drop; }
}
N
D=$(ubus -t 30 call detour exit_diag '{"name":"ttx"}')
[ "$(echo "$D" | jsonfilter -e '@.verdict')" = ks_drop ] && ok "diag: ks_drop (the router drops the client's own connections)" || bad "diag with a local drop: $(echo "$D" | jsonfilter -e '@.verdict')"
nft delete table inet t53ks
D=$(ubus -t 30 call detour exit_diag '{"name":"ttx"}')
[ "$(echo "$D" | jsonfilter -e '@.verdict')" != ks_drop ] && ok "without it: not ks_drop ($(echo "$D" | jsonfilter -e '@.verdict'))" || bad "still ks_drop"
waitfor ttx act 20 || true
conntrack -D -d 1.0.0.1 >/dev/null 2>&1
e0=$(epkts); r=$(probe); e1=$(epkts)
expect "via the endpoint" "$r $([ $((e1 - e0)) -gt 0 ] && echo 1 || echo 0)" "200 1"
expect "client's own connection" "$(netstat -tnp 2>/dev/null | grep -c '10.199.11.1:[0-9]* *10.199.11.2:443 *ESTABLISHED.*trusttunnel')" "1"

echo "== export: the link back"
x=$(detour exit-export ttx | jsonfilter -e '@.link')
expect "exported link parses to the same server" "$(detour link "$x" | jsonfilter -e '@.password')/$(detour link "$x" | jsonfilter -e '@.hostname')" "labpass1/tt1.lab"
echo "== the logs archive hides the password"
A=$(detour logs-archive | jsonfilter -e '@.file' -e '@.path' | head -n1)
if [ -s "$A" ]; then
	mkdir -p $T/logs; tar -xzf "$A" -C $T/logs 2>/dev/null
	grep -rq labpass1 $T/logs 2>/dev/null && bad "password in the logs archive" || ok "no password in the logs archive"
else bad "no logs archive ($A)"; fi

echo "== HTTP/3 (QUIC)"
cfg=$(detour exit-export ttx | jsonfilter -e '@.link')
o=$(detour link "$cfg" | sed 's/"upstream_protocol": "http2"/"upstream_protocol": "http3"/')
expect "config set" "$(detour exit-config-set ttx "$o" | jsonfilter -e '@.proto')" "TrustTunnel · HTTP/3"
waitfor 1 "grep -c '^upstream_protocol = \"http3\"' $F" 15 && ok "config: http3" || bad "config not http3"
sleep 3
waitfor true "st healthy" 40 && ok "ttx healthy over HTTP/3" || bad "not healthy over HTTP/3"
n=$(conntrack -L -p udp -d 10.199.11.2 2>/dev/null | grep -c 'dport=443'); [ "$n" -ge 1 ] && ok "QUIC to the server" || { bad "no UDP to the server"; conntrack -L -d 10.199.11.2 2>/dev/null; }
conntrack -D -d 1.0.0.1 >/dev/null 2>&1
e0=$(epkts); r=$(probe); e1=$(epkts)
expect "LAN traffic over HTTP/3" "$r $([ $((e1 - e0)) -gt 0 ] && echo 1 || echo 0)" "200 1"

echo "== an address by name: resolved by Detour (IPv4 first; IPv6 only with a route)"
grep -q ' tt1.lab$' /etc/hosts || { echo "10.199.11.2 tt1.lab" >> /etc/hosts; /etc/init.d/dnsmasq reload; sleep 2; }
o=$(detour link "$(detour exit-export ttx | jsonfilter -e '@.link')" | sed 's|"10.199.11.2:443"|"tt1.lab:443"|')
expect "config set" "$(detour exit-config-set ttx "$o" | jsonfilter -e '@.error')" ""
waitfor 1 "grep -c '^addresses = \[\"10.199.11.2:443\"\]' $F" 15 && ok "config: the name resolved" || bad "config: $(grep ^addresses $F)"
expect "kept by name in Detour's JSON" "$(jsonfilter -i $(uci -q get detour.ttx_eng.outbound) -e '@.addresses[0]')" "tt1.lab:443"
waitfor true "st healthy" 40 && ok "healthy by name" || bad "not healthy by name"
sed -i '/ tt1.lab$/d' /etc/hosts; /etc/init.d/dnsmasq reload

echo "== the tun address flushed (netifd) -> put back"
ip -4 addr flush dev $DEV
waitfor 1 "ip -4 -o addr show dev $DEV | grep -c ' inet '" 15 && ok "address back" || bad "ttx has no address"
waitfor true "st healthy" 30 && ok "healthy again" || bad "not healthy after the flush"

echo "== the server stops -> exit down, kill-switch: no leak"
kill $(ip netns pids tt1) 2>/dev/null
waitfor false "st healthy" 45 && ok "ttx down" || bad "ttx still healthy ($(ip netns pids tt1))"
expect "no reconnection log while it is down" "$(logread | grep -c 'trusttunnel_client.*Waiting recovery')" "0"
expect "blocked" "$(probe)" "000"
sh /tmp/l2-tt.sh 1 >/dev/null
waitfor true "st healthy" 60 && ok "back when the server is" || bad "not back"

echo "== the server's own subscription"
OB=$(uci -q get detour.ttx_eng.outbound)
# the lab's server is in a private network: allowed for this engine (the SSRF guard refuses another host there)
uci set detour.ttx_eng.allow_private=1; uci commit detour
o=$(detour link "$(detour exit-export ttx | jsonfilter -e '@.link')" | sed 's|"type": "trusttunnel"|"type": "trusttunnel", "subscription_url": "https://lab:labpass1@tt1.lab/subscription"|')
expect "subscription address set" "$(detour exit-config-set ttx "$o" | jsonfilter -e '@.error')" ""
r=$(detour sub-update ttx_eng)
expect "updated, changed" "$(echo "$r" | jsonfilter -e '@.changed')" "true"
expect "parameters from the subscription" "$(jsonfilter -i $OB -e '@.name')/$(jsonfilter -i $OB -e '@.upstream_protocol')/$(jsonfilter -i $OB -e '@.subscription_url' | grep -c tt1.lab)" "Lab sub 1/http2/1"
expect "again: nothing changed" "$(detour sub-update ttx_eng | jsonfilter -e '@.changed')" "false"
expect "--due: not due yet" "$(detour sub-update --due | grep -c ttx_eng)" "0"
expect "status file" "$(jsonfilter -i /tmp/detour/subs/tt-ttx_eng.status -e '@.ok')" "true"
expect "no subscription address in the log" "$(logread | grep -c 'labpass1@')" "0"
A=$(detour logs-archive | jsonfilter -e '@.file' -e '@.path' | head -n1)
rm -rf $T/logs2; mkdir -p $T/logs2; tar -xzf "$A" -C $T/logs2 2>/dev/null
grep -rq labpass1 $T/logs2 2>/dev/null && bad "password in the logs archive (subscription address)" || ok "no subscription password in the logs archive"
waitfor true "st healthy" 60 && ok "healthy after the update" || bad "not healthy after the update"
cp $OB $T/ob.json
sed -i 's|labpass1@|labpass1x@|' $OB
r=$(detour sub-update ttx_eng)
expect "wrong password: an error, the server kept" "$(echo "$r" | jsonfilter -e '@.error' | grep -c 'did not answer')/$(jsonfilter -i $OB -e '@.name')" "1/Lab sub 1"
expect "the error has no password" "$(echo "$r" | grep -c labpass)" "0"
cp $T/ob.json $OB
echo "== a link of the subscription only"
ucode -L /usr/share/ucode -e "import * as tt from 'detour.tt'; print(tt.to_link({ type: 'trusttunnel', subscription_url: 'https://lab:labpass1@tt1.lab/subscription', name: 'Only sub' }), '\n');" > $T/sublink
expect "parsed: the subscription's host" "$(detour exit-parse $T/sublink | jsonfilter -e '@.candidates[0].server')/$(detour exit-parse $T/sublink | jsonfilter -e '@.candidates[0].subscription')" "tt1.lab/true"
r=$(detour exit-add $T/sublink - ttsub)
# (without a name in the DNS it does not answer; with one it is an address of a private network, which is refused)
expect "not reachable (self-signed, no name): not added" "$(echo "$r" | grep -cE 'did not answer|into a private network')/$(uci -q get detour.ttsub_eng)" "1/"
expect "the note has no password" "$(echo "$r" | grep -c labpass)" "0"

echo "== cleanup"
detour exit-remove ttx >/dev/null
uci -q batch <<'U'
delete detour.px.exit
add_list detour.px.exit=sbx
add_list detour.px.exit=xrx
delete detour.px.dst
add_list detour.px.dst=1.0.0.0/24
commit detour
U
reload_config
[ -z "$(uci -q get detour.ttx_eng)" ] && [ ! -e $F ] || sleep 5
[ -z "$(uci -q get detour.ttx_eng)" ] && ok "removed" || bad "engine left"
rm -rf $T
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

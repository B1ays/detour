#!/bin/sh
# A-5 from the package: router DNS via policy "vpn"; all its exits down -> dnsproxy (DoH/DoT/DoQ) direct.
CL=192.168.1.145
cl() { ssh -y -i /root/.ssh/id_dropbear root@$CL "$@" 2>/dev/null; }
q() { cl "nslookup -timeout=3 $1 192.168.1.1 2>&1" | awk '/^Address: [0-9.]+$/{a=$2} END{print a?"ok":"FAIL"}'; }
. /tmp/lab-lib.sh
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
expect() { if [ "$2" = "$3" ]; then ok "$1 ($2)"; else bad "$1: got '$2' want '$3'"; fi; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
dmode() { ubus call detour status | jsonfilter -e '@.dns'; }
excnt() { ip netns exec ex$1 nft list chain ip exnat cnt 2>/dev/null | sed -n 's/.*packets \([0-9]*\).*/\1/p' | head -n1; }
skuid() { nft list chain inet detour output | grep skuid | sed -n 's/.*skuid \([0-9]*\).*/\1/p'; }
# the whole command line of the running dnsproxy (ps w cuts long ones)
dpargs() { for p in $(pidof dnsproxy); do tr '\0' ' ' < /proc/$p/cmdline; echo; done; }
# Detour's upstreams for dnsmasq: its servers-file in the conf-dir, named by its own conf (not /etc/config/dhcp)
srvf() { ls /tmp/dnsmasq.*.d/.detour.servers 2>/dev/null | head -n1; }
managed() { grep -qx no-resolv /tmp/dnsmasq.*.d/detour.conf 2>/dev/null && grep -q "^servers-file=$(srvf)$" /tmp/dnsmasq.*.d/detour.conf && echo yes || echo no; }

apk info -e dnsproxy >/dev/null || apk add -q dnsproxy
/etc/init.d/dnsproxy disable 2>/dev/null; /etc/init.d/dnsproxy stop 2>/dev/null
# the list of encrypted servers (dns_upstream) wins over dns_provider: none left from before
uci -q delete detour.main.dns_upstream; uci -q delete detour.main.dns_fallback; uci -q delete detour.main.force_dns
uci -q delete detour.main.dns_backup; uci -q delete detour.main.dns_zones
echo "== enable dns=tunnel"
uci set detour.main.dns=tunnel; uci set detour.main.dns_policy=vpn; uci commit detour; reload_config
# wait for the apply (a previous one may still be restarting dnsmasq in the slow emulation), not a fixed time
waitfor tunnel dmode 30 || true
waitfor yes managed 15 || true
expect "detour.conf: no-resolv and its servers-file" "$(managed)" "yes"
expect "/etc/config/dhcp untouched" "$(uci -q get dhcp.@dnsmasq[0].noresolv)$(uci -q get dhcp.@dnsmasq[0].serversfile)$(uci -q get dhcp.@dnsmasq[0].detour_managed)" ""
expect "servers file" "$(cat "$(srvf)" | tr '\n' ' ')" "server=1.1.1.1 server=1.0.0.1 "
waitfor dnsproxy "ps w | grep '[d]nsproxy -l 127.0.0.1' | awk '{print \$2}' | head -n1" 15 && ok "dnsproxy runs as user dnsproxy" || bad "dnsproxy user: $(ps w | grep '[d]nsproxy -l')"
expect "skuid exemption rule for dnsproxy" "$(skuid | grep -cx "$(id -u dnsproxy)")" "1"
expect "mode" "$(dmode)" "tunnel"
# the router's queries (dnsmasq for the client) leaving through wgx1: DNS packets only, not the exit's other traffic
xwatch lo 127.0.0.255; nft list chain inet labx post | grep -q 'comment "dns wgx1"' || nft add rule inet labx post oifname wgx1 udp dport 53 counter comment '"dns wgx1"'
dnsw() { _c=$(nft list chain inet labx post | grep 'comment "dns wgx1"' | sed -n 's/.*packets \([0-9]*\).*/\1/p'); echo ${_c:-0}; }
a=$(dnsw); cl "nslookup -timeout=3 x$(date +%s).example.org 192.168.1.1" >/dev/null 2>&1; r=$(q example.net); expect "client DNS via tunnel" "$r $(( $(dnsw) - a > 0 ? 1 : 0 ))" "ok 1"

echo "== all exits down -> fallback"
ifdown wgx1; ifdown wgx2
waitfor fallback dmode 15 && ok "mode fallback" || bad "mode $(dmode)"
expect "servers file" "$(cat "$(srvf)")" "server=127.0.0.1#5354"
expect "client DNS via dnsproxy" "$(q example.com)" "ok"
expect "policy traffic still blocked" "$(cl "curl -s -m 5 -o /dev/null -w '%{http_code}' https://1.1.1.1/cdn-cgi/trace")" "000"

echo "== exits back -> tunnel"
ifup wgx1; ifup wgx2
waitfor tunnel dmode 25 && ok "mode tunnel" || bad "mode $(dmode)"
expect "client DNS" "$(q example.org)" "ok"

echo "== engines' own server names resolve around the tunnels (BE7000: st_main needed itself to find its server)"
# two throw-away engines with server NAMES: one chained to exit alt (wgx2), one direct
printf '{"type":"shadowsocks","server":"chained.example","server_port":1,"method":"none","password":"x"}' > /tmp/te1.json
printf '{"type":"shadowsocks","server":"direct.example","server_port":1,"method":"none","password":"x"}' > /tmp/te2.json
uci -q batch <<'U'
set detour.te1=engine
set detour.te1.type=singbox
set detour.te1.enabled=0
set detour.te1.outbound=/tmp/te1.json
set detour.te1.via=alt
set detour.te2=engine
set detour.te2.type=singbox
set detour.te2.enabled=0
set detour.te2.outbound=/tmp/te2.json
commit detour
U
ubus call detour reload >/dev/null; sleep 2
C=$(cat /tmp/dnsmasq.*.d/detour.conf 2>/dev/null)
[ -n "$C" ] && ! echo "$C" | grep -q 'chained.example' && ok "disabled engines: no lines" || bad "disabled engine: $( [ -z "$C" ] && echo 'no detour.conf' || echo 'got DNS lines')"
uci set detour.te1.enabled=1; uci set detour.te2.enabled=1; uci commit detour
# enabled engines with junk outbounds would fail to start: only the DNS side is looked at, then removed
ubus call detour reload >/dev/null; sleep 2
C=$(cat /tmp/dnsmasq.*.d/detour.conf)
# managed (0.6.7): a chained one too to dnsproxy, not openly through its carrying exit (UP-03)
grep -qx "server=/chained.example/127.0.0.1#$(uci -q get detour.main.dns_fallback_port || echo 5354)" "$(srvf)" && ! echo "$C" | grep -q chained.example \
	&& ok "chained engine: asked dnsproxy, not openly through its carrying exit" || bad "chained: $(grep -h chained.example "$(srvf)" /tmp/dnsmasq.*.d/detour.conf)"
W=$(sed -n 's/^nameserver \([0-9.]*\)$/\1/p' /tmp/resolv.conf.d/resolv.conf.auto | head -1)
# a direct one: in the servers-file (managed), to dnsproxy - it goes direct, the provider does not see the name
grep -qx "server=/direct.example/127.0.0.1#$(uci -q get detour.main.dns_fallback_port || echo 5354)" "$(srvf)" && ok "direct engine: asked dnsproxy" || bad "direct: $(grep direct.example "$(srvf)" /tmp/dnsmasq.*.d/detour.conf)"
for s in te1 te2; do uci delete detour.$s; done; uci commit detour; rm -f /tmp/te1.json /tmp/te2.json; ubus call detour reload >/dev/null

echo "== dnsproxy missing: the fallback uses the provider DNS, not nothing"
apk del -q dnsproxy >/dev/null 2>&1
ifdown wgx1; ifdown wgx2
waitfor fallback dmode 25 && ok "mode fallback" || bad "mode $(dmode)"
grep -q "^server=$W$" "$(srvf)" && ok "servers file: provider DNS" || bad "servers: $(cat "$(srvf)")"
expect "client DNS without dnsproxy" "$(q example.org)" "ok"
# through the tunnel works on dnsmasq alone: no config error for a missing dnsproxy (only encrypted needs it)
ubus call detour reload >/dev/null; ubus call detour status | jsonfilter -e "@.errors[*]" | grep -q "dnsproxy is not installed" && bad "an error for the tunnel mode without dnsproxy" || ok "no error: the tunnel mode needs no dnsproxy"
[ "$(ubus call detour status | jsonfilter -e '@.dnsproxy')" = false ] && ok "status: no dnsproxy" || bad "status.dnsproxy"
# plain DNS off (main.dns_plain_fallback 0): no provider's DNS instead - the names wait for dnsproxy's port, an error says why
uci set detour.main.dns_plain_fallback=0; uci commit detour; ubus call detour reload >/dev/null
waitfor 1 "grep -cx 'server=127.0.0.1#$(uci -q get detour.main.dns_fallback_port || echo 5354)' $(srvf)" 20
grep -qx "server=127.0.0.1#$(uci -q get detour.main.dns_fallback_port || echo 5354)" "$(srvf)" && ! grep -q "^server=$W$" "$(srvf)" \
	&& ok "plain DNS off, no dnsproxy: not the provider's DNS" || bad "strict servers: $(cat "$(srvf)")"
ubus call detour status | jsonfilter -e "@.errors[*]" | grep -q "the names of the VPN servers are not looked up" && ok "plain DNS off, no dnsproxy: an error says so" || bad "no strict error: $(ubus call detour status | jsonfilter -e '@.errors[*]')"
uci delete detour.main.dns_plain_fallback; uci commit detour; ubus call detour reload >/dev/null
ifup wgx1; ifup wgx2; apk add -q dnsproxy; /etc/init.d/dnsproxy disable 2>/dev/null; /etc/init.d/dnsproxy stop 2>/dev/null
waitfor tunnel dmode 25 && ok "back to tunnel" || bad "mode $(dmode)"

echo "== dns=encrypted: the router always asks dnsproxy (DoH/DoT/DoQ), directly, whatever the exits do"
uci set detour.main.dns=encrypted; uci commit detour; reload_config; sleep 6
waitfor encrypted dmode 20 && ok "mode encrypted" || bad "mode $(dmode)"
grep -qx "server=127.0.0.1#$(uci -q get detour.main.dns_fallback_port || echo 5354)" "$(srvf)" && ok "servers file: dnsproxy" || bad "servers: $(cat "$(srvf)")"
waitfor 1 "ps w | grep -c '[d]nsproxy -l 127.0.0.1'" 15 && ok "dnsproxy running" || bad "no dnsproxy"
[ -n "$(skuid)" ] && ok "dnsproxy exempt from the policies (skuid $(skuid))" || bad "no skuid rule"
expect "client DNS" "$(q example.org)" "ok"
ifdown wgx1; ifdown wgx2; sleep 8
expect "still encrypted with every exit down" "$(dmode)" "encrypted"
waitfor ok "q example.net" 20 && ok "client DNS with every exit down" || bad "client DNS with every exit down"
ifup wgx1; ifup wgx2

echo "== a known provider: its addresses and its own bootstrap, the protocol chosen"
uci set detour.main.dns_provider=quad9; uci set detour.main.dns_proto=tls; uci commit detour
R=$(detour dns-upstreams)
[ "$(echo "$R" | sed -n 1p)" = "tls://dns.quad9.net" ] && [ "$(echo "$R" | sed -n 2p)" = "9.9.9.9:53 149.112.112.112:53" ] \
	&& ok "quad9 + tls -> tls://dns.quad9.net, bootstrap its own servers" || bad "dns-upstreams: $R"
reload_config
waitfor 1 "dpargs | grep -c -- '-u tls://dns.quad9.net -b 9.9.9.9:53 -b 149.112.112.112:53'" 20 && ok "dnsproxy restarted with it" || bad "dnsproxy: $(dpargs)"
# a live answer through it: DoH (853, DoT/DoQ, is cut on some networks), dnsmasq's cache dropped first
uci set detour.main.dns_proto=https; uci commit detour; reload_config
waitfor 1 "dpargs | grep -c -- '-u https://dns.quad9.net/dns-query '" 20 && ok "DoH chosen: dnsproxy restarted with it" || bad "dnsproxy (DoH): $(dpargs)"
killall -HUP dnsmasq; sleep 1
waitfor ok "q example.com" 25 && ok "client DNS through Quad9 DoH" || bad "client DNS through Quad9 DoH"
uci set detour.main.dns_proto=quic; uci commit detour
[ "$(detour dns-upstreams | sed -n 1p)" = "https://dns.quad9.net/dns-query" ] && ok "a protocol it lacks (DoQ): its first, DoH" || bad "quic on quad9: $(detour dns-upstreams | sed -n 1p)"
ubus call detour reload >/dev/null; sleep 2
ubus call detour status | jsonfilter -e "@.errors[*]" | grep -q "Quad9 has no quic" && ok "and the status says so" || bad "no error for the missing protocol"
B0=$(uci -q delete detour.main.dns_provider; detour dns-upstreams)
uci set detour.main.dns_provider=nosuch; uci commit detour
[ "$(detour dns-upstreams)" = "$B0" ] && ok "an unknown provider: the addresses given (or the defaults), as without one" || bad "unknown provider: $(detour dns-upstreams) vs $B0"
# every provider and protocol of the table answers (a dnsproxy of its own on a spare port, the lab's internet)
DP=$(command -v dnsproxy)
# DoT and DoQ (port 853) are cut by some networks (the lab's own line, Russian ISPs): checked only where 853 gets out
NPP=0; open853=0; curl -sv -m 5 -o /dev/null telnet://9.9.9.9:853 2>&1 | grep -q '^\* Connected' && open853=1
# all at once, each on a port of its own (one after another took up to 30 s each)
W3=/tmp/t3-dp; rm -rf $W3; mkdir -p $W3; port=5399; NL=0
for pp in $(ucode -L /usr/share/ucode -e 'import * as d from "detour.dnsprov"; for (let p in d.list()) for (let k in p.protos) print(p.id, ":", k, " ");'); do
	NPP=$((NPP + 1))
	case "$pp" in *:tls|*:quic) [ $open853 = 1 ] || { echo "  skip $pp: port 853 does not get out of this network"; continue; } ;; esac
	R=$(ucode -L /usr/share/ucode -e 'import * as d from "detour.dnsprov"; const a = split(ARGV[0], ":"); const r = d.resolve(a[0], a[1]); print(join(" ", map(r.upstreams, (u) => "-u " + u)), " ", join(" ", map(r.bootstrap, (b) => "-b " + b)));' -- "$pp")
	port=$((port + 1)); NL=$((NL + 1))
	(
		$DP -l 127.0.0.1 -p $port $R >$W3/$pp.log 2>&1 & P=$!
		# the emulated lab is slow at TLS/QUIC handshakes: up to 30 s, the first answer counts
		a=0; i=0; while [ $i -lt 15 ] && [ "$a" = 0 ]; do sleep 2; a=$(nslookup -port=$port example.com 127.0.0.1 2>/dev/null | grep -A1 '^Name' | grep -c Address); i=$((i+1)); done
		kill $P 2>/dev/null; wait $P 2>/dev/null
		echo "$a" > $W3/$pp.res
	) &
	[ $((port % 5)) = 4 ] && wait   # five at a time: each dnsproxy takes memory on the small lab router
done
wait
for f in $W3/*.res; do
	[ -e "$f" ] || continue
	pp=$(basename $f .res)
	[ "$(cat $f)" -gt 0 ] && ok "$pp answers" || bad "$pp: no answer ($(grep -iE 'error|fail' $W3/$pp.log | tail -n 1 | cut -c1-200))"
done
[ "$(ls $W3/*.res 2>/dev/null | wc -l)" = $NL ] || bad "$NL providers started, $(ls $W3/*.res 2>/dev/null | wc -l) results"
rm -rf $W3
[ $NPP -gt 0 ] || bad "no provider listed (dnsprov.list() failed)"
uci -q delete detour.main.dns_provider; uci -q delete detour.main.dns_proto; uci commit detour

echo "== several encrypted servers (dns_upstream): all asked at once, each one checked on its own"
uci -q delete detour.main.dns_upstream
for u in cloudflare:https adguard:https quad9:quic custom; do uci add_list detour.main.dns_upstream=$u; done
uci -q delete detour.main.dns_fallback; uci add_list detour.main.dns_fallback=https://192.0.2.1/dns-query; uci commit detour
R=$(detour dns-upstreams)
[ "$(echo "$R" | sed -n 1p)" = "https://cloudflare-dns.com/dns-query https://unfiltered.adguard-dns.com/dns-query https://dns.quad9.net/dns-query https://192.0.2.1/dns-query" ] \
	&& ok "upstreams: the three providers and the own server" || bad "upstreams: $(echo "$R" | sed -n 1p)"
[ "$(echo "$R" | sed -n 2p)" = "1.1.1.1:53 1.0.0.1:53 94.140.14.140:53 94.140.14.141:53 9.9.9.9:53 149.112.112.112:53" ] \
	&& ok "bootstrap: the plain servers of every provider" || bad "bootstrap: $(echo "$R" | sed -n 2p)"
reload_config
waitfor 1 "dpargs | grep -c -- '--upstream-mode=parallel -u https://cloudflare-dns.com/dns-query -u https://unfiltered.adguard-dns.com/dns-query -u https://dns.quad9.net/dns-query -u https://192.0.2.1/dns-query '" 20 \
	&& ok "dnsproxy asks all of them at once" || bad "dnsproxy: $(dpargs)"
ubus call detour reload >/dev/null
ubus call detour status | jsonfilter -e "@.errors[*]" | grep -q "Quad9 has no quic" && ok "a protocol it lacks is reported" || bad "no error for quad9:quic"
dchk() { ubus call detour dns_check >/dev/null; i=0; while [ $i -lt 45 ]; do sleep 2; S=$(ubus call detour dns_state); [ "$(echo "$S" | jsonfilter -e '@.running')" = false ] && break; i=$((i+1)); done; }
t0=$(date +%s); dchk; t1=$(date +%s)
OWN=https://192.0.2.1/dns-query
[ "$(echo "$S" | jsonfilter -e '@.servers[*].key' | tr '\n' ' ')" = "cloudflare:https adguard:https quad9:https $OWN " ] && ok "dns_state: one entry per server, in $((t1 - t0)) s" || bad "dns_state: $S"
[ "$(echo "$S" | jsonfilter -e "@.servers[@.key='$OWN'].ok")" = false ] && [ -n "$(echo "$S" | jsonfilter -e "@.servers[@.key='$OWN'].down_since")" ] \
	&& ok "the dead own server: does not answer, since $(echo "$S" | jsonfilter -e "@.servers[@.key='$OWN'].down_since")" || bad "own: $(echo "$S" | jsonfilter -e "@.servers[@.key='$OWN']")"
echo "$S" | jsonfilter -e '@.servers[@.ok=true].key' | grep -q . && ok "the providers that answer: $(echo "$S" | jsonfilter -e '@.servers[@.ok=true].key' | tr '\n' ' ')" || bad "none answers: $S"
D1=$(echo "$S" | jsonfilter -e "@.servers[@.key='$OWN'].down_since"); sleep 2; dchk
[ "$(echo "$S" | jsonfilter -e "@.servers[@.key='$OWN'].down_since")" = "$D1" ] && ok "the second check keeps since when it is down" || bad "down_since moved: $S"
waitfor ok "q example.com" 25 && ok "client DNS with one dead server among them" || bad "client DNS with a dead server"
uci -q delete detour.main.dns_upstream; uci -q delete detour.main.dns_fallback; uci commit detour

echo "== backup servers and zones (dns_backup, dns_zones)"
# plain servers stand in for encrypted ones (DoH is not reachable from the lab): 127.0.0.1:5397 silent, 10.0.2.3 answers
uci -q batch <<'U'
add_list detour.main.dns_upstream=custom
add_list detour.main.dns_fallback=127.0.0.1:5397
add_list detour.main.dns_fallback=udp://10.0.2.3:53
add_list detour.main.dns_fallback=tcp://10.0.2.3:53
add_list detour.main.dns_backup=udp://10.0.2.3:53
add_list detour.main.dns_zones='tcp://10.0.2.3:53 only Example.NET. home.arpa'
add_list detour.main.dns_zones='udp://10.0.2.3:53 except ru'
commit detour
U
R=$(detour dns-upstreams)
expect "main: the silent one for all names, the zones to their own server" "$(echo "$R" | sed -n 1p)" "127.0.0.1:5397 [/example.net/]tcp://10.0.2.3:53 [/home.arpa/]tcp://10.0.2.3:53 [/ru/]#"
expect "backup: its own zones kept from it" "$(echo "$R" | sed -n 3p)" "udp://10.0.2.3:53 [/example.net/]127.0.0.1:1 [/home.arpa/]127.0.0.1:1 [/ru/]127.0.0.1:1"
reload_config
waitfor 1 "dpargs | grep -c -- '-u 127.0.0.1:5397 -u \[/example.net/\]tcp://10.0.2.3:53 .* -f udp://10.0.2.3:53 -f \[/example.net/\]127.0.0.1:1 '" 20 && ok "dnsproxy: -u and -f" || bad "dnsproxy: $(dpargs)"
dq() { nslookup -timeout=5 -port=$(uci -q get detour.main.dns_fallback_port || echo 5354) "$1" 127.0.0.1 2>&1 | grep -cE '^Address: [0-9]+[.]' | grep -q '^[1-9]' && echo ok || echo FAIL; }
waitfor ok "dq b$(date +%s).93.184.215.14.nip.io" 15 && ok "the main one silent: the backup one answers" || bad "no answer with the main server silent"
expect "a zone of its own server" "$(dq example.net)" "ok"
expect "a zone the backup one may not take: no answer" "$(dq z$(date +%s).ru)" "FAIL"
ubus call detour reload >/dev/null; sleep 1
grep -qx "server=/example.net/home.arpa/127.0.0.1#$(uci -q get detour.main.dns_fallback_port || echo 5354)" "$(srvf)" && ok "servers file: the zones to dnsproxy (also through the tunnel)" || bad "servers: $(cat "$(srvf)")"
grep -qx "rebind-domain-ok=/example.net/home.arpa/" /tmp/dnsmasq.*.d/detour.conf && ok "detour.conf: their local addresses let through" || bad "rebind: $(grep rebind /tmp/dnsmasq.*.d/detour.conf)"
dchk
expect "dns_state: roles" "$(echo "$S" | jsonfilter -e '@.servers[*].role' | tr '\n' ' ')" "main backup main "
expect "dns_state: the backup one checked" "$(echo "$S" | jsonfilter -e "@.servers[@.key='udp://10.0.2.3:53'].ok")" "true"
expect "dns_state: the zone server checked by its zone" "$(echo "$S" | jsonfilter -e "@.servers[@.key='tcp://10.0.2.3:53'].ok")" "true"
uci add_list detour.main.dns_zones='127.0.0.1:5397 only x.example'; uci commit detour
ubus call detour reload >/dev/null
ubus call detour status | jsonfilter -e "@.errors[*]" | grep -q "no main encrypted DNS server takes all names" && ok "no main server for all names: reported" || bad "no error for an all-zones main list"
expect "and dnsproxy still has a general server" "$(detour dns-upstreams | sed -n 1p | cut -d' ' -f1)" "127.0.0.1:1"
uci -q delete detour.main.dns_upstream; uci -q delete detour.main.dns_fallback; uci -q delete detour.main.dns_backup; uci -q delete detour.main.dns_zones; uci commit detour
reload_config
expect "the defaults again: no backup line" "$(detour dns-upstreams | sed -n 3p)" ""

echo "== interception of the devices' DNS (force_dns): auto, always, off"
fd() { ubus call detour reload >/dev/null; echo "$(nft list chain inet detour dnsredir | grep -c 'redirect to :53') $(nft list chain inet detour dotblock | grep -c 'th dport 853')"; }
uci set detour.main.force_dns=0; uci commit detour; expect "off: no redirect, 853 open" "$(fd)" "0 0"
uci set detour.main.force_dns=1; uci commit detour; expect "always: redirect and 853 closed" "$(fd)" "1 1"
uci -q delete detour.main.force_dns; uci set detour.t3fd=policy; uci set detour.t3fd.id=33; uci add_list detour.t3fd.exit=warp
uci set detour.t3fdl=list; uci set detour.t3fdl.policy=t3fd; uci set detour.t3fdl.kind=domain; uci set detour.t3fdl.file=/tmp/t3fd.txt; uci commit detour
echo example.net > /tmp/t3fd.txt
A0=$(ucode -L /usr/share/ucode -e 'import * as c from "detour.core"; let n = 0; for (let p in c.load().policies) if (p.enabled && length(p.domains)) n++; print(n);')
[ "$A0" = 0 ] && expect "auto: on for a domain list alone (no policy has sites)" "$(fd)" "1 1" || ok "skip: a policy with sites is on here ($A0)"
uci -q delete detour.t3fd; uci -q delete detour.t3fdl; uci commit detour; rm -f /tmp/t3fd.txt; ubus call detour reload >/dev/null

echo "== a DNS server of the home network is left alone; more interfaces"
uci set detour.main.force_dns=1; uci add_list detour.main.dns_ifs=tailscale0; uci add_list detour.main.dns_ifs='zt*'; uci commit detour; ubus call detour reload >/dev/null
R=$(nft list chain inet detour dnsredir)
echo "$R" | grep -q 'fib daddr oifname @lan_ifs return' && ok "queries to a server of the home networks are not redirected" || bad "no LAN exemption: $R"
[ "$(echo "$R" | grep -c 'redirect to :53')" = 3 ] && echo "$R" | grep -q 'iifname "zt\*"' && ok "dns_ifs: tailscale0 and zt* redirected too" || bad "dns_ifs: $R"
[ "$(nft list chain inet detour dotblock | grep -c 'th dport 853')" = 3 ] && ok "and their 853 closed" || bad "dotblock: $(nft list chain inet detour dotblock)"
uci -q delete detour.main.dns_ifs; uci -q delete detour.main.force_dns; uci commit detour

echo "== DNS over HTTPS of the public servers"
uci set detour.main.doh_block=1; uci commit detour; ubus call detour reload >/dev/null; sleep 3
nft list set inet detour doh4 | grep -q '8\.8\.8\.8' && nft list set inet detour doh6 | grep -q '2001:4860:4860::8888' && ok "doh4 / doh6 filled" || bad "doh sets: $(nft list set inet detour doh4 | head -5)"
cl "nslookup -timeout=3 dns.google 192.168.1.1" | grep -q NXDOMAIN && ok "dns.google: no such name" || bad "dns.google resolves: $(cl "nslookup -timeout=3 dns.google 192.168.1.1" | tail -2)"
cl "nslookup -timeout=3 use-application-dns.net 192.168.1.1" | grep -q NXDOMAIN && ok "the Firefox canary: no such name" || bad "canary"
t=$(date +%s); c=$(cl "curl -s -m 8 -o /dev/null -w '%{http_code}' https://8.8.8.8/"); d=$(( $(date +%s) - t ))
[ "$c" = 000 ] && [ $d -le 4 ] && ok "https://8.8.8.8 refused at once ($d s)" || bad "https://8.8.8.8: $c in $d s"
uci set detour.main.doh_block=0; uci commit detour; ubus call detour reload >/dev/null; sleep 3
c=$(cl "curl -s -m 8 -o /dev/null -w '%{http_code}' https://8.8.8.8/")
[ "$c" != 000 ] && ok "off: https://8.8.8.8 answers ($c)" || bad "off: still refused"
cl "nslookup -timeout=3 dns.google 192.168.1.1" | grep -q '^Address: [0-9]' && ok "off: dns.google resolves" || bad "off: dns.google"

echo "== the encrypted servers all silent: the provider's DNS meanwhile, and back"
plain() { ubus call detour status | jsonfilter -e '@.dns_plain'; }
nft add table inet t3x; nft add chain inet t3x out '{ type filter hook output priority -50; }'
nft add rule inet t3x out meta skuid $(id -u dnsproxy) counter drop
t=$(date +%s); i=0; while [ $i -lt 75 ] && [ -z "$(plain)" ]; do sleep 2; i=$((i+1)); done
[ -n "$(plain)" ] && ok "noticed in $(( $(date +%s) - t )) s" || bad "not noticed in 150 s"
grep -q "^server=$W$" "$(srvf)" && ok "servers file: the provider's DNS" || bad "servers: $(cat "$(srvf)")"
# a name nobody asked before (no cache answers it) that has a public address (rebind protection drops private ones)
waitfor ok "q t$(date +%s).93.184.215.14.nip.io" 20 && ok "client DNS meanwhile" || bad "client DNS while dnsproxy is cut"
[ -n "$(ubus call detour dns_state | jsonfilter -e '@.plain')" ] && ok "dns_state says so (LuCI)" || bad "dns_state.plain"
nft delete table inet t3x
waitfor "" plain 90 && ok "the encrypted servers answer: back to them" || bad "still on the provider's DNS"
grep -qx "server=127.0.0.1#$(uci -q get detour.main.dns_fallback_port || echo 5354)" "$(srvf)" && ok "servers file: dnsproxy again" || bad "servers: $(cat "$(srvf)")"

echo "== from the settings of before: /etc/config/dhcp is cleaned up"
uci set dhcp.@dnsmasq[0].noresolv=1; uci set dhcp.@dnsmasq[0].serversfile=/tmp/detour/dns.servers; uci set dhcp.@dnsmasq[0].detour_managed=1; uci commit dhcp
ubus call detour reload >/dev/null; sleep 2
expect "detour_managed options removed" "$(uci -q get dhcp.@dnsmasq[0].noresolv)$(uci -q get dhcp.@dnsmasq[0].serversfile)$(uci -q get dhcp.@dnsmasq[0].detour_managed)" ""
waitfor ok "q u$(date +%s).93.184.215.14.nip.io" 25 && ok "client DNS after it" || bad "client DNS after the cleanup"

echo "== dns=off restores dnsmasq"
uci set detour.main.dns=off; uci commit detour; reload_config; sleep 6
waitfor no managed 20 && ok "detour.conf: no-resolv and the servers-file gone" || bad "dnsmasq still managed"
[ -z "$(srvf)" ] && ok "no servers-file left" || bad "servers-file left: $(srvf)"
waitfor 0 "ps w | grep -c '[d]nsproxy -l 127.0.0.1'" 15 && ok "dnsproxy instance gone" || bad "dnsproxy still running"
waitfor ok "q example.org" 20 && ok "client DNS (ISP upstream again)" || bad "client DNS after dns=off"
echo "== the names of the VPN servers: encrypted mode asks them of the encrypted resolver, never the provider"
# a proxy engine whose server is a name (uci changes not committed: only this check reads them)
echo '{"type":"vless","tag":"x","server":"vpn-t3.example","server_port":443}' > /tmp/t3-ob.json
uci set detour.t3eng=engine; uci set detour.t3eng.type=singbox; uci set detour.t3eng.outbound=/tmp/t3-ob.json
# a chained one: its own name, and the direct one's name again (one name, one way: the direct one's)
echo '[{"type":"vless","tag":"y","server":"vpn-t3c.example","server_port":443},{"type":"vless","tag":"z","server":"vpn-t3.example","server_port":443}]' > /tmp/t3-oc.json
uci set detour.t3ch=engine; uci set detour.t3ch.type=singbox; uci set detour.t3ch.outbound=/tmp/t3-oc.json; uci set detour.t3ch.via=alt
SL=$(ucode -e '
import * as fs from "fs"; import * as core from "detour.core"; import * as dns from "detour.dns";
const cfg = core.load(); cfg.main.dns = "encrypted";
const f = "/tmp/t3-srv", L = (t) => join(",", filter(split(t, "\n"), (l) => index(l, "vpn-t3.example") >= 0));
const LC = (t) => join(",", filter(split(t, "\n"), (l) => index(l, "vpn-t3c.example") >= 0));
dns.write_servers(cfg, "encrypted", false); const a = L(fs.readfile(dns.servers_files()[0]));
dns.write_servers(cfg, "encrypted", true); const b = L(fs.readfile(dns.servers_files()[0]));
dns.write_servers(cfg, "tunnel", false); const c = L(fs.readfile(dns.servers_files()[0]));
const d = L(dns.render_conf(cfg, "/x"));
dns.write_servers(cfg, "encrypted", false); const g = LC(fs.readfile(dns.servers_files()[0]));
dns.write_servers(cfg, "encrypted", true); const h = LC(fs.readfile(dns.servers_files()[0]));
cfg.main.dns_plain = false;
dns.write_servers(cfg, "encrypted", true); const i = L(fs.readfile(dns.servers_files()[0])) + "," + LC(fs.readfile(dns.servers_files()[0]));
cfg.main.dns_plain = true;
cfg.main.dns = "off"; const e = L(dns.render_conf(cfg, "/x")); const k = LC(dns.render_conf(cfg, "/x"));
print(join(" | ", [ a, b, c, d, e, g, h, i, k ]));' 2>&1)
uci revert detour.t3eng; uci revert detour.t3ch; rm -f /tmp/t3-ob.json /tmp/t3-oc.json /tmp/dnsmasq.*.d/.detour.servers
ALTDEV=$(uci -q get detour.alt.device || uci -q get detour.alt.iface || echo alt)
P=$(uci -q get detour.main.dns_fallback_port || echo 5354)
echo "$SL" | cut -d'|' -f1 | grep -q "^server=/vpn-t3.example/127.0.0.1#$P *$" && ok "encrypted: the server's name to dnsproxy only" || bad "encrypted: $SL"
echo "$SL" | cut -d'|' -f2 | grep -q "127.0.0.1" && bad "encrypted, the servers silent (plain fallback on): still dnsproxy: $SL" || ok "encrypted, the provider's DNS allowed meanwhile: the provider's"
echo "$SL" | cut -d'|' -f3 | grep -q "^ *server=/vpn-t3.example/127.0.0.1#$P *$" && ok "through the tunnel: dnsproxy too (it goes direct, needs no tunnel)" || bad "tunnel: $SL"
[ -z "$(echo "$SL" | cut -d'|' -f4 | tr -d ' ')" ] && ok "managed: no direct names in detour.conf (the servers-file has them)" || bad "detour.conf: $SL"
echo "$SL" | cut -d'|' -f5 | grep -q "server=/vpn-t3.example/" && ok "dns off: in detour.conf, the provider's DNS" || bad "dns off: $SL"
echo "$SL" | cut -d'|' -f1 | grep -q "@" && bad "a name both direct and chained: asked twice: $SL" || ok "a name both direct and chained: one way (the direct one's)"
echo "$SL" | cut -d'|' -f6 | grep -q "^ *server=/vpn-t3c.example/127.0.0.1#$P *$" && ok "encrypted: a chained server's name to dnsproxy too" || bad "chained, encrypted: $SL"
echo "$SL" | cut -d'|' -f7 | grep -q "^ *server=/vpn-t3c.example/1.1.1.1@$ALTDEV *$" && ok "encrypted, the servers silent, plain allowed: through the exit before it" || bad "chained, plain: $SL"
echo "$SL" | cut -d'|' -f8 | grep -q "^ *server=/vpn-t3.example/127.0.0.1#$P,server=/vpn-t3c.example/127.0.0.1#$P *$" && ok "plain DNS off: dnsproxy even while it is silent, never the provider" || bad "strict: $SL"
echo "$SL" | cut -d'|' -f9 | grep -q "^ *server=/vpn-t3c.example/1.1.1.1@$ALTDEV *$" && ok "dns off: a chained one through the exit before it, as before" || bad "chained, dns off: $SL"

xclear; echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

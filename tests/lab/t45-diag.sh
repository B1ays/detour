#!/bin/sh
# Stage 5: the connections of the home network (with the device, the policy and the exit; one closed), the system check
# (a warning when dnsmasq has DNS servers of its own), the report for support (no server addresses in it).
CL=192.168.1.145
cl() { ssh -y -i /root/.ssh/id_dropbear root@$CL "$@" 2>/dev/null; }
. /tmp/lab-lib.sh
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
cleanup() { uci -q del_list dhcp.@dnsmasq[0].server=9.9.9.9; uci commit dhcp; uci -q delete detour.main.dns; uci -q delete detour.main.conn_names_idle; uci commit detour; ubus call detour reload >/dev/null; }
cleanup

# the tests before bounce the tunnels: the vpn policy's exit must work first
waitfor true "ubus call detour status | jsonfilter -e '@.exits[@.name=\"warp\"].healthy'" 90

echo "== connections"
# a slow download through the vpn policy (1.1.1.0/24): open long enough to be seen and closed
# (the test before may have left the tunnels moving: a connection reset at once is opened again)
c() { ubus call detour connections '{"ip":"192.168.1.145"}'; }
for i in 1 2 3; do
	cl "curl -s -m 40 --limit-rate 1k -o /dev/null 'https://1.1.1.1/cdn-cgi/trace?x=$(date +%s)'" &
	CP=$!
	waitfor 1 "c | jsonfilter -e '@.items[@.dst=\"1.1.1.1\"].dport' | grep -c 443" 10
	sleep 1; R=$(c)
	[ -n "$(echo "$R" | jsonfilter -e '@.items[@.dst="1.1.1.1"].sport')" ] && break
	kill $CP 2>/dev/null; wait $CP 2>/dev/null
done
[ "$(echo "$R" | jsonfilter -e '@.items[@.dst="1.1.1.1"].policy' | head -n1)" = vpn ] && ok "client -> 1.1.1.1:443 by policy vpn through $(echo "$R" | jsonfilter -e '@.items[@.dst="1.1.1.1"].exit_label' | head -n1)" || bad "flow: $R"
[ "$(echo "$R" | jsonfilter -e '@.items[@.dst="1.1.1.1"].device' | head -n1)" = client ] && ok "the device's name" || bad "device: $(echo "$R" | jsonfilter -e '@.items[0]')"
SP=$(echo "$R" | jsonfilter -e '@.items[@.dst="1.1.1.1"].sport' | head -n1)
X=$(ubus call detour conn_close "{\"src\":\"192.168.1.145\",\"dst\":\"1.1.1.1\",\"proto\":\"tcp\",\"sport\":$SP,\"dport\":443}")
[ "$(echo "$X" | jsonfilter -e '@.closed')" -ge 1 ] 2>/dev/null && ok "closed it ($X)" || bad "close: $X"
ubus call detour conn_close '{"src":"192.168.1.145; reboot"}' | grep -q 'bad address' && ok "a bad address is refused" || bad "bad address accepted"
kill $CP 2>/dev/null; wait $CP 2>/dev/null

echo "== the names behind the addresses"
c >/dev/null; sleep 3   # the page is open: the DNS answers the devices get are read
cl "curl -s -m 30 --limit-rate 1k -o /dev/null https://example.org/" &
CP=$!
waitfor example.org "c | jsonfilter -e '@.items[@.name=\"example.org\"].name' | head -n1" 15 && ok "example.org: the name the device asked for ($(c | jsonfilter -e '@.items[@.name="example.org"].dst' | head -n1))" || bad "no name: $(c | jsonfilter -e '@.items[*]' | head -3)"
[ "$(c | jsonfilter -e '@.names.capturing')" = true ] && ok "capturing while the page is looked at" || bad "names: $(c | jsonfilter -e '@.names')"
kill $CP 2>/dev/null; wait $CP 2>/dev/null
# read all the time (conn_names 'always', the default): a name asked over IPv6 (the answer as tcpdump writes it:
# "[bad udp cksum ...]" before the id), with nobody looking at the page, is known when it is looked at
V6=$(ip -6 addr show br-lan | grep -o 'fd[0-9a-f:]*::1' | head -n1)
# longer than a page reading lasts (3 min, 5 s here), and the reading's own 30-second look at that
uci set detour.main.conn_names_idle=5; uci commit detour
sleep 40
IP=$(nslookup example.net 127.0.0.1 2>/dev/null | awk '/^Address: [0-9.]+$/{print $2; exit}')
cl "nslookup example.net $V6" >/dev/null
cl "curl -s -m 60 --limit-rate 100 -o /dev/null http://$IP/" &
CP=$!
sleep 5
# (any flow to it: one left from a test before may have no name)
c | jsonfilter -e "@.items[@.dst=\"$IP\"].name" | grep -qx example.net && ok "asked over IPv6 before the page was looked at: example.net ($IP)" || bad "no name for $IP: $(c | jsonfilter -e "@.items[@.dst=\"$IP\"]" | head -n1)"
kill $CP 2>/dev/null; wait $CP 2>/dev/null

echo "== the system check"
K=$(ubus call detour syscheck)
for id in rules lan br_netfilter exit_zone dns_extra others clock ipv6 dns_plain lists dns_redirected; do
	echo "$K" | jsonfilter -e "@.checks[@.id=\"$id\"].level" | grep -q . || bad "no check $id"
done
[ "$(echo "$K" | jsonfilter -e '@.checks[@.id="rules"].level')" = ok ] && [ "$(echo "$K" | jsonfilter -e '@.checks[@.id="exit_zone"].level')" = ok ] && ok "rules loaded, exits in zones with NAT" || bad "checks: $K"
uci set detour.main.dns=encrypted; uci commit detour; uci add_list dhcp.@dnsmasq[0].server=9.9.9.9; uci commit dhcp; ubus call detour reload >/dev/null
K=$(ubus call detour syscheck)
[ "$(echo "$K" | jsonfilter -e '@.checks[@.id="dns_extra"].level')" = warn ] && echo "$K" | jsonfilter -e '@.checks[@.id="dns_extra"].args.servers[*]' | grep -qx 9.9.9.9 && ok "dnsmasq's own server 9.9.9.9: a warning" || bad "dns_extra: $(echo "$K" | jsonfilter -e '@.checks[@.id="dns_extra"]')"

echo "== the report for support"
T=$(ubus call detour report | jsonfilter -e '@.text')
echo "$T" | grep -q '^Exits:' && echo "$T" | grep -q '^Policies:' && echo "$T" | grep -q '^Events:' && ok "exits, policies, events" || bad "report: $(echo "$T" | head -5)"
echo "$T" | grep -q '10\.199\.' && bad "a server address in the report" || ok "no server address in it"
echo "$T" | grep -q 'dns_extra' && ok "the check that is not fine is in it" || bad "no checks in the report"

cleanup
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

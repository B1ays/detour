#!/bin/sh
# Connections → Failed: an address that never answers ("no answer"), a site whose server answers the connection but
# whose answers to the request are dropped on the way, as DPI does by the site's name ("cut off"); the connections that
# worked are counted; one click (here: the UCI it writes) puts the site into a policy.
CL=192.168.1.145
cl() { ssh -y -i /root/.ssh/id_dropbear root@$CL "$@" 2>/dev/null; }
. /tmp/lab-lib.sh
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
F() { ubus call detour conn_failed; }
dpi() {
	nft delete table inet labdpi 2>/dev/null
	[ -n "$1" ] && nft -f - <<EOF
table inet labdpi {
	chain dpi_drop {
		# before conntrack (raw): the router never sees them, as when DPI drops them on the way
		type filter hook prerouting priority -400
		ip saddr $1 tcp sport 443 meta length > 200 drop
	}
}
EOF
	true
}
OFF0=$(uci -q get firewall.@defaults[0].flow_offloading)
offload() { uci set firewall.@defaults[0].flow_offloading=$1; uci commit firewall; fw4 reload >/dev/null 2>&1; sleep 2; }
cleanup() { [ "$(uci -q get firewall.@defaults[0].flow_offloading)" = "${OFF0:-0}" ] || offload ${OFF0:-0}; dpi; uci -q del_list detour.vpn.domain=example.net; uci commit detour; ubus call detour reload >/dev/null; }
# (just installed: the daemon may be starting)
i=0; while [ $i -lt 30 ] && ! ubus call detour status >/dev/null 2>&1; do sleep 1; i=$((i+1)); done
cleanup
ubus call detour conn_failed_clear >/dev/null

echo "== the router reads the ends of the connections"
[ "$(F | jsonfilter -e '@.running')" = true ] && ok "running" || bad "not running: $(F)"

# what the packets tell (the byte counters are zeroed by nlbwmon every 30 s): the request sent, data back
nft list chain inet detour ctflags 2>/dev/null | grep -q 'ct mark set ct mark | 0x80000000' && nft list chain inet detour ctflags_out 2>/dev/null | grep -q 0x20000000 \
	&& ok "ct mark bits: sent, got" || bad "ctflags: $(nft list chain inet detour ctflags 2>&1)"

echo "== no answer"
cl "for i in 1 2; do curl -s -m 3 -o /dev/null http://198.51.100.7/; done; curl -s -m 3 -o /dev/null https://198.51.100.7/"
conntrack -D -s $CL -d 198.51.100.7 >/dev/null 2>&1
waitfor 3 "F | jsonfilter -e '@.items[@.ip=\"198.51.100.7\"].no_answer'" 25 && ok "198.51.100.7: no answer ×3, directly" || bad "no answer: $(F | jsonfilter -e '@.items[@.ip="198.51.100.7"]')"
[ "$(F | jsonfilter -e '@.items[@.ip="198.51.100.7"].devices[0].name')" = client ] && ok "the device: client" || bad "device"
# two ports: the answer is still JSON (a NaN made it "nan" once, and LuCI got nothing)
[ "$(F | jsonfilter -e '@.items[@.ip="198.51.100.7"].ports[*]' | tr '\n' ' ')" = "80 443 " ] && ok "ports 80 and 443" || bad "ports: $(F | grep -A3 ports | head -5)"
# by the device: its sites only; the filter's choices are every device with failures
FD() { ubus call detour conn_failed "{\"ip\":\"$1\"}"; }
[ -n "$(FD $CL | jsonfilter -e '@.items[@.ip="198.51.100.7"].ip')" ] && [ -z "$(FD 192.168.1.250 | jsonfilter -e '@.items[0].ip')" ] \
	&& [ "$(FD 192.168.1.250 | jsonfilter -e '@.all_devices[0].ip')" = $CL ] && ok "by the device" || bad "by the device: $(FD 192.168.1.250)"

echo "== cut off at the start (the answers to the request dropped, as DPI does)"
# the device asks for the name (the router learns it), the connections go to one of its addresses
cl "nslookup example.net 192.168.1.1" >/dev/null
IP=$(nslookup example.net 127.0.0.1 | awk '/^Address: [0-9.]+$/{print $2; exit}')
cl "curl -s -m 8 -o /dev/null --resolve example.net:443:$IP https://example.net/"   # works: counted as worked
dpi $IP
cl "for i in 1 2; do curl -s -m 4 -o /dev/null --resolve example.net:443:$IP https://example.net/; done"
conntrack -D -s $CL -d $IP >/dev/null 2>&1
waitfor 2 "F | jsonfilter -e '@.items[@.name=\"example.net\"].cut'" 25 && ok "example.net: cut off ×2 (worked: $(F | jsonfilter -e '@.items[@.name="example.net"].ok'))" || bad "cut: $(F | jsonfilter -e '@.items[@.name="example.net"]') $(F | jsonfilter -e "@.items[@.ip=\"$IP\"]")"
dpi

echo "== offloaded flows (fw4 flow_offloading): their packets pass the rules by - not taken for cut off"
offload 1
ok0=$(F | jsonfilter -e '@.items[@.name="example.net"].ok'); c0=$(F | jsonfilter -e '@.items[@.name="example.net"].cut')
got=$(cl "for i in 1 2; do curl -s -m 8 -o /dev/null -w '%{http_code} ' --resolve example.net:443:$IP https://example.net/; done")
conntrack -D -s $CL -d $IP >/dev/null 2>&1
# (an offloaded flow may end in conntrack only after the flowtable's 30 s)
waitfor $((ok0 + 2)) "F | jsonfilter -e '@.items[@.name=\"example.net\"].ok'" 60 && [ "$(F | jsonfilter -e '@.items[@.name="example.net"].cut')" = "$c0" ] \
	&& ok "worked ×2 offloaded (cut off still $c0)" || bad "offloaded (curl: $got; $ok0 ok before, $c0 cut): $(F | tr -d '\n\t' | head -c 1500)"
offload ${OFF0:-0}

echo "== into a policy"
# what the button writes (msg.moveTo) and applies
uci add_list detour.vpn.domain=example.net; uci commit detour; ubus call detour reload >/dev/null; sleep 3
cl "nslookup example.net 192.168.1.1" >/dev/null
cl "curl -s -m 8 -o /dev/null --resolve example.net:443:$IP https://example.net/" &
sleep 2
[ "$(ubus call detour connections '{"ip":"192.168.1.145"}' | jsonfilter -e "@.items[@.dst=\"$IP\"].policy" | head -n1)" = vpn ] && ok "example.net goes through vpn now" || bad "policy: $(ubus call detour connections '{"ip":"192.168.1.145"}' | jsonfilter -e "@.items[@.dst=\"$IP\"]")"
wait

echo "== cleared"
ubus call detour conn_failed_clear >/dev/null
[ -z "$(F | jsonfilter -e '@.items[0]')" ] && ok "the list is empty" || bad "left: $(F | jsonfilter -e '@.items[0]')"

cleanup
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

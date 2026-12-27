#!/bin/sh
# WARP pool. Lab "anycast": servers ex3 (10.199.3.2) and ex4 (10.199.4.2) share ONE private key, like WARP's
# endpoints. Each answers the point URLs (198.51.100.80: /cdn-cgi/trace and /meta, DNATed inside the netns to a
# local uhttpd; the address is on its lo too, for the pings) with its own point: ex3 -> DME (RU), ex4 -> ARN (SE).
# The WARP exit starts on ex3 (DME). The scanner tunnel uses the exit's key next to the live one.
# Also the registration itself against the lab stub of the Cloudflare API (10.0.2.2:8767): what it writes, a policy's
# traffic through the exit, a server key that is not WARP's refused, deregistration removing everything, the token
# never on a command line.
CL=192.168.1.145
cl() { ssh -y -i /root/.ssh/id_dropbear root@$CL "$@" 2>/dev/null; }
. /tmp/lab-lib.sh
S=http://10.0.2.2:8767
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
D=/etc/enodia-lab
colo_srv() { # $1 netns index, $2 colo, $3 country
	mkdir -p /tmp/tr$1/cdn-cgi; printf 'fl=1\nh=1.1.1.1\nwarp=on\ncolo=%s\n' "$2" > /tmp/tr$1/cdn-cgi/trace
	printf '{"hostname":"speed.cloudflare.com","colo":{"iata":"%s","cca2":"%s","city":"lab"}}' "$2" "$3" > /tmp/tr$1/meta
}
for N in 3 4; do lab tests/lab/l2-exit.sh $N >/dev/null 2>&1; ifdown wgx$N 2>/dev/null; done
ip netns exec ex4 wg set wgex private-key $D/ex3.key            # same key = anycast
colo_srv 3 DME RU; colo_srv 4 ARN SE
for N in 3 4; do
	ip netns exec ex$N uhttpd -p 10.200.$N.2:8080 -h /tmp/tr$N 2>/dev/null
	ip -n ex$N addr add 198.51.100.80/32 dev lo 2>/dev/null
	ip netns exec ex$N nft -f - <<E
table ip trace
delete table ip trace
table ip trace {
	chain pre {
		type nat hook prerouting priority dstnat;
		ip daddr 198.51.100.80 tcp dport 80 dnat to 10.200.$N.2:8080
	}
}
E
	ip -n ex$N route replace 10.200.3.1/32 dev wgex
done

echo "== register a WARP exit on ex3"
uci set detour.main.warp_check=0; uci commit detour   # the daemon stays out until its own step
inpool() { detour warp-pool wd | jsonfilter -e '@.entries[*].endpoint' | grep -qx "$1"; }
SPUB=$(cat $D/ex3.pub)
wget -qO- "$S/setpeer?key=$(echo "$SPUB" | sed 's/+/%2B/g; s/\//%2F/g; s/=/%3D/g')&ep=10.199.3.2&v4=10.200.3.1" >/dev/null
# every curl the CLI runs is logged with its arguments (a PATH shim): the token must never be among them
mkdir -p /tmp/t17bin; rm -f /tmp/t17-argv
printf '#!/bin/sh\necho "$*" >> /tmp/t17-argv\nexec /usr/bin/curl "$@"\n' > /tmp/t17bin/curl; chmod +x /tmp/t17bin/curl
export PATH=/tmp/t17bin:$PATH
detour warp-unregister wd >/dev/null 2>&1
R=$(detour warp-register wd api=$S/v0a2158 peer=$SPUB port=51820)
echo "$R" | grep -q '"exit_id"' && ok "registered: $(echo "$R" | tr -d '\n\t ')" || bad "register: $R"
wget -qO- $S/log | tail -1 | grep -q '"ok": true' && ok "stub saw the expected client headers/body" || bad "stub: $(wget -qO- $S/log | tail -1)"
[ "$(uci -q get network.wd.proto)" = wireguard ] && ok "netifd interface wd" || bad "no interface"
[ "$(uci -q get network.wd.fwmark)" = 0x10000000 ] && ok "underlay mark on wd" || bad "fwmark"
ls -l /etc/detour/warp/wd.json | grep -q '^-rw-------' && ok "registration saved, mode 600" || bad "reg file"
TOK=$(jsonfilter -i /etc/detour/warp/wd.json -e '@.token')
CPUB=$(jsonfilter -i /etc/detour/warp/wd.json -e '@.pub')
for N in 3 4; do ip netns exec ex$N wg set wgex peer "$CPUB" allowed-ips 0.0.0.0/0; done
uci set network.wd.nohostroute=1; uci commit network; ifup wd; sleep 4
# the host route the first start put via WAN (right for a real WARP server) is not taken back by netifd of 25.12
# when nohostroute is set afterwards: it would send the lab server's traffic to WAN
for N in 3 4; do ip route del 10.199.$N.2 dev eth1 2>/dev/null; done
uci set detour.main.warp_trace=http://198.51.100.80/cdn-cgi/trace
uci set detour.main.warp_meta=http://198.51.100.80/meta
uci set detour.main.warp_ping=198.51.100.80
uci set detour.wd.warp_pool_min=1   # the lab has one other address: do not scan on every check
uci set detour.main.warp_hosts=10.199.4.2; uci set detour.main.warp_ports=51820
uci commit detour; reload_config; sleep 3
[ "$(curl -s -m 5 --interface wd http://198.51.100.80/cdn-cgi/trace | sed -n 's/^colo=//p')" = DME ] && ok "tunnel lands on DME (ex3)" || bad "start colo"

echo "== a policy through the WARP exit"
uci -q delete detour.pw; uci set detour.pw=policy; uci set detour.pw.id=5; uci add_list detour.pw.exit=wd; uci add_list detour.pw.dst=9.9.9.0/24; uci commit detour
reload_config
# the policy applied (reload_config is not waited for) and on wd: the exit itself was healthy before it
waitfor wd "ubus call detour status | jsonfilter -e '@.policies[@.name=\"pw\"].active'" 30 || bad "policy pw not applied: $(ubus call detour status | jsonfilter -e '@.policies[@.name=\"pw\"]')"
waitfor true "ubus call detour status | jsonfilter -e '@.exits[@.name=\"wd\"].healthy'" 40 && ok "wd exit healthy (handshake + probe)" || bad "wd not healthy: $(wg show wd 2>&1 | head -5)"
conntrack -D -d 9.9.9.9 >/dev/null 2>&1
xwatch wd 9.9.9.9; xwatch eth1 9.9.9.9; w0=$(xcnt eth1 9.9.9.9); t0=$(xcnt wd 9.9.9.9)
for i in 1 2 3; do r=$(cl "curl -s -m 8 -o /dev/null -w '%{http_code}' https://9.9.9.9/"); [ -n "$r" ] && [ "$r" != 000 ] && break; sleep 3; done
t1=$(xcnt wd 9.9.9.9)
[ -n "$r" ] && [ "$r" != 000 ] && [ $((t1 - t0)) -gt 0 ] && [ "$(xcnt eth1 9.9.9.9)" = "$w0" ] && ok "policy traffic via wd (http $r), none via the WAN" || { bad "via wd: http=$r tx+$((t1 - t0)) wan+$(( $(xcnt eth1 9.9.9.9) - w0 ))"; { ubus call detour status | jsonfilter -e '@.policies[@.name="pw"]'; nft list set inet detour dst4_p5; nft list chain inet detour classify | grep p5; conntrack -L -d 9.9.9.9; ip rule | grep -v '^0:'; ubus call detour status | jsonfilter -e '@.exits[@.name="wd"]'; ubus call detour status | jsonfilter -e '@.errors[*]'; } 2>&1 | sed 's/^/  -- diag /'; }
uci -q delete detour.pw; uci commit detour; ubus call detour reload >/dev/null; xclear

echo "== empty pool, DME: the scanner finds ex4, the live tunnel moves there"
R=$(detour warp-pick wd)
echo "$R" | grep -q '"moved": true' && echo "$R" | grep -q '"colo": "ARN"' && ok "moved to ARN after a scan of $(echo "$R" | jsonfilter -e '@.scanned')" || bad "pick: $R"
[ "$(uci -q get network.@wireguard_wd[0].endpoint_host)" = 10.199.4.2 ] && ok "endpoint saved in UCI" || bad "uci endpoint"
wg show wd endpoints | grep -q 10.199.4.2:51820 && ok "tunnel uses it" || bad "wg endpoint"
ip link show dwswd >/dev/null 2>&1 && bad "scanner tunnel left" || ok "scanner tunnel removed"
nft list set inet detour exit_devs | grep -q dwswd && bad "scanner left in exit_devs" || ok "exit_devs clean"
ip rule | grep -q 'lookup 31999' && bad "scanner rule left" || ok "scanner rule removed"
P=$(detour warp-pool wd)
[ "$(echo "$P" | jsonfilter -e '@.entries[@.endpoint="10.199.4.2:51820"].colo')" = ARN ] && ok "in the pool: ARN" || bad "pool: $P"
[ "$(echo "$P" | jsonfilter -e '@.entries[@.endpoint="10.199.4.2:51820"].country')" = SE ] && ok "with its country SE" || bad "country"
inpool 10.199.3.2:51820 && bad "DME address kept in the pool" || ok "DME address not in the pool"
grep -q '^10.199.4.2	51820	ARN	SE' /etc/detour/warp/wd.pool && ok "snapshot on flash" || bad "flash pool: $(cat /etc/detour/warp/wd.pool) / $(cat /tmp/detour/warp-wd.pool.json)"
[ "$(ubus call detour status | jsonfilter -e '@.exits[@.name="wd"].colo')" = ARN ] && ok "status shows colo ARN" || bad "status colo"
R=$(detour warp-pick wd); echo "$R" | grep -q '"moved": false' && echo "$R" | grep -q '"colo": "ARN"' && ok "already fine: no move" || bad "second pick: $R"

back_to_ex3() {   # the live tunnel on ex3 (DME), ex4 forgets the client (else its answers roam the tunnel back)
	ip netns exec ex4 wg set wgex peer "$CPUB" remove; ip netns exec ex4 wg set wgex peer "$CPUB" allowed-ips 0.0.0.0/0
	SP=$(jsonfilter -i /etc/detour/warp/wd.json -e '@.peer')
	wg set wd peer "$SP" remove; wg set wd peer "$SP" endpoint 10.199.3.2:51820 allowed-ips 0.0.0.0/0 persistent-keepalive 25
	uci set network.@wireguard_wd[0].endpoint_host=10.199.3.2; uci commit network; sleep 2
}
echo "== failover from the pool: no scan needed"
back_to_ex3
[ "$(curl -s -m 5 --interface wd http://198.51.100.80/cdn-cgi/trace | sed -n 's/^colo=//p')" = DME ] && ok "back on DME" || bad "not on DME"
R=$(detour warp-pick wd)
echo "$R" | grep -q '"moved": true' && [ "$(echo "$R" | jsonfilter -e '@.scanned')" = 0 ] && ok "moved back to ARN from the pool, no scan" || bad "failover: $R"

echo "== country filter: SE excluded - nothing passes, the working tunnel stays"
uci add_list detour.wd.warp_exclude_country=SE; uci commit detour
R=$(detour warp-pick wd)
echo "$R" | grep -q 'no endpoint outside the filters' && [ "$(echo "$R" | jsonfilter -e '@.colo')" = ARN ] && ok "kept ARN as the last resort" || bad "country filter: $R"
[ "$(curl -s -m 5 --interface wd http://198.51.100.80/cdn-cgi/trace | sed -n 's/^warp=//p')" = on ] && ok "tunnel still works" || bad "tunnel broken"
uci -q delete detour.wd.warp_exclude_country; uci commit detour

echo "== everything lands on DME: keep a working tunnel rather than none"
detour warp-pick wd >/dev/null   # refills the pool (ARN again)
colo_srv 4 DME RU
R=$(detour warp-pick wd --force)
echo "$R" | grep -q 'no endpoint outside the filters' && [ "$(echo "$R" | jsonfilter -e '@.colo')" = DME ] && ok "kept DME as the last resort" || bad "all DME: $R"
[ "$(curl -s -m 5 --interface wd http://198.51.100.80/cdn-cgi/trace | sed -n 's/^warp=//p')" = on ] && ok "tunnel still works" || bad "tunnel broken"
inpool 10.199.4.2:51820 && bad "address now on DME still in the pool" || ok "address that drifted to DME left the pool"

echo "== the live tunnel dead, only DME answers: onto DME rather than no tunnel"
SP=$(jsonfilter -i /etc/detour/warp/wd.json -e '@.peer')
# the servers forget the client (else their keepalives roam the tunnel back), the tunnel points at nothing
for N in 3 4; do ip netns exec ex$N wg set wgex peer "$CPUB" remove; ip netns exec ex$N wg set wgex peer "$CPUB" allowed-ips 0.0.0.0/0; done
wg set wd peer "$SP" remove; wg set wd peer "$SP" endpoint 10.199.9.9:51820 allowed-ips 0.0.0.0/0 persistent-keepalive 25
uci set network.@wireguard_wd[0].endpoint_host=10.199.9.9; uci commit network; sleep 2
[ -z "$(curl -s -m 4 --interface wd http://198.51.100.80/cdn-cgi/trace)" ] && ok "the live tunnel is dead" || bad "the live tunnel still answers"
# the DME address found first, then dead ones until the scan's budget (20 s) is gone: the move must still get its time
uci set detour.main.warp_hosts='10.199.4.2 10.199.9.1 10.199.9.2 10.199.9.3 10.199.9.4 10.199.9.5'; uci set detour.wd.warp_budget=20; uci commit detour
R=$(detour warp-pick wd)
uci set detour.main.warp_hosts=10.199.4.2; uci -q delete detour.wd.warp_budget; uci commit detour
echo "$R" | grep -q '"moved": true' && [ "$(echo "$R" | jsonfilter -e '@.colo')" = DME ] && echo "$R" | grep -q 'only points the filters exclude answered' \
	&& ok "moved to a DME address that works" || bad "dead + DME: $R"
echo "$R" | grep -q '"outage": true' && bad "reported as an outage: $R" || ok "not an outage (addresses answered)"
[ "$(curl -s -m 5 --interface wd http://198.51.100.80/cdn-cgi/trace | sed -n 's/^warp=//p')" = on ] && ok "tunnel works again" || bad "tunnel still dead"
[ "$(uci -q get network.@wireguard_wd[0].endpoint_host)" != 10.199.9.9 ] && ok "the dead address left UCI" || bad "uci still on the dead address"
R=$(detour warp-pick wd); echo "$R" | grep -q 'no endpoint outside the filters' && echo "$R" | grep -q '"colo": "DME"' && ok "next check: stays on DME, keeps looking" || bad "next pick: $R"
ip netns exec ex4 wg set wgex listen-port 51821   # ex4 silent too: nothing answers at all
for N in 3 4; do ip netns exec ex$N wg set wgex peer "$CPUB" remove; ip netns exec ex$N wg set wgex peer "$CPUB" allowed-ips 0.0.0.0/0; done
wg set wd peer "$SP" remove; wg set wd peer "$SP" endpoint 10.199.9.9:51820 allowed-ips 0.0.0.0/0 persistent-keepalive 25
uci set network.@wireguard_wd[0].endpoint_host=10.199.9.9; uci commit network; sleep 2
R=$(detour warp-pick wd)
echo "$R" | grep -q '"outage": true' && echo "$R" | grep -q '"moved": false' && ok "nothing answers: an outage, no move" || bad "all dead: $R"
ip netns exec ex4 wg set wgex listen-port 51820

echo "== use / drop by hand"
colo_srv 4 ARN SE
R=$(detour warp-pick wd use=10.199.4.2:51820)
echo "$R" | grep -q '"moved": true' && ok "use=: moved to 10.199.4.2" || bad "use: $R"
inpool 10.199.4.2:51820 && ok "used address in the pool" || bad "use: not in the pool"
detour warp-pick wd drop=10.199.4.2:51820 >/dev/null
inpool 10.199.4.2:51820 && bad "drop: still there" || ok "drop=: out of the pool"

echo "== the daemon does it by itself (and LuCI's scan)"
detour warp-pick wd use=10.199.4.2:51820 >/dev/null   # back into the pool
back_to_ex3
T0=$(date +%s)   # only an event of this step counts (the list keeps those of earlier runs)
moved() { ubus call detour status | jsonfilter -e '@.events[*]' | awk -v t=$T0 '$1 >= t && /WARP wd moved/' | tail -n1; }
uci set detour.main.warp_check=20; uci commit detour; ubus call detour reload >/dev/null
waitfor yes '[ -n "$(moved)" ] && echo yes' 200 && ok "daemon moved it ($(moved))" || bad "daemon did not move"
T=$(ubus call detour report | jsonfilter -e '@.text'); echo "$T" | grep -q 'WARP wd moved to' && ! echo "$T" | grep -q '10\.199\.' && ok "the report for support tells the move without the address" || bad "report: $(echo "$T" | grep 'WARP wd' | tail -3)"
r=$(ubus call detour warp_scan '{"name":"wd"}'); echo "$r" | grep -q '"queued": true' && ok "warp_scan queued" || bad "warp_scan: $r"
waitfor yes "ubus call detour status | jsonfilter -e '@.events[*]' | awk -v t=$T0 '\$1 >= t && /WARP wd: pool scan/' | grep -q . && echo yes" 90 && ok "LuCI scan ran" || bad "no scan event"
r=$(ubus call detour warp_pool '{"name":"wd"}'); echo "$r" | grep -q '"xcolo"' && ok "warp_pool answers" || bad "warp_pool: $r"
r=$(ubus call detour warp_use '{"name":"wd","endpoint":"bad"}'); echo "$r" | grep -q 'not an address' && ok "warp_use checks the address" || bad "warp_use: $r"

echo "== WireGuard <-> AmneziaWG"
if [ -x /usr/bin/awg ]; then
	R=$(detour warp-proto wd awg dns)
	[ "$(uci -q get network.wd.proto)" = amneziawg ] && [ "$(uci show network | grep -c '=amneziawg_wd$')" = 1 ] && [ "$(uci show network | grep -c '=wireguard_wd$')" = 0 ] && ok "to AmneziaWG: proto and peer section" || bad "to awg: $R"
	[ "$(uci -q get network.@amneziawg_wd[0].endpoint_host)" != "" ] && ok "peer options moved along" || bad "peer options lost"
	[ "$(uci -q get network.wd.awg_jc)" -ge 1 ] && uci -q get network.wd.awg_i1 | grep -q '^<' && [ "$(uci -q get detour.wd.warp_i1)" = dns ] && [ "$(uci -q get detour.wd.warp_mask_auto)" = 0 ] && ok "masking + I1 by hand (no picking)" || bad "masking"
	R=$(detour warp-proto wd wg)
	[ "$(uci -q get network.wd.proto)" = wireguard ] && [ -z "$(uci -q get network.wd.awg_jc)" ] && [ "$(uci show network | grep -c '=wireguard_wd$')" = 1 ] && ok "back to WireGuard, masking removed" || bad "to wg: $R"
else
	R=$(detour warp-proto wd awg); echo "$R" | grep -q 'not installed' && ok "AmneziaWG missing: refused" || bad "awg missing: $R"
fi
R=$(detour warp-proto wd awg xyz); echo "$R" | grep -q 'quic, dns, stun or auto' && ok "unknown I1 profile refused" || bad "mask check: $R"

echo "== a server key that is not WARP's is refused"
wget -qO- "$S/setpeer?key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D" >/dev/null
R2=$(detour warp-register warp2 api=$S/v0a2158 port=51820)
echo "$R2" | grep -q "not WARP" && ok "refused (key is not WARP's)" || bad "accepted foreign key: $R2"
[ -z "$(uci -q get network.warp2)" ] && ok "nothing written for warp2" || bad "warp2 left in config"

echo "== unregister"
R3=$(detour warp-unregister wd)
echo "$R3" | grep -q '"deregistered": true' && ok "deregistered at the API (Bearer token)" || bad "unregister: $R3"
[ -z "$(uci -q get network.wd)$(uci -q get detour.wd)" ] && ok "interface and exit removed" || bad "leftovers"
[ ! -f /etc/detour/warp/wd.json ] && ok "registration file removed" || bad "reg file left"
[ -f /etc/detour/warp/wd.pool ] && bad "pool file left" || ok "pool removed with the exit"
[ -s /tmp/t17-argv ] && [ -n "$TOK" ] && ! grep -qF "$TOK" /tmp/t17-argv && ok "token on no curl command line ($(wc -l < /tmp/t17-argv) calls seen)" || bad "token in argv, or no curl seen: $(wc -l < /tmp/t17-argv 2>/dev/null) calls"
rm -rf /tmp/t17bin /tmp/t17-argv

echo "== cleanup"
for k in warp_trace warp_meta warp_ping warp_hosts warp_ports; do uci -q delete detour.main.$k; done; uci set detour.main.warp_check=0; uci commit detour   # lab: its "WARP" exits are not real
for N in 3 4; do ip netns exec ex$N nft delete table ip trace 2>/dev/null; ip -n ex$N addr del 198.51.100.80/32 dev lo 2>/dev/null; done
for p in $(pgrep -f 'uhttpd -p 10.200'); do kill $p; done
reload_config
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

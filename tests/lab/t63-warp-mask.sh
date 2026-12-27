#!/bin/sh
# The masking of a WARP exit picked by itself (warppick.uc tune / relax). The servers are t17's: ex3 and ex4 share one
# key, like WARP's endpoints. A "DPI" in front of both (nft in their netns) lets a handshake through only after the
# imitation packet it likes: DNS told by its size (142 bytes, more than the junk packets have), STUN by its header.
. /tmp/lab-lib.sh
[ -x /usr/bin/awg ] || skip "AmneziaWG is not installed"
S=http://10.0.2.2:8767
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
D=/etc/enodia-lab; ST=/tmp/detour/warp-wm.pool.json; MJ=/etc/detour/warp/mask.json
wget -qO /dev/null $S/log || skip "no WARP stub on 8767"
cp $MJ /tmp/t63-mask.json 2>/dev/null; rm -f $MJ
point() { # $1 netns index, $2 colo, $3 country
	mkdir -p /tmp/tm$1/cdn-cgi; printf 'warp=on\ncolo=%s\n' "$2" > /tmp/tm$1/cdn-cgi/trace
	printf '{"colo":{"iata":"%s","cca2":"%s"}}' "$2" "$3" > /tmp/tm$1/meta
	[ -f /tmp/tm$1/data ] || head -c 200000 /dev/zero > /tmp/tm$1/data
}
# A refused handshake blocks its flow (source port) for good, as a real DPI does.
# flaky: every imitation passes, but with fewer than 12 packets before the handshake every second flow is blocked
dpi() { # flaky | dns | stun | none (nothing passes) | off | dnscut (after DNS the handshake passes, data stops after 20 KB)
	for N in 3 4; do
		ip netns exec ex$N nft delete table ip dpi 2>/dev/null
		case $1 in
		off) continue ;;
		flaky) ip netns exec ex$N sysctl -qw net.netfilter.nf_conntrack_acct=1
			printf 'table ip dpi { set dead { type ipv4_addr . inet_service; flags dynamic,timeout; }; chain f { type filter hook prerouting priority -150; udp dport 51820 ip saddr . udp sport @dead drop; udp dport 51820 udp length 156 udp sport & 1 == 1 ct original packets < 12 add @dead { ip saddr . udp sport timeout 10m } drop; }; }' ;;
		*) [ $1 = dnscut ] && printf 'table ip dpi { chain o { type filter hook output priority 0; tcp sport 8080 ct bytes > 20000 drop; }; }\n'
			case $1 in dns*) L='udp length 150' ;; stun) L='@th,64,32 0x00010018' ;; *) L='udp length 1' ;; esac
			printf 'table ip dpi { set seen { type ipv4_addr . inet_service; flags dynamic,timeout; }; set dead { type ipv4_addr . inet_service; flags dynamic,timeout; }; chain f { type filter hook prerouting priority -200; udp dport 51820 ip saddr . udp sport @dead drop; udp dport 51820 %s update @seen { ip saddr . udp sport timeout 3s }; udp dport 51820 udp length 156 ip saddr . udp sport != @seen add @dead { ip saddr . udp sport timeout 10m } drop; }; }' "$L" ;;
		esac | ip netns exec ex$N nft -f - || bad "dpi $1 in ex$N"
	done
}
for N in 3 4; do lab tests/lab/l2-exit.sh $N >/dev/null 2>&1; ifdown wgx$N 2>/dev/null; done
ip netns exec ex4 wg set wgex private-key $D/ex3.key
point 3 ARN SE; point 4 HEL FI
for N in 3 4; do
	ip netns exec ex$N uhttpd -p 10.200.$N.2:8080 -h /tmp/tm$N 2>/dev/null
	ip -n ex$N addr add 198.51.100.80/32 dev lo 2>/dev/null
	ip netns exec ex$N nft -f - <<E
table ip trace
delete table ip trace
table ip trace { chain pre { type nat hook prerouting priority dstnat; ip daddr 198.51.100.80 tcp dport 80 dnat to 10.200.$N.2:8080; }; }
E
	ip -n ex$N route replace 10.200.3.1/32 dev wgex
done
uci set detour.main.warp_check=0; uci commit detour   # the daemon stays out
SPUB=$(cat $D/ex3.pub)
wget -qO- "$S/setpeer?key=$(echo "$SPUB" | sed 's/+/%2B/g; s/\//%2F/g; s/=/%3D/g')&ep=10.199.3.2&v4=10.200.3.1" >/dev/null
detour warp-unregister wm >/dev/null 2>&1
R=$(detour warp-register wm awg=1 api=$S/v0a2158 peer=$SPUB port=51820)
echo "$R" | grep -q '"exit_id"' && ok "registered on AmneziaWG" || bad "register: $R"
CPUB=$(jsonfilter -i /etc/detour/warp/wm.json -e '@.pub')
for N in 3 4; do ip netns exec ex$N wg set wgex peer "$CPUB" allowed-ips 0.0.0.0/0; done
uci set network.wm.nohostroute=1; uci commit network; ifup wm; sleep 4
for N in 3 4; do ip route del 10.199.$N.2 dev eth1 2>/dev/null; done
uci -q batch <<E
set detour.main.warp_trace=http://198.51.100.80/cdn-cgi/trace
set detour.main.warp_meta=http://198.51.100.80/meta
set detour.main.warp_data=http://198.51.100.80/data
set detour.main.warp_ping=198.51.100.80
set detour.main.warp_ports=51820
delete detour.main.warp_hosts
add_list detour.main.warp_hosts=10.199.3.2
add_list detour.main.warp_hosts=10.199.4.2
set detour.wm.warp_pool_min=1
commit detour
E
reload_config; sleep 3
g() { echo "$R" | jsonfilter -e "$1" 2>/dev/null; }
mask() { echo "$(uci -q get network.wm.awg_jc) $(uci -q get detour.wm.warp_i1)"; }
live() { [ "$(curl -s -m 6 --interface wm http://198.51.100.80/cdn-cgi/trace | sed -n 's/^warp=//p')" = on ]; }
cut() {   # the live tunnel needs a new handshake, the servers forget the client (their keepalives would keep it alive)
	for N in 3 4; do ip netns exec ex$N wg set wgex peer "$CPUB" remove; ip netns exec ex$N wg set wgex peer "$CPUB" allowed-ips 0.0.0.0/0; done
	H=$(uci -q get network.@amneziawg_wm[0].endpoint_host)
	awg set wm peer "$SPUB" remove; awg set wm peer "$SPUB" endpoint $H:51820 allowed-ips 0.0.0.0/0 persistent-keepalive 25; sleep 1
}
state() { ucode -e 'import * as fs from "fs"; const f = ARGV[0]; const st = json(fs.readfile(f)); '"$1"' fs.writefile(f, sprintf("%J", st));' -- $ST; }
R=$(detour warp-pick wm); live && [ "$(mask)" = "8 quic" ] && ok "works with the first masking" || bad "start: $(mask) $R"
detour warp-pick wm --scan >/dev/null

echo "== the provider cuts QUIC: the next imitation is found at once, on trial"
dpi dns; cut
R=$(detour warp-pick wm)
[ "$(g @.mask.to)" = "Jc 8, I1 dns" ] && [ "$(g @.mask.tried)" = 1 ] && ok "picked DNS as the first variant" || bad "tune: $R"
[ "$(g @.moved)$(g @.endpoint)" != "" ] && live && ok "the live tunnel works" || bad "live: $R"
[ "$(mask)" = "8 dns" ] && ok "saved in UCI" || bad "uci: $(mask)"
[ "$(g @.soon)" -ge 200 ] && [ ! -f $MJ ] && ok "asks for a check after the session's end, not remembered yet" || bad "trial: $(g @.soon) $(cat $MJ 2>/dev/null)"

echo "== it stops soon: the search goes on without a scan"
dpi stun; cut
R=$(detour warp-pick wm)
[ "$(g @.not_held)" = "Jc 8, I1 dns" ] && [ "$(g @.mask.to)" = "Jc 8, I1 stun" ] && [ "$(g @.scanned)" = 0 ] && live && ok "on to STUN, no scan" || bad "not held: $R"
echo "$R" | grep -q '"variant": "Jc 8, I1 quic"' && ok "quic was tried again from the new start" || ok "stun straight away"

echo "== it holds: remembered"
state 'st.trial.at -= 300;'
R=$(detour warp-pick wm)
[ "$(g @.held)" = "Jc 8, I1 stun" ] && grep -q stun $MJ && ok "held, new exits start from it" || bad "held: $R"

echo "== less junk when it is enough"
awg set wm jc 64; uci set network.wm.awg_jc=64; uci commit network
R=$(detour warp-pick wm); [ -z "$(g @.relax)" ] && ok "not before its time" || bad "relax early: $R"
state 'st.relax_at = 1;'
R=$(detour warp-pick wm)
[ "$(g @.relax.to)" = "Jc 8, I1 stun" ] && [ "$(mask)" = "8 stun" ] && live && ok "Jc 64 -> 8, the tunnel went on" || bad "relax: $R"
dpi none; cut
uci set detour.wm.warp_budget=20; uci set detour.wm.warp_tune_budget=20; uci commit detour   # nothing passes: no long search
R=$(detour warp-pick wm)
uci -q delete detour.wm.warp_budget; uci -q delete detour.wm.warp_tune_budget; uci commit detour
[ "$(g @.reverted)" = "Jc 64, I1 stun" ] && [ "$(mask)" = "64 stun" ] && ok "died on trial: the old junk is back" || bad "revert: $R"

echo "== less junk that passes only now and then is not enough"
dpi flaky; cut; state 'st.trial = null; st.tune = null;'; detour warp-pick wm >/dev/null; state 'st.relax_at = 1; st.trial = null;'
R=$(detour warp-pick wm)
[ "$(g @.relax.to)" = "Jc 16, I1 stun" ] && live && ok "Jc 8 passed over, Jc 16 taken" || bad "flaky: $R"
awg set wm jc 64; uci set network.wm.awg_jc=64; uci commit network; state 'st.trial = null;'

echo "== only the flow is blocked: a new source port"
dpi off; LP=$(awg show wm listen-port)
for N in 3 4; do echo "table ip dpi { chain f { type filter hook prerouting priority -200; udp sport $LP drop; }; }" | ip netns exec ex$N nft -f -; done
R=$(detour warp-pick wm)
[ "$(g @.renewed)" = true ] && [ "$(g @.moved)" = false ] && [ "$(awg show wm listen-port)" != "$LP" ] && live && [ "$(mask)" = "64 stun" ] && ok "same address, same masking, works" || bad "renew: $R"
dpi none

echo "== nothing passes: a part at a time, nothing twice"
state 'st.tune = null;'; uci set detour.wm.warp_tune_budget=20; uci set detour.wm.warp_budget=20; uci commit detour; cut
R=$(detour warp-pick wm); L1=$(g @.mask.left); T1=$(g @.mask.tried)
[ -z "$(g @.mask.to)" ] && [ "$L1" -gt 0 ] && [ "$(g @.soon)" = 125 ] && [ "$(mask)" = "64 stun" ] && ok "$T1 tried, $L1 left, goes on in 2 min" || bad "part 1: $R"
R=$(detour warp-pick wm); L2=$(g @.mask.left)
[ "$(g @.scanned)" = 0 ] && [ "$L2" -lt "$L1" ] && ok "part 2: no scan, $L2 left" || bad "part 2: $R"
dpi stun
R=$(detour warp-pick wm)
[ -z "$(g @.mask)" ] && live && [ "$(mask)" = "64 stun" ] && ok "the current masking passes again: kept, the tunnel is back" || bad "same: $R"

echo "== data cut after the handshake: such a variant is not taken"
dpi dnscut; cut; uci set detour.wm.warp_tune_budget=35; uci commit detour
state 'st.tune = null; st.trial = null;'
R=$(detour warp-pick wm)
echo "$R" | tr -d '\n\t' | grep -q '"variant": "Jc 8, I1 dns","endpoint": "[0-9.:]*","verdict": "torn"' && [ -z "$(g @.mask.to)" ] && [ "$(mask)" = "64 stun" ] && ok "DNS shakes hands, its data stops: not taken" || bad "data cut: $(echo "$R" | tr -d '\n\t')"
echo "== only the filters are in the way: no search"
dpi off; cut; state 'st.tune = null;'
uci add_list detour.wm.warp_exclude_country=SE; uci add_list detour.wm.warp_exclude_country=FI; uci commit detour
R=$(detour warp-pick wm); [ -z "$(g @.mask)" ] && [ -z "$(g @.mask_results)" ] && ok "every address answers, only the filters are in the way: no search" || bad "filters only: $R"
uci -q delete detour.wm.warp_exclude_country; uci commit detour

echo "== the daemon: picks, and checks it again when the first session is over"
awg set wm jc 8; uci set network.wm.awg_jc=8; uci commit network
uci -q delete detour.wm.warp_tune_budget; uci -q delete detour.wm.warp_budget; uci set detour.main.warp_check=900; uci set detour.main.warp_trial=40; uci commit detour; ubus call detour reload >/dev/null
state 'st.tune = null; st.trial = null;'; rm -f $MJ
dpi dns; cut
T0=$(date +%s)
event() { i=0; while [ $i -lt $2 ]; do ubus call detour status | jsonfilter -e '@.events[*]' | awk -v t=$T0 '$1 >= t' | grep -q "$1" && return 0; sleep 3; i=$((i + 3)); done; return 1; }
ubus call detour warp_scan '{"name":"wm"}' >/dev/null
event 'WARP wm: masking .* -> Jc 8, I1 dns' 300 && ok "the daemon picked DNS" || bad "daemon: no pick"
event 'WARP wm: masking Jc 8, I1 dns holds' 150 && [ "$(date +%s)" -ge $((T0 + 40)) ] && grep -q dns $MJ && ok "checked again after $(( $(date +%s) - T0 )) s: holds" || bad "daemon: no second check"
uci set detour.main.warp_check=0; uci -q delete detour.main.warp_trial; uci commit detour

echo "== cleanup"
dpi off
detour warp-unregister wm >/dev/null 2>&1
[ -z "$(uci -q get detour.wm)" ] && ok "exit removed" || bad "left"
rm -f $MJ; [ -f /tmp/t63-mask.json ] && mv /tmp/t63-mask.json $MJ
for k in warp_trace warp_meta warp_data warp_ping warp_hosts warp_ports; do uci -q delete detour.main.$k; done; uci commit detour
for N in 3 4; do ip netns exec ex$N nft delete table ip trace 2>/dev/null; ip -n ex$N addr del 198.51.100.80/32 dev lo 2>/dev/null; done
for p in $(pgrep -f 'uhttpd -p 10.200'); do kill $p; done
rm -rf /tmp/tm3 /tmp/tm4; reload_config
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

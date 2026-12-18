#!/bin/sh
# What must not open a way around the tunnels:
#  - a policy left without an exit keeps its rules and blocks its traffic (it used to vanish: traffic went directly);
#  - a value nft cannot read (address, dom_timeout) is reported and left out, the rules still load;
#  - main.enabled = 0 really switches everything off (no table, no rules, no daemon) and 1 brings it back.
CL=192.168.1.145
cl() { ssh -y -i /root/.ssh/id_dropbear root@$CL "$@" 2>/dev/null; }
. /tmp/lab-lib.sh
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
D=203.0.113.24
# main.enabled goes through procd (the service restarts): wait for it, not a fixed time
up_wait() { i=0; until ubus call detour status >/dev/null 2>&1 && nft list table inet detour >/dev/null 2>&1 || [ $i -ge 30 ]; do sleep 1; i=$((i+1)); done; }
down_wait() { i=0; while { pgrep -f /usr/sbin/detourd || nft list table inet detour || ls /tmp/dnsmasq.*.d/detour.conf; } >/dev/null 2>&1 && [ $i -lt 30 ]; do sleep 1; i=$((i+1)); done; }
cleanup() {
	uci -q delete detour.tnx; uci -q delete detour.main.dom_timeout; uci set detour.main.enabled=1; uci commit detour
	/etc/init.d/detour reload >/dev/null 2>&1; up_wait
}
cleanup

echo "== a policy without an exit"
uci -q batch <<U
set detour.tnx=policy
set detour.tnx.id=24
add_list detour.tnx.dst=$D
commit detour
U
ubus call detour reload >/dev/null
detour check 2>&1 | grep -q 'policy tnx: no valid exit' && ok "reported" || bad "not reported: $(detour check 2>&1 | head -3)"
nft list map inet detour pol2exit | grep -Eq '0x0*1800 : jump pol24' && nft list chain inet detour pol24 | grep -qw drop && ok "pol2exit: the policy's mark -> its chain -> drop" || bad "no drop: $(nft list map inet detour pol2exit | grep -i 1800) / $(nft list chain inet detour pol24 2>&1 | grep -v -e '{' -e '}')"
nft list set inet detour dst4_p24 | grep -q "$D" && ok "its addresses stay in its set" || bad "dst4_p24 is empty"
[ "$(ubus call detour status | jsonfilter -e '@.policies[@.name="tnx"].name')" = tnx ] && [ "$(ubus call detour status | jsonfilter -e '@.policies[@.name="tnx"].active')" = "" ] && ok "status: the policy is there, no active exit" || bad "status: $(ubus call detour status | jsonfilter -e '@.policies[@.name="tnx"]')"
conntrack -D -s $CL -d $D >/dev/null 2>&1
xseen_watch $D; s0=$(xseen $D)
cl "nc -w 2 $D 80 </dev/null"; sleep 1
# the client did send (seen arriving), and nothing of it became a flow
[ "$(xseen $D)" -gt "$s0" ] && [ -z "$(conntrack -L -s $CL -d $D 2>/dev/null)" ] && ok "the client's packet is dropped (no flow)" || bad "a flow exists: $(conntrack -L -s $CL -d $D 2>/dev/null | head -1)"

echo "== values nft cannot read"
uci add_list detour.tnx.dst=999.1.1.1 >/dev/null; uci add_list detour.tnx.dst=10.0.0.0/40 >/dev/null; uci add_list detour.tnx.dst=:::: >/dev/null
uci set detour.main.dom_timeout=6x; uci commit detour
rm -f /etc/detour/ruleset.good   # written anew by this reload (a file of an earlier run would pass the check below)
[ "$(ubus call detour reload | jsonfilter -e '@.ok')" = true ] && ok "the rules still load" || bad "reload failed: $(ubus call detour reload)"
for w in 'bad address "999.1.1.1"' 'bad address "10.0.0.0/40"' 'bad address "::::"' 'bad dom_timeout "6x"'; do
	detour check 2>&1 | grep -q "$w" && ok "reported: $w" || bad "not reported: $w"
done
nft list set inet detour dom4_p24 | grep -q 'timeout 6h' && ok "dom_timeout falls back to 6h" || bad "dom4_p24: $(nft list set inet detour dom4_p24 | grep timeout)"
grep -q dst4_p24 /etc/detour/ruleset.good 2>/dev/null && ok "the last working rules are kept for a boot with a broken config" || bad "no /etc/detour/ruleset.good"

echo "== shutdown or reboot: the rules stay to the end (the network stops after detour-fw)"
/etc/init.d/detour-fw shutdown
nft -t list table inet detour >/dev/null 2>&1 && ok "the table kept" || bad "the table removed on shutdown"
ip rule show | grep -q 'lookup detour_' && ok "the ip rules kept" || bad "the ip rules removed on shutdown"
[ -e /etc/detour/dom.save ] && ok "the domain sets saved" || bad "no /etc/detour/dom.save"
grep -q '^shutdown()' /etc/init.d/detour-fw && ok "detour-fw has its own shutdown" || bad "no shutdown() in detour-fw"
echo "== switched off"
uci set detour.main.enabled=0; uci commit detour; /etc/init.d/detour reload >/dev/null 2>&1; down_wait
nft list table inet detour >/dev/null 2>&1 && bad "the table is still there" || ok "no table"
ip rule show | grep -q '^110' && bad "ip rules are still there: $(ip rule show | grep '^110' | tr '\n\t' '; ')" || ok "no ip rules"
pgrep -f /usr/sbin/detourd >/dev/null && bad "the daemon still runs" || ok "no daemon"
ls /tmp/dnsmasq.*.d/detour.conf >/dev/null 2>&1 && bad "dnsmasq still has detour.conf" || ok "dnsmasq has no detour.conf"
cl "nslookup example.org 192.168.1.1" | grep -q 'Address: [0-9]' && ok "client DNS works" || bad "client DNS"
echo "== switched on again"
uci set detour.main.enabled=1; uci commit detour; /etc/init.d/detour reload >/dev/null 2>&1; up_wait
nft list table inet detour >/dev/null 2>&1 && ok "the table is back" || bad "no table"
pgrep -f /usr/sbin/detourd >/dev/null && ok "the daemon runs" || bad "no daemon"
ubus call detour status >/dev/null 2>&1 && ok "ubus object" || bad "no ubus object"
cleanup; xclear
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

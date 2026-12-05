#!/bin/sh
# A connection keeps the way it got when it opened (its ct mark). What changes in the rules must reach the connections
# that are open already, without a reboot (ruslik-router: "changes apply late, sometimes only after a reboot"):
#  - a domain added to a policy: looked up at once, the direct flows to its addresses reset
#  - a list added to a policy: when its set gets new addresses, the direct flows of the home networks reset
#  - an address put under a policy: its direct flows reset; taken off: that policy's flows to it reset
#  - a policy switched off: all its flows reset
# A running ping from the client is one flow; its mark shows the way it goes.
CL=192.168.1.145
cl() { ssh -y -i /root/.ssh/id_dropbear root@$CL "$@" 2>/dev/null; }
. /tmp/lab-lib.sh
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $(date +%T) $*"; FAIL=1; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
mark() { conntrack -L -p icmp -s $CL -d $1 2>/dev/null | sed -n 's/.*mark=\([0-9]*\).*/\1/p' | head -1; }
DIRECT=$((0xff << 8)); POL=$(( (1 << 16) | (42 << 8) ))   # exit 1 (warp), policy 42
cleanup() {
	uci -q delete detour.t42; uci -q delete detour.t42l; uci commit detour; ubus call detour reload >/dev/null
	cl "killall ping nc" ; rm -f /tmp/t42.list
}
cleanup
pol() {   # a policy through warp with id 42
	uci -q batch <<'U'
set detour.t42=policy
set detour.t42.id=42
add_list detour.t42.exit=warp
commit detour
U
}
# lists-update runs after a reload: the next step starts once it is over
lu_wait() { i=0; while pgrep -f libexec/detour/lists-update >/dev/null && [ $i -lt 60 ]; do sleep 1; i=$((i+1)); done; }
reload() { ubus call detour reload >/dev/null; sleep 1; lu_wait; }
ping_from() { conntrack -D -d $1 >/dev/null 2>&1; cl "nohup ping -c 400 -i 0.5 $1 >/dev/null 2>&1 </dev/null &"; }

echo "== a domain added to a policy"
# resolver1.opendns.com = 208.67.222.222, in no lab policy
A=$(nslookup resolver1.opendns.com 127.0.0.1 2>/dev/null | sed -n 's/^Address:* *\(208\.67\.222\.222\)$/\1/p' | head -1)
[ "$A" = 208.67.222.222 ] || { echo "  FAIL resolver1.opendns.com does not resolve to 208.67.222.222 here"; FAIL=1; A=; }
if [ -n "$A" ]; then
	ping_from $A
	waitfor $DIRECT "mark $A" 10 && ok "flow to $A: direct" || bad "first mark: '$(mark $A)'"
	pol; uci add_list detour.t42.domain=resolver1.opendns.com; uci commit detour
	M=$(lmark); reload
	waitfor $POL "mark $A" 20 && ok "the open flow moved to the policy ($(mark $A))" || bad "mark after the domain was added: '$(mark $A)'"
	lwait $M 'domains new in a policy: 1, [0-9]+ addresses' 10 && ok "logged: $(lsince $M | grep 'domains new in a policy' | tail -1 | sed 's/.*detour[^:]*: //')" || bad "no log line"
	cl "killall ping"; cleanup
fi

echo "== a list added to a policy"
D=208.67.222.222
for i in 1 2 3 4 5 6 7 8 9; do echo 198.51.100.$i; done > /tmp/t42.list; echo $D >> /tmp/t42.list
ping_from $D
waitfor $DIRECT "mark $D" 10 && ok "flow to $D: direct" || bad "first mark: '$(mark $D)'"
pol
uci -q batch <<'U'
set detour.t42l=list
set detour.t42l.policy=t42
set detour.t42l.kind=cidr
set detour.t42l.file=/tmp/t42.list
set detour.t42l.min_lines=1
commit detour
U
M=$(lmark); reload
waitfor $POL "mark $D" 30 && ok "the open flow moved to the policy ($(mark $D))" || bad "mark after the list was added: '$(mark $D)'"
lwait $M 'lists changed: direct connections of the home networks reset' 10 && ok "logged" || bad "no log line"

echo "== an unchanged reload resets nothing"
M=$(lmark); reload; sleep 8
! lsince $M | grep -qE 'lists changed:|new under a policy|moved off policy' && ok "no reset" || bad "reset on an unchanged reload: $(lsince $M | grep -E 'lists changed:|new under a policy|moved off policy' | head -2)"

echo "== the list taken off the policy (the policy stays)"
uci -q delete detour.t42l; uci commit detour; M=$(lmark); reload
waitfor $DIRECT "mark $D" 20 && ok "the flow went back to direct" || bad "mark after the list left: '$(mark $D)'"
lwait $M 'a list left policy t42: its flows reset' 10 && ok "logged" || bad "no log line"
uci -q batch <<'U'
set detour.t42l=list
set detour.t42l.policy=t42
set detour.t42l.kind=cidr
set detour.t42l.file=/tmp/t42.list
set detour.t42l.min_lines=1
commit detour
U
reload
waitfor $POL "mark $D" 30 && ok "the list again: the flow under the policy" || bad "mark: '$(mark $D)'"

echo "== the policy switched off"
uci set detour.t42.enabled=0; uci commit detour; M=$(lmark); reload
waitfor $DIRECT "mark $D" 20 && ok "the flow went back to direct" || bad "mark after the policy was switched off: '$(mark $D)'"
lwait $M 'policy t42 lost what it covered' 10 && ok "logged" || bad "no log line"
uci -q delete detour.t42l; uci set detour.t42.enabled=1; uci commit detour; reload

echo "== an address taken off the policy"
uci add_list detour.t42.dst=$D/32; uci commit detour; M=$(lmark); reload
waitfor $POL "mark $D" 20 && ok "under the policy by address ($(mark $D))" || bad "mark: '$(mark $D)'"
lwait $M 'new under a policy: 1 destinations' 10 && ok "logged" || bad "no log line"
uci del_list detour.t42.dst=$D/32; uci commit detour; M=$(lmark); reload
waitfor $DIRECT "mark $D" 20 && ok "taken off: the flow went back to direct" || bad "mark after the address was taken off: '$(mark $D)'"
lwait $M 'moved off policy t42: 1 destinations' 10 && ok "logged" || bad "no log line"

echo "== connections to the router itself are kept (the owner's SSH / LuCI)"
cl "killall nc ping" ; sleep 1
cl "nohup sh -c 'sleep 600 | nc 192.168.1.1 22 > /dev/null' >/dev/null 2>&1 </dev/null &"
rid() { conntrack -L -p tcp -s $CL -d 192.168.1.1 --dport 22 -o id 2>/dev/null | grep ESTABLISHED | sed -n 's/.*id=\([0-9]*\).*/\1/p' | head -1; }
waitfor 1 "[ -n \"\$(rid)\" ] && echo 1" 10
ID=$(rid)
[ -n "$ID" ] && ok "client -> router :22 open (id $ID, mark $(conntrack -L -p tcp -s $CL -d 192.168.1.1 --dport 22 2>/dev/null | sed -n 's/.*mark=\([0-9]*\).*/\1/p' | head -1))" || bad "no connection to the router"
ping_from $D
waitfor $DIRECT "mark $D" 10 || bad "precondition: the flow to $D is not direct: '$(mark $D)'"
pid() { conntrack -L -p icmp -s $CL -d $D -o id 2>/dev/null | sed -n 's/.*id=\([0-9]*\).*/\1/p' | head -1; }
# the id alone does not tell: the kernel derives it from the entry's place in memory and its addresses, and the next
# ping packet's new entry may take the freed place (seen: the same id, packets=1). The packet count does: the old
# entry has a few, a new one starts again from one.
pk() { conntrack -L -p icmp -s $CL -d $D 2>/dev/null | sed -n 's/.*packets=\([0-9]*\).*/\1/p' | head -1; }
waitfor 1 "[ \"\$(pk)\" -ge 4 ] 2>/dev/null && echo 1" 10
P0=$(pid); K0=$(pk)
/usr/sbin/detour flows-reset >/dev/null
K1=$(pk)
[ -n "$P0" ] && [ "${K0:-0}" -ge 4 ] && { [ -z "$K1" ] || [ "$K1" -lt "$K0" ]; } && ok "flows-reset dropped the direct flow to $D ($K0 packets -> ${K1:-gone})" || bad "direct flow kept: id $P0 -> $(pid), packets $K0 -> $K1, $(conntrack -L -p icmp -s $CL -d $D 2>/dev/null | head -1)"
[ "$(rid)" = "$ID" ] && ok "flows-reset kept the connection to the router" || bad "connection to the router: '$(rid)' (was $ID)"
MAC=$(cl "cat /sys/class/net/eth0/address")
uci add_list detour.t42.device=$MAC; uci commit detour; reload
waitfor $POL "mark $D" 20 && ok "the device under the policy: its flow moved ($(mark $D))" || bad "mark: '$(mark $D)'"
[ "$(rid)" = "$ID" ] && ok "the device's connection to the router kept" || bad "connection to the router: '$(rid)' (was $ID)"
cl "killall nc ping"

echo "== IPv6: what newly comes under a policy (it refuses IPv6) loses its open IPv6 flows"
# IPv6 is never tunnelled: v6block refuses new flows, an open one would pass (established) - the daemon drops them.
# The lab has no IPv6 past the router: a flow entry made by hand stands for an open one.
S6=2001:db8:42::5; R6=2001:db8:4200::9; M6=02:42:00:00:00:05
ct6() { conntrack -L -f ipv6 -s $S6 2>/dev/null | grep -c 'dport=4242'; }
mk6() { conntrack -I -s $S6 -d $R6 -p udp --sport 4141 --dport 4242 -t 120 >/dev/null 2>&1; }
uci -q del_list detour.t42.device=$MAC; uci commit detour; reload
mk6; [ "$(ct6)" = 1 ] && ok "an open IPv6 flow from $S6" || bad "conntrack -I: '$(ct6)'"
uci add_list detour.t42.src=$S6/128; uci commit detour; M=$(lmark); reload
waitfor 0 "ct6" 10 && ok "a source under the policy: its IPv6 flow dropped" || bad "kept: $(conntrack -L -f ipv6 -s $S6 2>/dev/null | head -1)"
uci del_list detour.t42.src=$S6/128; uci commit detour; reload
ip -6 neigh replace $S6 lladdr $M6 dev br-lan nud permanent
mk6; [ "$(ct6)" = 1 ] || bad "conntrack -I (device): '$(ct6)'"
uci add_list detour.t42.device=$M6; uci commit detour; reload
waitfor 0 "ct6" 10 && ok "a device under the policy: the IPv6 flow of its neighbour address dropped" || bad "kept: $(conntrack -L -f ipv6 -s $S6 2>/dev/null | head -1)"
ip -6 neigh del $S6 dev br-lan 2>/dev/null
conntrack -D -f ipv6 -s $S6 >/dev/null 2>&1

echo "== Block by the device: the answers to connections from outside are refused too, IPv4 and IPv6"
uci -q batch <<'U'
set detour.t42.action=block
delete detour.t42.exit
commit detour
U
reload
nft list chain inet detour prerouting | grep -q 'ct direction reply fib daddr type != local ether saddr @dev_p42 jump blockrej' && ok "IPv4: the rule is there" || bad "IPv4: no rule for the answers"
nft list chain inet detour v6block | grep -q 'ct direction reply ether saddr @dev_p42' && ok "IPv6: the rule is there, before the open flows pass" || bad "IPv6: no rule for the answers"
[ "$(nft list chain inet detour v6block | grep -n 'ct direction reply ether saddr @dev_p42' | cut -d: -f1)" -lt "$(nft list chain inet detour v6block | grep -n 'ct state established,related return' | cut -d: -f1)" ] 2>/dev/null && ok "IPv6: before 'established'" || bad "IPv6: the rule comes after 'established'"

cleanup
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

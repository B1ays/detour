#!/bin/sh
# L2 lab: a TrustTunnel server in netns tt<N> behind veth, reached by the router at 10.199.1<N>.2:443 (tcp h2, udp h3).
#   router vtt<N> 10.199.1<N>.1 --> netns tt<N> (vtt<N>p 10.199.1<N>.2) - the endpoint's own traffic goes back out through the router
# The endpoint binary: /tmp/trusttunnel_endpoint (static release build). Self-signed certificate for the name tt<N>.lab.
# Usage: l2-tt.sh N   (N = 1, 2 ...). Idempotent. Prints the client deep link (tt://?...) on the last line.
N=${1:-1}
NS=tt$N; V=vtt$N; VP=vtt${N}p; A=10.199.1$N
D=/etc/enodia-lab/tt$N; mkdir -p $D; cd $D; umask 077
BIN=${TT_ENDPOINT:-/tmp/trusttunnel_endpoint}
[ -x "$BIN" ] || { echo "no $BIN"; exit 1; }
lsmod | grep -q '^veth' || apk add -q kmod-veth >/dev/null 2>&1

ip netns add $NS 2>/dev/null
mkdir -p /etc/netns/$NS; echo "nameserver 10.0.2.3" > /etc/netns/$NS/resolv.conf
ip link show $V >/dev/null 2>&1 || ip link add $V type veth peer name $VP
ip link set $VP netns $NS 2>/dev/null
ip addr replace $A.1/30 dev $V; ip link set $V up
ip -n $NS link set lo up
ip -n $NS addr replace $A.2/30 dev $VP; ip -n $NS link set $VP up
ip -n $NS route replace default via $A.1
# counts what the endpoint sends out (= traffic that went through the tunnel)
ip netns exec $NS nft -f - <<EOF
table inet ttcnt
delete table inet ttcnt
table inet ttcnt {
	chain out {
		type filter hook output priority 0;
		oifname "$VP" ip daddr != $A.1 counter
	}
}
EOF

# firewall: the veth in zone labex (input/forward accept, forwarding to wan) - as l2-exit.sh
if ! uci -q get firewall.labex >/dev/null; then
	uci -q batch <<EOF
set firewall.labex=zone
set firewall.labex.name='labex'
set firewall.labex.input='ACCEPT'
set firewall.labex.output='ACCEPT'
set firewall.labex.forward='ACCEPT'
set firewall.labex2wan=forwarding
set firewall.labex2wan.src='labex'
set firewall.labex2wan.dest='wan'
commit firewall
EOF
fi
uci -q get firewall.labex.device | grep -qw $V || { uci add_list firewall.labex.device=$V; uci commit firewall; fw4 -q reload; }

[ -f vpn.toml ] || ip netns exec $NS $BIN --setup-wizard -m non-interactive -a 0.0.0.0:443 -c lab:labpass$N -n tt$N.lab \
	--lib-settings vpn.toml --hosts-settings hosts.toml --cert-type self-signed >wizard.log 2>&1 || { cat wizard.log; exit 1; }
# the per-user subscription (JSON with the server's parameters): https://lab:labpass<N>@tt<N>.lab/subscription
grep -q '^\[subscription\]' vpn.toml || cat >> vpn.toml <<EOF

[subscription]
enabled = true
hostname = "tt$N.lab"
path = "/subscription"
address = "$A.2:443"
name = "Lab sub $N"
EOF
if ! pgrep -f "$BIN vpn.toml" >/dev/null || ! ip netns pids $NS | grep -q .; then
	ip netns exec $NS sh -c "cd $D && exec $BIN vpn.toml hosts.toml --logfile $D/endpoint.log" </dev/null >/dev/null 2>&1 &
	sleep 1
fi
ip netns exec $NS $BIN vpn.toml hosts.toml -c lab -a $A.2:443 2>/dev/null | grep '^tt://' | tail -1

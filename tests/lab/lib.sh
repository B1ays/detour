# Shared helpers of the lab tests: fetched to /tmp/lab-lib.sh by /usr/bin/lab (run.sh) before every test.
#   . /tmp/lab-lib.sh

# --- the system log after a point: a marker line, not counts or the whole ring (logread drops old lines, and a
# fixed text from an earlier run would match again)
LM_N=0
lmark() { LM_N=$((LM_N + 1)); _m="labmark-$$-$(date +%s)-$LM_N"; logger -t labmark "$_m"; echo "$_m"; }
lsince() { logread | sed -n "/labmark: $1\$/,\$p"; }
# lwait <mark> <ERE> [seconds]: a line matching after the mark
lwait() { _i=0; while [ $_i -lt ${3:-15} ]; do lsince "$1" | grep -qE "$2" && return 0; sleep 1; _i=$((_i + 1)); done; return 1; }

# --- traffic of the lab client by the way it left the router: counted on the router in postrouting before NAT (the
# exits masquerade, so in the exit netns the client looks like the router's own probes). Only packets from the client
# to the destination through that device count - the router's probes and keepalives do not.
LAB_CL=${LAB_CL:-192.168.1.145}
xwatch() {   # xwatch <device: wgx1 | eth1 | sbtun ...> <destination>: adds the counter once
	nft list table inet labx >/dev/null 2>&1 || nft -f - <<'X'
table inet labx {
	chain post { type filter hook postrouting priority -10; policy accept; }
}
X
	nft list chain inet labx post 2>/dev/null | grep -q "comment \"w $1 $2\"" && return 0
	nft add rule inet labx post oifname "$1" ip saddr $LAB_CL ip daddr $2 counter comment "\"w $1 $2\""
}
xcnt() {     # xcnt <device> <destination>: packets so far (0 without a counter)
	_c=$(nft list chain inet labx post 2>/dev/null | grep "comment \"w $1 $2\"" | sed -n 's/.*packets \([0-9]*\).*/\1/p')
	echo ${_c:-0}
}
# arrivals from the client (prerouting, before Detour decides): proof that a "nothing went out" test sent something
xseen_watch() {   # xseen_watch <destination>
	nft list table inet labx >/dev/null 2>&1 || xwatch lo 127.0.0.255
	nft list chain inet labx pre >/dev/null 2>&1 || nft add chain inet labx pre '{ type filter hook prerouting priority -300; policy accept; }'
	nft list chain inet labx pre | grep -q "comment \"in $1\"" || nft add rule inet labx pre ip saddr $LAB_CL ip daddr $1 counter comment "\"in $1\""
}
xseen() { _c=$(nft list chain inet labx pre 2>/dev/null | grep "comment \"in $1\"" | sed -n 's/.*packets \([0-9]*\).*/\1/p'); echo ${_c:-0}; }
xclear() { nft delete table inet labx 2>/dev/null; true; }

# --- a test that cannot run here: SKIP, never PASS
skip() { echo "  skip $*"; echo "RESULT: SKIP"; exit 0; }

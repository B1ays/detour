# Shared helpers of the lab tests: fetched to /tmp/lab-lib.sh by /usr/bin/lab (run.sh) before every test.
#   . /tmp/lab-lib.sh

# --- the lab tests expect a policy back on its first exit as soon as it works: no wait before going back (main.rise,
# 60 s by default) unless a test sets one itself (t44)
if [ -z "$(uci -q get detour.main.rise)" ]; then uci set detour.main.rise=0; uci commit detour; ubus call detour reload >/dev/null 2>&1; fi
# nor DNS over HTTPS refused to the lab client (it would refuse its https://1.1.1.1 through the policies): t3 tests it
if [ -z "$(uci -q get detour.main.doh_block)" ]; then uci set detour.main.doh_block=0; uci commit detour; ubus call detour reload >/dev/null 2>&1; fi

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

# --- the address lists of a policy: a hash set per prefix length, lst4_p<id>_<len> (lists-update)
lsets() { nft -t list table inet detour | sed -n "s/^[[:space:]]*set \(lst$1_p$2_[0-9]*\) {.*/\1/p"; }   # lsets <4|6> <policy id>
inlist() {   # inlist <policy id> <IPv4 address> -> yes | no: in one of its sets, masked to that set's length
	for _s in $(lsets 4 $1); do
		_n=$(echo $2 | awk -F. -v L=${_s##*_} '{ o = ""; for (i = 1; i <= 4; i++) { k = L - 8 * (i - 1); k = k < 0 ? 0 : (k > 8 ? 8 : k); m = 2 ^ (8 - k); o = o (i > 1 ? "." : "") ($i - $i % m) } print o }')
		nft get element inet detour $_s "{ $_n }" >/dev/null 2>&1 && { echo yes; return; }
	done
	echo no
}
lcount() { _c=0; for _s in $(lsets $1 $2); do _c=$((_c + $(nft list set inet detour $_s | tr ',' '\n' | grep -c '[0-9a-f][.:][0-9a-f]'))); done; echo $_c; }   # lcount <4|6> <id>

# --- a test that cannot run here: SKIP, never PASS
skip() { echo "  skip $*"; echo "RESULT: SKIP"; exit 0; }

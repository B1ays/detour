#!/bin/sh
# Fail-closed (UP-01): no rules of Detour in force - neither new nor the last working ones - closes the devices' way
# out (main.fail_closed) instead of letting them go directly. The state of the rules is said (/tmp/detour/fw.state,
# status.fw); the closed table goes when the rules load, when Detour is switched off and when it is stopped.
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
FW=/usr/libexec/detour/fw
state() { jsonfilter -i /tmp/detour/fw.state -e '@.state' 2>/dev/null; }
fc() { nft -t list table inet detour_fc >/dev/null 2>&1 && echo yes || echo no; }
main() { nft -t list table inet detour >/dev/null 2>&1 && echo yes || echo no; }
mkdir -p /tmp/t52/bin
# refuse: all = the new rules and the saved ones; new = only the new rules
wrap() {
	if [ "$1" = all ]; then pat='*/ruleset.nft|*/ruleset.good'; else pat='*/ruleset.nft'; fi
	cat > /tmp/t52/bin/nft <<E
#!/bin/sh
for a in "\$@"; do case "\$a" in $pat) echo "t52: refused" >&2; exit 1 ;; esac; done
exec /usr/sbin/nft "\$@"
E
	chmod +x /tmp/t52/bin/nft
}
broken() { PATH=/tmp/t52/bin:$PATH $FW start >/tmp/t52/out 2>&1; echo $?; }
cleanup() {
	uci -q delete detour.main.fail_closed; uci -q set detour.main.enabled=1; uci commit detour
	$FW start >/dev/null 2>&1
	ubus call detour reload >/dev/null 2>&1
	rm -rf /tmp/t52
}
trap cleanup EXIT
[ -f /etc/detour/ruleset.good ] || $FW start >/dev/null 2>&1
WAN=$(uci -q get network.wan.device)

echo "== fail-closed on, no rules load at all"
uci set detour.main.fail_closed=1; uci commit detour
wrap all; nft delete table inet detour 2>/dev/null
rc=$(broken)
[ "$rc" = 1 ] && ok "fw start: exit 1" || bad "fw start: rc $rc"
[ "$(state)" = closed ] && ok "state: closed" || bad "state: $(state)"
[ "$(main)" = no ] && [ "$(fc)" = yes ] && ok "the closed table stands, ours does not" || bad "tables: detour $(main), detour_fc $(fc)"
rules=$(nft list table inet detour_fc 2>/dev/null)
echo "$rules" | grep -q 'hook forward' && echo "$rules" | grep -q 'reject with tcp reset' && ok "forward: refused" || bad "rules: $rules"
[ -z "$WAN" ] || { echo "$rules" | grep -q "\"$WAN\"" && ok "the WAN device $WAN is closed" || bad "no $WAN in: $rules"; }
echo "$rules" | grep -q 'hook input\|hook output' && bad "the router itself is closed too" || ok "the router itself stays open (no input/output hook)"
grep -q 'fail-closed: the devices have no internet' /tmp/t52/out && ok "says so" || bad "out: $(cat /tmp/t52/out)"
rc=$(broken)
[ "$(state)" = closed ] && [ "$(fc)" = yes ] && ok "again: still closed, one table" || bad "again: $(state) $(fc)"

echo "== the rules load again"
$FW start >/dev/null 2>&1
[ "$(state)" = ok ] && [ "$(main)" = yes ] && [ "$(fc)" = no ] && ok "ok: ours in force, the closed table gone" || bad "after: $(state) detour $(main) fc $(fc)"

echo "== the saved rules load: no closing"
wrap new; nft delete table inet detour
rc=$(broken)
[ "$(state)" = fallback ] && [ "$(main)" = yes ] && [ "$(fc)" = no ] && ok "fallback: the last working rules, open neither closed" || bad "fallback: $(state) detour $(main) fc $(fc)"
$FW start >/dev/null 2>&1

echo "== new rules refused while ours stand: kept"
wrap all; rc=$(broken)
[ "$(state)" = kept ] && [ "$(fc)" = no ] && ok "kept: the previous rules, no closing" || bad "kept: $(state) fc $(fc)"
$FW start >/dev/null 2>&1

echo "== fail-closed off: open"
uci -q delete detour.main.fail_closed; uci commit detour
wrap all; nft delete table inet detour
rc=$(broken)
[ "$(state)" = open ] && [ "$(fc)" = no ] && ok "open: nothing in force, nothing closed" || bad "open: $(state) fc $(fc)"
grep -q 'fail-closed' /tmp/t52/out && bad "speaks of fail-closed" || ok "no word of fail-closed"
$FW start >/dev/null 2>&1

echo "== switched off and stopped: the closed table goes"
uci set detour.main.fail_closed=1; uci commit detour
nft delete table inet detour; rc=$(broken)
[ "$(fc)" = yes ] || bad "not closed before switching off"
uci set detour.main.enabled=0; uci commit detour
$FW start >/dev/null 2>&1
[ "$(state)" = off ] && [ "$(fc)" = no ] && ok "switched off: open on purpose" || bad "off: $(state) fc $(fc)"
uci set detour.main.enabled=1; uci commit detour
nft delete table inet detour 2>/dev/null; rc=$(broken)
$FW stop >/dev/null 2>&1
[ "$(fc)" = no ] && [ ! -f /tmp/detour/fw.state ] && ok "stopped: no closed table, no state" || bad "stop: fc $(fc) state $(state)"
$FW start >/dev/null 2>&1

echo "== the daemon says it"
ubus call detour reload >/dev/null 2>&1; sleep 3
s=$(ubus call detour status 2>/dev/null | jsonfilter -e '@.fw.state')
[ "$s" = ok ] && ok "status.fw.state: ok" || bad "status.fw: $s"

[ $FAIL = 0 ] && echo "RESULT: PASS" || echo "RESULT: FAIL"

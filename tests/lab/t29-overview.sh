#!/bin/sh
# Stage 5: the Overview - the outside address (directly as dtnotify, through each policy's exit; "Check" keeps
# what it learnt), the counters for the speed graph (the provider's line under the default route, every exit),
# the VPN switch (main.enabled: off takes the rules down - everything directly - and on brings them back).
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
st() { ubus call detour status | jsonfilter -e "$1"; }
waitfor() { i=0; while [ $i -lt ${3:-60} ]; do [ -n "$(eval "$2")" ] && return 0; sleep 2; i=$((i+2)); done; return 1; }

echo "== outside address"
waitfor x "st '@.extip.direct.ip'" 90 && ok "directly: $(st '@.extip.direct.ip') ($(st '@.extip.direct.loc'))" || bad "no direct address: $(st '@.extip')"
act=$(st "@.policies[@.name='vpn'].active")
waitfor x "st \"@.extip.exits.$act.ip\"" 90 && ok "through $act (the exit of vpn): $(st "@.extip.exits.$act.ip")" || bad "no address through $act: $(st '@.extip')"
ts0=$(st '@.extip.exits.alt.ts'); sleep 1
ubus call detour exit_check '{"name":"alt"}' >/dev/null
# learnt anew by the check (the periodic prober may have filled it before)
waitfor x "[ \"\$(st '@.extip.exits.alt.ts')\" -gt ${ts0:-0} ] 2>/dev/null && echo x" 30 && [ -n "$(st '@.extip.exits.alt.ip')" ] && ok "Check keeps the address of alt" || bad "exit_check did not refresh it: ts $ts0 -> $(st '@.extip.exits.alt.ts')"

echo "== counters for the speed graph"
R=$(ubus call detour rates)
dev=$(echo "$R" | jsonfilter -e '@.wan.dev')
l3=$(ip -4 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1)
[ -n "$dev" ] && ok "the provider's line: $dev (default route on $l3)" || bad "no wan: $R"
[ -n "$(echo "$R" | jsonfilter -e '@.exits.warp[0]')" ] && [ -n "$(echo "$R" | jsonfilter -e '@.exits.sbx[0]')" ] && ok "exit counters (warp, sbx)" || bad "exits: $R"
t1=$(echo "$R" | jsonfilter -e '@.t'); w1=$(echo "$R" | jsonfilter -e '@.wan.rx')
# busybox ping takes whole seconds only (-i 0.3 is refused: no packet at all)
ping -c3 -W 2 1.1.1.1 >/dev/null 2>&1; sleep 1
R2=$(ubus call detour rates)
[ "$(echo "$R2" | jsonfilter -e '@.t')" -gt "$t1" ] && [ "$(echo "$R2" | jsonfilter -e '@.wan.rx')" -gt "$w1" ] && ok "they grow, the time goes on" || bad "t/rx: $t1 $w1 -> $R2"

# switching Detour off and on (the page's switch, main.enabled): t24
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

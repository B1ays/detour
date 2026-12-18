#!/bin/sh
# Ad blocking (the "Ads" page): a "Block" policy of its own (option ads '1') whose lists are merged into one dnsmasq
# file - adblock rules taken only as whole domains, the lists' own exceptions (@@) and the sites the owner allowed
# left out (in every DNS mode), the hosts Detour needs never blocked, subdomains of a blocked domain dropped; a change
# of the block lists resets no flows; the statistics count the blocked answers; conflicts with the policies that
# route; a gzip snapshot for a big list; the memory check; lists with their own interval (--due).
CL=192.168.1.145
cl() { ssh -y -i /root/.ssh/id_dropbear root@$CL "$@" 2>/dev/null; }
. /tmp/lab-lib.sh
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $(date +%T) $*"; FAIL=1; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
lu_wait() { sleep 1; i=0; while pgrep -f libexec/detour/lists-update >/dev/null && [ $i -lt 180 ]; do sleep 1; i=$((i+1)); done; }
DNS0=$(uci -q get detour.main.dns); DP0=$(uci -q get detour.main.dns_policy)
# the speed test's own settings as by default (another test may leave its own address): its host is checked below
SU0=$(uci -q get detour.main.speed_url); SS0=$(uci -q get detour.main.speed_source)
L=/tmp/detour/lists
cleanup() {
	for s in $(uci -X show detour | sed -n "s/^detour\.\([^.=]*\)\.ads='1'$/\1/p"); do
		for l in $(uci -X show detour | sed -n "s/^detour\.\([^.=]*\)\.policy='$s'$/\1/p"); do uci -q delete detour.$l; done
		uci -q delete detour.$s
	done
	uci -q del_list detour.vpn.domain=conf-t49.example
	uci -q delete detour.main.lists_mem_max
	[ -n "$DNS0" ] && uci set detour.main.dns="$DNS0" || uci -q delete detour.main.dns
	[ -n "$DP0" ] && uci set detour.main.dns_policy="$DP0" || uci -q delete detour.main.dns_policy
	[ -n "$SU0" ] && uci set detour.main.speed_url="$SU0"; [ -n "$SS0" ] && uci set detour.main.speed_source="$SS0"
	uci commit detour; ubus call detour reload >/dev/null; lu_wait
	rm -f /tmp/t49*.txt
}
cleanup
uci -q delete detour.main.speed_url; uci -q delete detour.main.speed_source; uci commit detour
[ -z "$(ls /tmp/dnsmasq*.d/detour-block-* 2>/dev/null)" ] && ok "no block file without the policy" || bad "a block file left: $(ls /tmp/dnsmasq*.d/detour-block-*)"

echo "== a list of every kind of line"
cat > /tmp/t49a.txt <<'X'
! an adblock list
[Adblock Plus 2.0]
||example.com^
||example.org^$important
||track-t49.example^$third-party
||path-t49.example/ads.js
||sub.example.com^
@@||www.example.org^
0.0.0.0 hosts-t49.example
speed.cloudflare.com
conf-t49.example
X
cat > /tmp/t49b.txt <<'X'
example.com
b-only-t49.example
X
uci -q batch <<'U'
set detour.t49ads=policy
set detour.t49ads.id=49
set detour.t49ads.action=block
set detour.t49ads.ads=1
set detour.t49ads.label=Ads
add_list detour.t49ads.allow=www.example.com
set detour.t49a=list
set detour.t49a.policy=t49ads
set detour.t49a.kind=domain
set detour.t49a.file=/tmp/t49a.txt
set detour.t49a.min_lines=1
set detour.t49a.every=24
set detour.t49b=list
set detour.t49b.policy=t49ads
set detour.t49b.kind=domain
set detour.t49b.file=/tmp/t49b.txt
set detour.t49b.min_lines=1
add_list detour.vpn.domain=conf-t49.example
commit detour
U
M=$(lmark)
ubus call detour reload >/dev/null; lu_wait
F=$(ls /tmp/dnsmasq*.d/detour-block-p49.conf 2>/dev/null | head -1)
[ -n "$F" ] && ok "one file: $F" || bad "no detour-block-p49.conf"
has() { grep -q "$1" "$F"; }
has "/example.com/" && has "/example.org/" && has "/hosts-t49.example/" && has "/b-only-t49.example/" && ok "whole domains, hosts lines, both lists" || bad "missing: $(cat $F)"
! has "track-t49" && ! has "path-t49" && ok "rules with options or a path: not taken" || bad "taken: $(grep -E 'track|path' $F)"
! has "/sub.example.com/" && ok "a subdomain of a blocked domain: dropped" || bad "sub.example.com kept"
# the speed test's default source (detourd SPEED_SOURCES: Cloudflare, since the source became a setting)
! grep "^address=" $F | grep -q "/speed.cloudflare.com/" && ok "the speed test host (Detour needs it): never blocked" || bad "speed.cloudflare.com blocked"
has "^server=/www.example.com/#" && ok "the allowed site (and the hosts Detour needs): asked of the servers" || bad "no server line for www.example.com: $(grep server= $F)"
has "^server=/www.example.org/#" && [ "$(cat $L/t49a.allow)" = www.example.org ] && ok "the list's own exception (@@): asked of the servers" || bad "exception: $(cat $L/t49a.allow 2>&1)"
[ "$(cut -d' ' -f2 $L/.block_p49.stat)" = 5 ] && ok "after merging: 5 names ($(cat $L/.block_p49.stat))" || bad "stat: $(cat $L/.block_p49.stat)"
ls /tmp/dnsmasq*.d/detour-list-t49* >/dev/null 2>&1 && bad "per-list files written for a block policy" || ok "no per-list files for the block policy"

echo "== the devices, in every DNS mode"
blocked() { cl "nslookup $1 192.168.1.1" | grep -q NXDOMAIN && echo yes || echo no; }
resolves() { cl "nslookup $1 192.168.1.1" | grep -qE '^Address: [0-9a-f.:]+$' && echo yes || echo no; }
for mode in off tunnel encrypted; do
	uci set detour.main.dns=$mode; [ $mode = tunnel ] && uci set detour.main.dns_policy=vpn
	# reload_config: procd starts or stops dnsproxy with the mode (a reload of the daemon alone does not)
	uci commit detour; reload_config; sleep 2; ubus call detour reload >/dev/null; lu_wait
	[ $mode = encrypted ] && { i=0; while [ $i -lt 15 ] && ! pidof dnsproxy >/dev/null; do sleep 1; i=$((i+1)); done; }
	sleep 3
	r="$(blocked example.com) $(blocked sub.example.com) $(resolves www.example.com) $(resolves www.example.org) $(blocked example.org)"
	[ "$r" = "yes yes yes yes yes" ] && ok "dns $mode: example.com and its subdomains blocked, the allowed and the excepted sites open" || bad "dns $mode: $r (example.com sub www.example.com www.example.org example.org)"
done
[ -n "$DNS0" ] && uci set detour.main.dns="$DNS0" || uci -q delete detour.main.dns
uci commit detour; ubus call detour reload >/dev/null; lu_wait

echo "== the statistics"
cl "nslookup example.com 192.168.1.1; nslookup hosts-t49.example 192.168.1.1; nslookup example.net 192.168.1.1" >/dev/null
S() { ubus call detour ads_state; }
bn() { n=$(S | jsonfilter -e '@.stats.b'); echo ${n:-0}; }
i=0; while [ "$(bn)" -lt 2 ] && [ $i -lt 10 ]; do sleep 1; i=$((i+1)); done
[ "$(bn)" -ge 2 ] && ok "blocked answers counted: $(S | jsonfilter -e '@.stats.b') of $(S | jsonfilter -e '@.stats.q')" || bad "stats: $(S | jsonfilter -e '@.stats')"
[ "$(S | jsonfilter -e '@.stats.top[@.name="example.com"].lists[0]')" = t49a ] && ok "the top names with their list" || bad "top: $(S | jsonfilter -e '@.stats.top')"
[ "$(S | jsonfilter -e '@.stats.devices[0].ip')" = $CL ] && [ "$(S | jsonfilter -e '@.stats.devices[0].mac')" = 52:54:00:0c:00:01 ] && ok "by the device: its MAC, its IPv4 address" || bad "devices: $(S | jsonfilter -e '@.stats.devices')"
# its IPv6 address: the same device, not a row of its own
R6=$(ip -6 addr show dev br-lan scope global | sed -n 's/.*inet6 \([0-9a-f:]*\)\/.*/\1/p' | head -1)
if [ -n "$R6" ] && cl "ping -6 -c1 -W2 $R6" >/dev/null; then
	b0=$(bn); cl "nslookup example.com $R6" >/dev/null
	i=0; while [ "$(bn)" -le $b0 ] && [ $i -lt 10 ]; do sleep 1; i=$((i+1)); done
	nd=$(S | jsonfilter -e '@.stats.devices[*].b' | grep -vc '^0$')
	[ "$(bn)" -gt $b0 ] && [ $nd = 1 ] && [ "$(S | jsonfilter -e '@.stats.devices[0].mac')" = 52:54:00:0c:00:01 ] && ok "asked over IPv6: the same device (one row)" || bad "IPv6: $(S | jsonfilter -e '@.stats.devices')"
else echo "  skip no IPv6 between the client and the router"; fi
[ "$(S | jsonfilter -e '@.counting')" = true ] && ok "counting while blocking is on" || bad "counting: $(S | jsonfilter -e '@.counting')"
B=$(ubus call detour ads_brief)
[ "$(echo "$B" | jsonfilter -e '@.b')" = "$(S | jsonfilter -e '@.stats.b')" ] && [ "$(echo "$B" | jsonfilter -e '@.on')" = true ] && ok "ads_brief (the Overview): the same count, on" || bad "ads_brief: $B"

echo "== conflicts with the policies that route"
[ "$(S | jsonfilter -e '@.conflicts[@.domain="conf-t49.example"].policy')" = vpn ] && ok "conf-t49.example: blocked and in policy vpn" || bad "conflicts: $(S | jsonfilter -e '@.conflicts')"
uci add_list detour.t49ads.keep=conf-t49.example; uci commit detour
[ -z "$(S | jsonfilter -e '@.conflicts[@.domain="conf-t49.example"].domain')" ] && ok "the owner let it be blocked: not shown again" || bad "still shown"

echo "== a change of the block lists resets no flows"
echo "new-t49.example" >> /tmp/t49b.txt
M=$(lmark)
/usr/libexec/detour/lists-update t49b
grep -q "/new-t49.example/" $F && ok "the new name is blocked" || bad "new-t49.example not in the file"
lsince "$M" | grep -q "lists changed: direct connections" && bad "flows were reset: $(lsince "$M" | grep 'lists changed')" || ok "no flows reset"

echo "== the allow list changed: the file anew on reload"
uci add_list detour.t49ads.allow=b-only-t49.example; uci commit detour; ubus call detour reload >/dev/null; lu_wait
waitfor no "grep '^address=' $F | grep -q /b-only-t49.example/ && echo yes || echo no" 60 && ok "an allowed name leaves the file" || bad "b-only-t49.example still blocked"

echo "== --due: a list with its own interval"
ts=$(jsonfilter -i $L/t49a.status -e '@.ts')
sh -x /usr/libexec/detour/lists-update --due > /tmp/t49due.txt 2>&1
! grep -qE "^\+ (curl|uclient-fetch|wget|nft -f|/usr/libexec/detour/dnsmasq-restart)" /tmp/t49due.txt && ok "nothing due: no download, no sets, no dnsmasq" || bad "--due did work: $(grep -E '^\+ (curl|nft -f|wget)' /tmp/t49due.txt | head -3)"
[ "$(jsonfilter -i $L/t49a.status -e '@.ts')" = "$ts" ] && ok "fresh: left alone" || bad "updated although fresh"
sed -i "s/\"ts\":[0-9]*/\"ts\":$((ts - 90000))/" $L/t49a.status
/usr/libexec/detour/lists-update --due
[ "$(jsonfilter -i $L/t49a.status -e '@.ts')" -ge "$ts" ] && ok "its time came: updated" || bad "not updated: $(cat $L/t49a.status)"
ts2=$(jsonfilter -i $L/t49a.status -e '@.ts'); sleep 1
/usr/libexec/detour/lists-update
[ "$(jsonfilter -i $L/t49a.status -e '@.ts')" = "$ts2" ] && ok "the nightly run leaves it to --due" || bad "the nightly run updated it"

echo "== a big list: gzip snapshot, back after a reboot without internet"
awk 'BEGIN { for (i = 0; i < 45000; i++) printf "ad%06d.big-t49.example\n", i }' > /tmp/t49c.txt
uci -q batch <<'U'
set detour.t49c=list
set detour.t49c.policy=t49ads
set detour.t49c.kind=domain
set detour.t49c.file=/tmp/t49c.txt
set detour.t49c.min_lines=1
commit detour
U
/usr/libexec/detour/lists-update t49c
[ -s /etc/detour/lists/t49c.snap.gz ] && [ ! -e /etc/detour/lists/t49c.snap ] && ok "gzip snapshot: $(wc -c < /etc/detour/lists/t49c.snap.gz) bytes" || bad "snapshot: $(ls -la /etc/detour/lists/ | grep t49c)"
rm -f $L/t49c.data
/usr/libexec/detour/lists-update --restore
[ "$(wc -l < $L/t49c.data)" = 45000 ] && grep -q "/ad000123.big-t49.example/" $F && ok "restored from it, blocked again" || bad "restore: $(wc -l < $L/t49c.data 2>&1)"

echo "== memory: a list that does not fit is refused, the old data stays"
uci set detour.main.lists_mem_max=1; uci commit detour
awk 'BEGIN { for (i = 0; i < 60000; i++) printf "ad%06d.big-t49.example\n", i }' > /tmp/t49c.txt
/usr/libexec/detour/lists-update t49c
jsonfilter -i $L/t49c.status -e '@.message' | grep -q "not enough memory" && [ "$(wc -l < $L/t49c.data)" = 45000 ] && ok "refused: $(jsonfilter -i $L/t49c.status -e '@.message' | cut -c1-90)" || bad "memory: $(cat $L/t49c.status)"
uci -q delete detour.main.lists_mem_max; uci commit detour

echo "== the DNS log: names blocked as ads marked"
MAC=52:54:00:0c:00:01
ubus call detour dns_watch "{\"mac\":\"$MAC\",\"seconds\":30}" >/dev/null; sleep 2
cl "nslookup example.com 192.168.1.1; nslookup www.example.com 192.168.1.1" >/dev/null; sleep 3
DL=$(ubus call detour dns_log "{\"mac\":\"$MAC\"}")
[ "$(echo "$DL" | jsonfilter -e '@.queries[@.name="example.com"].ads')" = true ] && ok "example.com: marked as an ad" || bad "no mark: $(echo "$DL" | head -c 400)"
[ -z "$(echo "$DL" | jsonfilter -e '@.queries[@.name="www.example.com"].ads')" ] && ok "the allowed www.example.com: not marked" || bad "www.example.com marked"
[ -n "$(echo "$DL" | jsonfilter -e '@.ads.policy')" ] && ok "the log names the ads policy (for Allow)" || bad "no ads policy in the log"
ubus call detour dns_watch_stop >/dev/null

echo "== a pause: the lists off for a while, back on resume and when it runs out"
R=$(ubus call detour ads_pause '{"minutes":7}'); echo "$R" | grep -q error && ok "7 minutes refused" || bad "7 min: $R"
ubus call detour ads_pause '{"minutes":5}' >/dev/null; lu_wait; sleep 1
[ -z "$(ls /tmp/dnsmasq*.d/detour-block-* 2>/dev/null)" ] && ok "paused: the block file is gone" || bad "block file left in the pause"
[ "$(resolves example.com)" = yes ] && ok "paused: example.com resolves" || bad "paused: example.com blocked"
pu=$(S | jsonfilter -e '@.paused_until'); [ "$pu" -gt $(( $(date +%s) + 250 )) ] && ok "ads_state: paused until +5 min" || bad "paused_until: $pu"
[ -z "$(ubus call detour dns_log "{\"mac\":\"$MAC\"}" | jsonfilter -e '@.queries[@.ads=true].name')" ] && ok "paused: nothing marked in the log" || bad "marked in a pause"
ubus call detour ads_pause '{"minutes":0}' >/dev/null; lu_wait; sleep 1
[ -n "$(ls /tmp/dnsmasq*.d/detour-block-* 2>/dev/null)" ] && [ "$(blocked example.com)" = yes ] && ok "resumed: blocked again" || bad "not blocked after resume"
[ "$(S | jsonfilter -e '@.paused_until')" = 0 ] && ok "resumed: no pause in the state" || bad "pause left"
ubus call detour ads_pause '{"minutes":5}' >/dev/null; lu_wait
echo $(( $(date +%s) - 10 )) > /tmp/detour/lists/.ads_pause
/etc/init.d/detour restart; sleep 3; lu_wait; sleep 1
[ ! -e /tmp/detour/lists/.ads_pause ] && [ -n "$(ls /tmp/dnsmasq*.d/detour-block-* 2>/dev/null)" ] && ok "a pause that ran out: over after a restart, blocked again" || bad "expired pause: $(ls /tmp/detour/lists/.ads_pause /tmp/dnsmasq*.d/detour-block-* 2>&1)"

echo "== switched off: nothing blocked, nothing counted"
uci set detour.t49ads.enabled=0; uci commit detour; ubus call detour reload >/dev/null; lu_wait
[ -z "$(ls /tmp/dnsmasq*.d/detour-block-* 2>/dev/null)" ] && ok "the block file is gone" || bad "block file left"
sleep 2
[ "$(resolves example.com)" = yes ] && ok "example.com resolves" || bad "example.com still blocked"
[ "$(S | jsonfilter -e '@.counting')" = false ] && ok "not counting" || bad "still counting"

cleanup
[ -z "$(ls /tmp/dnsmasq*.d/detour-block-* 2>/dev/null)" ] && [ ! -e /etc/detour/lists/t49c.snap.gz ] && ok "cleaned up" || bad "left behind"
[ "$(ubus call detour ads_brief | jsonfilter -e '@.policy')" = false ] && ok "ads_brief: no policy" || bad "ads_brief without a policy"
[ $FAIL = 0 ] && echo "RESULT: PASS" || echo "RESULT: FAIL"

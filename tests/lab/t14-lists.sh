#!/bin/sh
# A-14: big lists. Sources are served by the PC (tests/stub/lists). CIDR list -> lst4_p1_<len> and traffic
# via the policy's exit; mixed-format domain list -> dnsmasq -> dom4_p1; a list of a "Directly" policy; a failing or
# too short source keeps the previous data; boot restore from the flash snapshot; 30k CIDR timing.
CL=192.168.1.145
cl() { ssh -y -i /root/.ssh/id_dropbear root@$CL "$@" 2>/dev/null; }
. /tmp/lab-lib.sh
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
B=http://10.0.2.2:8765/tests/stub/lists
# a list's state is written before its run ends (the sets, dnsmasq's restart, the flows reset): read once the run is over
st() { pgrep -f libexec/detour/lists-update >/dev/null && return; jsonfilter -i /tmp/detour/lists/$1.status -e "@.$2" 2>/dev/null; }
# the lists of earlier tests may still be loading: one run at a time, so ours would wait
# behind them longer than the checks below allow - this test is about our lists, not that queue
i=0; while pgrep -f /usr/libexec/detour/lists-update >/dev/null && [ $i -lt 300 ]; do sleep 2; i=$((i+2)); done
inset() { nft get element inet detour $1 "{ $2 }" >/dev/null 2>&1 && echo yes || echo no; }
txb() { cat /sys/class/net/$1/statistics/tx_bytes 2>/dev/null || echo 0; }
cleanup() { for s in tl_cidr tl_dom tl_dir tl_short tl_big tl_geo tl_v2 tl_long tdirect tl_shr tl_gh; do uci -q delete detour.$s; done; uci commit detour; rm -f /etc/detour/lists/big.txt /tmp/t14shr*.txt; }
cleanup
# a "Directly" policy (action direct) with a free id: its list goes to lst4_p<id>
DID=1; while uci show detour | grep -q "\.id='$DID'$"; do DID=$((DID + 1)); done
uci -q batch <<U
set detour.tl_cidr=list
set detour.tl_cidr.policy=vpn
add_list detour.tl_cidr.url=$B/cidr.txt
set detour.tl_dom=list
set detour.tl_dom.policy=vpn
add_list detour.tl_dom.url=$B/domains.txt
set detour.tl_dir=list
set detour.tdirect=policy
set detour.tdirect.id=$DID
set detour.tdirect.action=direct
set detour.tl_dir.policy=tdirect
add_list detour.tl_dir.url=$B/direct.txt
commit detour
U
reload_config
waitfor true "st tl_cidr ok" 30 && waitfor true "st tl_dom ok" 30 && ok "lists downloaded on config change (daemon --missing)" || bad "status: $(cat /tmp/detour/lists/*.status)"
[ "$(st tl_cidr kind)" = cidr ] && [ "$(st tl_dom kind)" = domain ] && ok "kinds detected (cidr / domain)" || bad "kinds $(st tl_cidr kind)/$(st tl_dom kind)"
[ "$(st tl_cidr count)" = 22 ] && ok "cidr normalised: 22 entries (junk, 127/8 and bad octets dropped)" || bad "cidr count $(st tl_cidr count): $(cat /tmp/detour/lists/tl_cidr.data | tr '\n' ' ')"
D=/tmp/detour/lists/tl_dom.data
for d in ifconfig.io icanhazip.com example.com wikipedia.org a.example.net b.example.net plain-domain.org wild.example.org host9.example.info; do
	grep -qx "$d" $D || bad "domain $d missing"
done
grep -qxE 'localhost|bad_dom' $D && bad "junk domains kept" || ok "domains from hosts/adblock/dnsmasq/plain/wildcard, junk dropped ($(wc -l < $D))"
waitfor yes "inlist 1 198.51.100.7" 30 && [ "$(inlist 1 8.8.8.8)" = yes ] && ok "lst4_p1 filled" || bad "lst4_p1"
waitfor yes "inlist $DID 203.0.113.9" 30 && ok "lst4_p$DID (the direct policy) filled" || bad "lst4_p$DID"
nft list chain inet detour classify | grep -A1 "jump l4_p$DID" | grep -q "return comment .*directly" && ok "its addresses leave classify unmarked" || bad "classify: $(nft list chain inet detour classify | grep -A1 "l4_p$DID")"
waitfor 0 "grep -q '/ifconfig.io/' /tmp/dnsmasq.*.d/detour-list-all-policies.conf 2>/dev/null; echo \$?" 30 && ok "the domain list in the dnsmasq file of the policies" || bad "no dnsmasq file"
waitfor ok "cl 'nslookup example.org 192.168.1.1' | grep -q '^Address: [0-9]' && echo ok" 30 || true
echo "== traffic"
conntrack -D -d 8.8.8.8 >/dev/null 2>&1
# the client's own packets to 8.8.8.8 leaving through wgx1 (a tx_bytes count also grew with the router's probes)
xwatch wgx1 8.8.8.8; xwatch eth1 8.8.8.8
t0=$(xcnt wgx1 8.8.8.8); w0=$(xcnt eth1 8.8.8.8); r=$(cl "curl -s -m 8 -o /dev/null -w '%{http_code}' https://8.8.8.8/"); t1=$(xcnt wgx1 8.8.8.8)
[ "$r" != 000 ] && [ -n "$r" ] && [ $((t1 - t0)) -gt 0 ] && [ "$(xcnt eth1 8.8.8.8)" = "$w0" ] && ok "8.8.8.8 (from the list) via the vpn policy's exit, nothing via the WAN" || bad "via list: http=$r wgx1+$((t1 - t0)) wan+$(( $(xcnt eth1 8.8.8.8) - w0 ))"
for i in 1 2 3 4 5; do A=$(cl "nslookup ifconfig.io 192.168.1.1" | awk '/^Address: [0-9.]+$/{print $2}' | head -n1); [ -n "$A" ] && break; sleep 2; done
[ -n "$A" ] && [ "$(inset dom4_p1 $A)" = yes ] && ok "ifconfig.io ($A) in dom4_p1 via the list" || { bad "dom4_p1 for ifconfig.io ($A)"; cl "nslookup ifconfig.io 192.168.1.1" | tail -5; nft list set inet detour dom4_p1 | head -5; grep -h ifconfig.io /tmp/dnsmasq.*.d/detour-list-all-policies.conf | head -2 | cut -c1-120; }
Q=$(cl "nslookup -type=AAAA ifconfig.io 192.168.1.1")
# the answer is the discard prefix (an empty answer - ssh or DNS failing - is not "suppressed")
echo "$Q" | grep -q 'Address: 100::$' && [ "$(echo "$Q" | grep 'Address: [0-9a-f]*:' | grep -vcE 'Address: (::|100::)$')" = 0 ] && ok "AAAA suppressed for list domains" || bad "AAAA: $(echo "$Q" | tail -3)"
echo "== a failing source keeps the previous data"
uci set detour.tl_cidr.url=$B/missing.txt; uci commit detour
detour lists-update tl_cidr
[ "$(st tl_cidr ok)" = false ] && [ "$(inlist 1 8.8.8.8)" = yes ] && ok "404: status error, set unchanged ($(st tl_cidr message))" || bad "after 404: ok=$(st tl_cidr ok) 8.8.8.8=$(inlist 1 8.8.8.8)"
uci set detour.tl_cidr.url=$B/short.txt; uci commit detour
detour lists-update tl_cidr
[ "$(st tl_cidr ok)" = false ] && [ "$(inlist 1 8.8.8.8)" = yes ] && [ "$(inlist 1 8.8.4.4)" = no ] && ok "2 lines < min 10: rejected, previous data kept" || bad "short: $(st tl_cidr message)"
uci set detour.tl_cidr.url=$B/cidr.txt; uci commit detour; detour lists-update tl_cidr

echo "== a source that suddenly gives a fraction of what it gave: kept twice, taken the third time"
shr() { awk -v n=$1 'BEGIN { for (i = 1; i <= n; i++) printf "198.18.%d.%d\n", int(i / 250), i % 250 + 1 }' > $2; }
shr 200 /tmp/t14shr.txt
uci set detour.tl_shr=list; uci set detour.tl_shr.policy=vpn; uci set detour.tl_shr.kind=cidr; uci set detour.tl_shr.file=/tmp/t14shr.txt; uci commit detour
detour lists-update tl_shr; [ "$(st tl_shr count)" = 200 ] || bad "precondition: $(st tl_shr message)"
shr 20 /tmp/t14shr.txt
detour lists-update tl_shr
[ "$(st tl_shr ok)" = false ] && [ "$(st tl_shr count)" = 200 ] && st tl_shr message | grep -q 'shrank from 200 to 20 entries (1 of 3)' && ok "200 -> 20: refused, previous kept ($(st tl_shr message))" || bad "first shrink: $(st tl_shr ok) $(st tl_shr count) $(st tl_shr message)"
detour lists-update tl_shr; st tl_shr message | grep -q '(2 of 3)' && ok "again: refused (2 of 3)" || bad "second: $(st tl_shr message)"
detour lists-update tl_shr; [ "$(st tl_shr ok)" = true ] && [ "$(st tl_shr count)" = 20 ] && ok "the third time: taken (the source really got smaller)" || bad "third: $(st tl_shr ok) $(st tl_shr count) $(st tl_shr message)"
shr 300 /tmp/t14shr.txt; detour lists-update tl_shr
shr 10 /tmp/t14shr2.txt; uci set detour.tl_shr.file=/tmp/t14shr2.txt; uci commit detour; detour lists-update tl_shr
[ "$(st tl_shr ok)" = true ] && [ "$(st tl_shr count)" = 10 ] && ok "its source changed: taken at once" || bad "changed source: $(st tl_shr ok) $(st tl_shr count) $(st tl_shr message)"
uci -q delete detour.tl_shr; uci commit detour

echo "== a GitHub file whose host is cut: the same file from another host"
for d in /tmp/dnsmasq.*.d; do echo 'address=/raw.githubusercontent.com/0.0.0.0' > $d/t14-cut.conf; done; /usr/libexec/detour/dnsmasq-restart; sleep 2
uci set detour.tl_gh=list; uci set detour.tl_gh.policy=vpn; uci add_list detour.tl_gh.url=https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/telegram; uci commit detour
t=$(date +%s); detour lists-update tl_gh; d=$(( $(date +%s) - t ))
[ "$(st tl_gh ok)" = true ] && [ "$(st tl_gh via)" = cdn.jsdelivr.net ] && ok "raw.githubusercontent.com cut: taken from $(st tl_gh via) in $d s, $(st tl_gh count) entries" || bad "fallback: ok=$(st tl_gh ok) via=$(st tl_gh via) $(st tl_gh message)"
rm -f /tmp/dnsmasq.*.d/t14-cut.conf; /usr/libexec/detour/dnsmasq-restart
detour lists-update tl_gh; [ "$(st tl_gh ok)" = true ] && [ -z "$(st tl_gh via)" ] && ok "host back: from it again" || bad "after: via=$(st tl_gh via) $(st tl_gh message)"
uci -q delete detour.tl_gh; uci commit detour

echo "== boot: restored from the flash snapshot without downloads"
[ -s /etc/detour/lists/tl_cidr.snap ] && ok "snapshot on flash" || bad "no snapshot"
/etc/init.d/detour stop; rm -rf /tmp/detour/lists; nft delete table inet detour
/usr/sbin/detour fw-start
[ "$(inlist 1 8.8.8.8)" = yes ] && [ "$(inlist $DID 203.0.113.9)" = yes ] && ok "sets back from snapshots" || bad "restore"
grep -q 'restored from snapshot' /tmp/detour/lists/tl_cidr.status && ok "status: restored from snapshot" || bad "status: $(cat /tmp/detour/lists/tl_cidr.status)"
/etc/init.d/detour start; sleep 4
echo "== v2fly/geosite text (runetfreedom, as stock): domain:/full: kept, keyword/regexp/include skipped"
uci set detour.tl_geo=list; uci set detour.tl_geo.policy=px; uci add_list detour.tl_geo.url=$B/geosite.txt; uci commit detour
detour lists-update tl_geo >/dev/null 2>&1
[ "$(st tl_geo count)" = 10 ] && ok "10 domains from geosite text" || bad "geosite: $(cat /tmp/detour/lists/tl_geo.status) $(tr '\n' ' ' < /tmp/detour/lists/tl_geo.data)"
grep -qx 'www.geo-two.example' /tmp/detour/lists/tl_geo.data && grep -qx 'geo-three.example' /tmp/detour/lists/tl_geo.data && grep -qx 'geo-four.example' /tmp/detour/lists/tl_geo.data && ok "prefixes and attributes stripped" || bad "geosite data: $(tr '\n' ' ' < /tmp/detour/lists/tl_geo.data)"
echo "== v2fly:<category> with include: (stock fetch_v2fly); base URL pointed at the PC for the lab"
uci set detour.main.v2fly_base=$B/v2fly; uci set detour.tl_v2=list; uci set detour.tl_v2.policy=px; uci add_list detour.tl_v2.url=v2fly:cat-a; uci commit detour
detour lists-update tl_v2 >/dev/null 2>&1
grep -qx 'a1.example' /tmp/detour/lists/tl_v2.data && grep -qx 'b1.example' /tmp/detour/lists/tl_v2.data && grep -qx 'c1.example' /tmp/detour/lists/tl_v2.data && ok "category + include (two levels) fetched ($(st tl_v2 count) domains)" || bad "v2fly: $(cat /tmp/detour/lists/tl_v2.status) $(tr '\n' ' ' < /tmp/detour/lists/tl_v2.data 2>/dev/null)"
grep -q 'regex\|keyword' /tmp/detour/lists/tl_v2.data && bad "regexp/keyword leaked" || ok "regexp/keyword lines skipped"
uci delete detour.main.v2fly_base; uci commit detour
echo "== 30000 CIDR (local file)"
awk 'BEGIN { for (a = 11; a < 70; a++) for (b = 0; b < 255; b++) for (c = 0; c < 2; c++) { if (n++ >= 30000) exit; print a "." b "." c*128 ".0/25" } }' > /etc/detour/lists/big.txt
uci set detour.tl_big=list; uci set detour.tl_big.policy=px; uci set detour.tl_big.file=/etc/detour/lists/big.txt; uci commit detour
t=$(date +%s); detour lists-update tl_big; t=$(( $(date +%s) - t ))
[ "$(st tl_big count)" = 30000 ] && ok "30000 entries loaded in ${t} s (TCG emulation)" || bad "big: $(cat /tmp/detour/lists/tl_big.status)"
echo "  memory: $(free | awk '/Mem:/{print $3}') KiB used"
echo "== removing lists cleans up"
# the names of the removed lists, not a full run: that one also fetches the v2fly catalogue from the internet (up to a
# minute); the sets and dnsmasq files are rebuilt from every list either way
cleanup; reload_config; sleep 3; detour lists-update tl_cidr tl_dom tl_dir tl_short tl_big tl_geo tl_v2 tl_long
[ ! -e /etc/detour/lists/tl_cidr.snap ] && ! ls /tmp/dnsmasq.*.d/detour-list-*.conf >/dev/null 2>&1 && ok "snapshots and dnsmasq files removed" || bad "leftovers"
[ "$(inlist 1 8.8.8.8)" = no ] && ok "lst4_p1 emptied" || bad "lst4_p1 still filled"
echo "== long names: dnsmasq lines stay under 1024 bytes (dnsmasq 2.92 refuses longer ones, 2.93 reads them), dnsmasq keeps running"
uci -q batch <<U
set detour.tl_long=list
set detour.tl_long.policy=vpn
add_list detour.tl_long.url=$B/long.txt
commit detour
U
reload_config
waitfor true "st tl_long ok" 60 && ok "long-name list downloaded ($(st tl_long count) names)" || bad "tl_long: $(cat /tmp/detour/lists/tl_long.status 2>/dev/null)"
LF=$(ls /tmp/dnsmasq*.d/detour-list-all-policies.conf 2>/dev/null | head -1)
M=$(awk '{ if (length($0) > m) m = length($0) } END { print m + 0 }' $LF 2>/dev/null)
[ -n "$LF" ] && [ "$M" -gt 0 ] && [ "$M" -lt 1000 ] && ok "longest line $M characters" || bad "longest line: $M ($LF)"
sleep 3; pidof dnsmasq >/dev/null && ok "dnsmasq running with it" || bad "dnsmasq is down"
N=$(grep '^nftset=' $LF | tr '/' '\n' | grep -c '^very-long-name')
[ "$N" = 120 ] && [ "$(grep -c '^nftset=' $LF)" -gt 3 ] && ok "split over $(grep -c '^nftset=' $LF) nftset lines, all 120 names in them" || bad "names in nftset lines: $N"
nslookup very-long-name-number-119-for-the-line-limit.example-domain-0.org 127.0.0.1 >/dev/null 2>&1; true
uci -q delete detour.tl_long; uci commit detour

echo "== a file of ours dnsmasq refuses: set aside, dnsmasq starts without it (the network keeps its DNS)"
BD=$(ls -d /tmp/dnsmasq*.d | head -1)
echo 'detour-test-not-an-option' > $BD/detour-list-tl_broken.conf   # refused by any dnsmasq
/usr/libexec/detour/dnsmasq-restart
pidof dnsmasq >/dev/null && ok "dnsmasq running after a restart with a refused file" || bad "dnsmasq down"
[ ! -e $BD/detour-list-tl_broken.conf ] && [ -e /tmp/detour/dnsmasq-off/detour-list-tl_broken.conf ] && ok "the refused file set aside" || bad "refused file: $(ls $BD /tmp/detour/dnsmasq-off 2>&1 | tr '\n' ' ')"
logread | grep -q "dnsmasq refuses $BD/detour-list-tl_broken.conf" && ok "the log says which" || bad "no log line"
nslookup example.com 127.0.0.1 >/dev/null 2>&1 && ok "names resolve" || bad "no DNS"
rm -rf /tmp/detour/dnsmasq-off
/usr/libexec/detour/dnsmasq-restart; echo "rc=$?" | grep -q 'rc=0' && ok "a clean restart: exit 0" || bad "a clean restart did not exit 0"
echo 'detour-test-not-an-option' > $BD/detour-list-tl_broken.conf
/usr/libexec/detour/dnsmasq-restart; RC=$?
[ "$RC" = 2 ] && ok "a refused file: exit 2 (lists-update tells its lists failed)" || bad "dnsmasq-restart exit $RC, want 2"
rm -rf /tmp/detour/dnsmasq-off

echo "== the update says a list failed when dnsmasq did not take its file - only that list's"
printf 'aa-t14.example\nbb-t14.example\n' > /tmp/t14ok.txt
uci -q batch <<U
set detour.tl_dom=list
set detour.tl_dom.policy=vpn
set detour.tl_dom.kind=domain
set detour.tl_dom.file=/tmp/t14ok.txt
set detour.tl_dom.min_lines=1
commit detour
U
echo 'detour-test-not-an-option' > $BD/detour-bogus-t14.conf   # another file of ours is the one refused
/usr/libexec/detour/lists-update tl_dom >/dev/null 2>&1; RC=$?
[ "$RC" = 1 ] && ok "lists-update exit 1: dnsmasq refused a file" || bad "lists-update exit $RC, want 1"
[ "$(jsonfilter -i /tmp/detour/lists/tl_dom.status -e @.ok)" = true ] && ok "the list whose file was taken: ok" || bad "tl_dom: $(cat /tmp/detour/lists/tl_dom.status)"
pidof dnsmasq >/dev/null && ok "dnsmasq running" || bad "dnsmasq down"
rm -rf /tmp/detour/dnsmasq-off /tmp/t14ok.txt; cleanup; /usr/libexec/detour/lists-update >/dev/null 2>&1

echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

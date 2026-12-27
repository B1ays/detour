#!/bin/sh
# A-62: a name in the lists (or the own domains) of several policies - one dnsmasq entry with the sets of every
# policy that covers it (detour-list-all-policies.conf), so classify, not dnsmasq's choice of one entry, decides.
# Before: a file per list; dnsmasq took the entry with the longest suffix (a tie: the one read first) and put the
# address into that policy's sets only - "api.openai.com" in a later policy's list beat "openai.com" in the first's.
# Local list files, real names (the router's DNS must answer).
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
i=0; while pgrep -f /usr/libexec/detour/lists-update >/dev/null && [ $i -lt 300 ]; do sleep 2; i=$((i+2)); done
inset() { nft get element inet detour $1 "{ $2 }" >/dev/null 2>&1 && echo y || echo n; }
addr() { nslookup $1 127.0.0.1 2>/dev/null | awk '/^Address: [0-9.]+$/ { print $2; exit }'; }
# dnsmasq takes seconds to restart for the new files, and the old one may still answer meanwhile
addrw() { j=0; while a=$(addr $1); [ -z "$a" ] && [ $j -lt 20 ]; do j=$((j+1)); sleep 1; done; echo "$a"; }
P1=$(uci -q get detour.vpn.id); P2=$(uci -q get detour.px.id)
cleanup() { uci -q delete detour.t62_a; uci -q delete detour.t62_b; uci -q del_list detour.px.domain=t62-own.example; uci reorder detour.px=99; uci commit detour; rm -f /tmp/t62a.txt /tmp/t62b.txt; }
cleanup
printf 'openai.com\nchatgpt.com\n' > /tmp/t62a.txt
printf 'api.openai.com\nchatgpt.com\nifconfig.me\nexample.org\nwww.example.org\n' > /tmp/t62b.txt
uci -q batch <<U
set detour.t62_a=list
set detour.t62_a.policy=vpn
set detour.t62_a.kind=domain
set detour.t62_a.file=/tmp/t62a.txt
set detour.t62_a.min_lines=1
set detour.t62_b=list
set detour.t62_b.policy=px
set detour.t62_b.kind=domain
set detour.t62_b.file=/tmp/t62b.txt
set detour.t62_b.min_lines=1
commit detour
U
reload_config; sleep 2
/usr/libexec/detour/lists-update t62_a t62_b >/dev/null 2>&1; echo "  lists-update rc=$?"
F=$(ls /tmp/dnsmasq*.d/detour-list-all-policies.conf 2>/dev/null | head -1)
[ -n "$F" ] && ! ls /tmp/dnsmasq*.d/detour-list-t62_* >/dev/null 2>&1 && ok "one file for the policies' lists" || bad "files: $(ls /tmp/dnsmasq*.d/detour-list-*)"
grep -q "^nftset=/.*chatgpt.com.*/4#inet#detour#dom4_p$P1,6#inet#detour#dom6_p$P1,4#inet#detour#dom4_p$P2,6#inet#detour#dom6_p$P2$" $F && ok "chatgpt.com (both lists): the sets of both" || bad "chatgpt.com: $(grep chatgpt.com $F | cut -c1-200)"
grep -q "^nftset=/.*api.openai.com.*/4#inet#detour#dom4_p$P1,6#inet#detour#dom6_p$P1,4#inet#detour#dom4_p$P2,6#inet#detour#dom6_p$P2$" $F && ok "api.openai.com (px) under openai.com (vpn): the sets of both" || bad "api.openai.com: $(grep api.openai.com $F | cut -c1-200)"
grep -q '[/=]www.example.org/' $F && bad "www.example.org kept" || ok "www.example.org left out (example.org covers it)"
grep -h '^nftset=.*ifconfig.me' /tmp/dnsmasq*.d/detour.conf >/dev/null && bad "own domain ifconfig.me still in detour.conf" || ok "the own domain (ifconfig.me) only in the policies' file"
grep -q "ifconfig.me.*dom4_p$P1.*dom4_p$P2" $F && ok "ifconfig.me: own (vpn) + list (px) in one entry" || bad "ifconfig.me: $(grep ifconfig.me $F | cut -c1-200)"
M=$(awk '{ if (length($0) > m) m = length($0) } END { print m + 0 }' $F); [ "$M" -lt 1000 ] && ok "lines under 1000 bytes ($M)" || bad "line of $M"
nft flush set inet detour dom4_p$P1; nft flush set inet detour dom4_p$P2
for n in api.openai.com chatgpt.com ifconfig.me; do
	a=$(addr $n); [ -n "$a" ] || { bad "$n: no answer"; continue; }
	[ "$(inset dom4_p$P1 $a)$(inset dom4_p$P2 $a)" = yy ] && ok "$n ($a) in dom4_p$P1 and dom4_p$P2" || bad "$n ($a): p$P1=$(inset dom4_p$P1 $a) p$P2=$(inset dom4_p$P2 $a)"
done
# example.org sits on shared CDN addresses now (example.com and others have the same): another name may have put the
# address into vpn's set too - that vpn's file has no www.example.org is checked above, here px's set must have it
a=$(addr www.example.org); SHARED=$(inset dom4_p$P1 $a)
[ -n "$a" ] && [ "$(inset dom4_p$P2 $a)" = y ] && ok "www.example.org: in px's set$([ $SHARED = y ] && echo " (its address is in vpn's too, by another name)")" || bad "www.example.org ($a): p$P1=$SHARED p$P2=$(inset dom4_p$P2 $a)"
echo "== the site check: by the rules and by the sets now"
R=$(ubus -t 60 call detour site_explain '{"target":"api.openai.com"}')
[ "$(echo "$R" | jsonfilter -e @.goes.policy)" = vpn ] && [ "$(echo "$R" | jsonfilter -e @.now.goes.policy)" = vpn ] && [ -z "$(echo "$R" | jsonfilter -e @.mismatch.reason)" ] \
	&& ok "api.openai.com: vpn both ways, no mismatch" || bad "api.openai.com: $(echo "$R" | tr -d '\n\t' | head -c 600)"
# an address of www.example.org (px's list) asked as an address: no rule has it, px's domain set does
a=$(addr www.example.org)
R=$(ubus -t 60 call detour site_explain "{\"target\":\"$a\"}")
if [ "$(inset dom4_p$P1 $a)" = y ]; then
	ok "skip: $a is in vpn's set too (a shared CDN address) - not the case this step is about"
elif [ "$(echo "$R" | jsonfilter -e @.goes.to)" = direct ] && [ "$(echo "$R" | jsonfilter -e @.now.goes.policy)" = px ] && [ "$(echo "$R" | jsonfilter -e @.mismatch.reason)" = shared ]; then
	ok "$a: directly by the rules, px by its domain set - a shared address"
else bad "$a: $(echo "$R" | tr -d '\n\t' | head -c 600)"; fi
echo "== an own domain added while the lists hold them: in their file after the run, looked up then"
uci add_list detour.px.domain=t62-own.example; uci commit detour; reload_config
i=0; until grep -q t62-own.example $F 2>/dev/null || [ $i -gt 90 ]; do i=$((i+1)); sleep 1; done
grep -q t62-own.example $F && ok "in the policies' file after ${i}s" || bad "not in the policies' file"
grep -h '^nftset=.*t62-own' /tmp/dnsmasq*.d/detour.conf >/dev/null && bad "also in detour.conf" || ok "not in detour.conf"
echo "== no domain list: the own domains back in detour.conf"
cleanup; reload_config
i=0; until [ ! -e /tmp/detour/lists/.dns_own ] || [ $i -gt 90 ]; do i=$((i+1)); sleep 1; done
i=0; while pgrep -f /usr/libexec/detour/lists-update >/dev/null && [ $i -lt 90 ]; do sleep 1; i=$((i+1)); done
grep -q '^nftset=/.*ifconfig.me' /tmp/dnsmasq*.d/detour.conf && ! ls /tmp/dnsmasq*.d/detour-list-all-policies.conf >/dev/null 2>&1 && ok "own domains in detour.conf, the policies' file gone" || bad "after: $(ls /tmp/dnsmasq*.d/)"
echo "== own domains only: example.com (vpn) above www.example.com (px)"
uci add_list detour.vpn.domain=example.com; uci add_list detour.px.domain=www.example.com; uci commit detour; reload_config
i=0; until grep -q '^nftset=/.*www.example.com' /tmp/dnsmasq*.d/detour.conf 2>/dev/null || [ $i -gt 60 ]; do i=$((i+1)); sleep 1; done
grep -h '^nftset=/.*www.example.com' /tmp/dnsmasq*.d/detour.conf | grep -q "dom4_p$P1,6#inet#detour#dom6_p$P1,4#inet#detour#dom4_p$P2" && ok "www.example.com: the sets of vpn and px" || bad "www.example.com: $(grep -h www.example.com /tmp/dnsmasq*.d/detour.conf | cut -c1-200)"
i=0; until [ -n "$(addr example.net)" ] || [ $i -gt 30 ]; do i=$((i+1)); sleep 1; done
nft flush set inet detour dom4_p$P1; nft flush set inet detour dom4_p$P2
a=$(addrw www.example.com); [ -n "$a" ] && [ "$(inset dom4_p$P1 $a)$(inset dom4_p$P2 $a)" = yy ] && ok "www.example.com ($a) in dom4_p$P1 and dom4_p$P2" || bad "www.example.com ($a): p$P1=$(inset dom4_p$P1 $a) p$P2=$(inset dom4_p$P2 $a)"
R=$(ubus -t 60 call detour site_explain '{"target":"www.example.com"}')
[ "$(echo "$R" | jsonfilter -e @.now.goes.policy)" = vpn ] && [ -z "$(echo "$R" | jsonfilter -e @.mismatch.reason)" ] && ok "www.example.com: vpn now, no mismatch" || bad "www.example.com: $(echo "$R" | tr -d '\n\t' | head -c 600)"
echo "== a name without an address goes nowhere, and says why (not \"directly, not in the set\")"
uci add_list detour.vpn.domain=invalid; uci add_list detour.vpn.domain=t62-err.example; uci commit detour; reload_config
i=0; until grep -q '^nftset=/.*t62-err' /tmp/dnsmasq*.d/detour.conf 2>/dev/null || [ $i -gt 60 ]; do i=$((i+1)); sleep 1; done
i=0; until [ -n "$(addr example.net)" ] || [ $i -gt 30 ]; do i=$((i+1)); sleep 1; done
R=$(ubus -t 60 call detour site_explain '{"target":"t62-none.invalid"}')
[ "$(echo "$R" | jsonfilter -e @.now.goes.to)" = no_address ] && echo "$R" | grep -qE '"dns": *"(nxdomain|empty)"' && [ "$(echo "$R" | jsonfilter -e @.goes.policy)" = vpn ] && [ -z "$(echo "$R" | jsonfilter -e @.mismatch.reason)" ] \
	&& ok "no such name: nowhere, vpn by the rules" || bad "t62-none.invalid: $(echo "$R" | tr -d '\n\t' | head -c 600)"
R=$(ubus -t 60 call detour site_explain '{"target":"t62-none.nosuchtld"}')
[ "$(echo "$R" | jsonfilter -e @.now.goes.to)" = no_address ] && [ "$(echo "$R" | jsonfilter -e @.dns)" = nxdomain ] && [ "$(echo "$R" | jsonfilter -e @.goes.to)" = direct ] \
	&& ok "no such name, under no policy: said so" || bad "t62-none.nosuchtld: $(echo "$R" | tr -d '\n\t' | head -c 600)"
# a server that refuses everything: a dnsmasq of its own without upstreams
CD=$(ls -d /tmp/dnsmasq*.d | head -1)
dnsmasq -C /dev/null -p 5397 -a 127.0.0.1 --bind-interfaces -R -h -x /tmp/t62-dns.pid
echo 'server=/t62-err.example/127.0.0.1#5397' > $CD/t62.conf; /etc/init.d/dnsmasq restart >/dev/null 2>&1
i=0; until [ -n "$(addr example.net)" ] || [ $i -gt 30 ]; do i=$((i+1)); sleep 1; done
R=$(ubus -t 60 call detour site_explain '{"target":"t62-err.example"}')
[ "$(echo "$R" | jsonfilter -e @.now.goes.to)" = no_address ] && [ "$(echo "$R" | jsonfilter -e @.dns)" = error ] && [ -z "$(echo "$R" | jsonfilter -e @.mismatch.reason)" ] \
	&& ok "the DNS server's error: nowhere, said so" || bad "t62-err.example: $(echo "$R" | tr -d '\n\t' | head -c 600)"
kill $(cat /tmp/t62-dns.pid) 2>/dev/null; rm -f /tmp/t62-dns.pid $CD/t62.conf; /etc/init.d/dnsmasq restart >/dev/null 2>&1
uci -q del_list detour.vpn.domain=invalid; uci -q del_list detour.vpn.domain=t62-err.example
uci -q del_list detour.vpn.domain=example.com; uci -q del_list detour.px.domain=www.example.com; uci commit detour; reload_config
pidof dnsmasq >/dev/null && ok "dnsmasq running" || bad "dnsmasq down"
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

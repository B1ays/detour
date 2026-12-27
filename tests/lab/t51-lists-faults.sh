#!/bin/sh
# Lists under faults (UP-05): nft refusing a policy's sets, the flash read-only, dnsmasq slow to restart. The status
# says what is in force, the flash snapshot keeps only data that loaded, the exit code tells the caller.
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
lu_wait() { sleep 1; i=0; while pgrep -f libexec/detour/lists-update >/dev/null && [ $i -lt 180 ]; do sleep 1; i=$((i+1)); done; }
R=/tmp/detour/lists; S=/etc/detour/lists; T='inet detour'
P=$(uci -q get detour.vpn.id)
st() { jsonfilter -i $R/$1.status -e "@.$2" 2>/dev/null; }
inset() { nft list table $T 2>/dev/null | grep -A3 "set lst4_p${P}_32 " | grep -q "$1" && echo yes || echo no; }
cleanup() {
	umount /etc/detour/lists 2>/dev/null; umount /etc/init.d/dnsmasq 2>/dev/null
	for s in t51c t51d; do uci -q delete detour.$s; done; uci commit detour
	rm -rf /tmp/t51 /tmp/t51c.txt /tmp/t51d.txt
	ubus call detour reload >/dev/null; lu_wait
}
cleanup
[ -n "$P" ] || { bad "no policy vpn in the lab"; echo "RESULT: FAIL"; exit 1; }
mkdir -p /tmp/t51/bin
echo 198.51.100.41 > /tmp/t51c.txt; echo t51-one.example > /tmp/t51d.txt
uci -q batch <<U
set detour.t51c=list
set detour.t51c.policy=vpn
set detour.t51c.kind=cidr
set detour.t51c.file=/tmp/t51c.txt
set detour.t51c.min_lines=1
set detour.t51d=list
set detour.t51d.policy=vpn
set detour.t51d.kind=domain
set detour.t51d.file=/tmp/t51d.txt
set detour.t51d.min_lines=1
commit detour
U
ubus call detour reload >/dev/null; lu_wait
/usr/libexec/detour/lists-update t51c t51d >/dev/null 2>&1
[ "$(st t51c ok)" = true ] && [ "$(cat $S/t51c.snap)" = 198.51.100.41 ] && [ "$(inset 198.51.100.41)" = yes ] && ok "start: in force, in the snapshot" || bad "start: $(cat $R/t51c.status)"

echo "== nft refuses the policy's address sets"
# only the transaction of this policy's IPv4 list chain is refused, the rest goes to the real nft
cat > /tmp/t51/bin/nft <<E
#!/bin/sh
for a in "\$@"; do case "\$a" in */.lst4_p$P.nft) exit 1 ;; esac; done
exec /usr/sbin/nft "\$@"
E
chmod +x /tmp/t51/bin/nft
echo 198.51.100.42 > /tmp/t51c.txt
out=$(PATH=/tmp/t51/bin:$PATH /usr/libexec/detour/lists-update t51c 2>&1); rc=$?
[ $rc = 1 ] && echo "$out" | grep -q "nft refused" && ok "exit 1, says why" || bad "rc $rc: $out"
[ "$(st t51c ok)" = false ] && st t51c message | grep -q "^nft refused the address sets" && ok "status: not in force, nft refused" || bad "status: $(cat $R/t51c.status)"
[ "$(cat $S/t51c.snap)" = 198.51.100.41 ] && ok "the flash snapshot keeps the data that loaded" || bad "snapshot: $(cat $S/t51c.snap)"
[ "$(inset 198.51.100.41)" = yes ] && [ "$(inset 198.51.100.42)" = no ] && ok "the kernel keeps the previous addresses" || bad "sets: .41 $(inset 198.51.100.41) .42 $(inset 198.51.100.42)"
[ ! -e $R/.lst4_p$P.nets ] && [ ! -e $R/.lst4_p$P.sum ] && ok "no networks file (the site check asks the sets), no checksum" || bad "nets/sum left"
out=$(/usr/libexec/detour/lists-update t51c 2>&1); rc=$?
[ $rc = 0 ] && [ "$(st t51c ok)" = true ] && [ "$(cat $S/t51c.snap)" = 198.51.100.42 ] && [ "$(inset 198.51.100.42)" = yes ] && ok "nft takes them again: in force, in the snapshot" || bad "after: rc $rc $(cat $R/t51c.status) snap $(cat $S/t51c.snap)"

echo "== the flash read-only"
mount -o bind $S $S && mount -o remount,ro,bind $S
echo 198.51.100.43 > /tmp/t51c.txt
out=$(/usr/libexec/detour/lists-update t51c 2>&1); rc=$?
[ $rc = 0 ] && [ "$(st t51c ok)" = true ] && st t51c message | grep -q "flash snapshot not written" && ok "in force, the status says the snapshot is missing" || bad "ro: rc $rc $(cat $R/t51c.status)"
[ "$(inset 198.51.100.43)" = yes ] && ok "the kernel has the new data" || bad "set: .43 $(inset 198.51.100.43)"
[ "$(cat $S/t51c.snap)" = 198.51.100.42 ] && ok "the snapshot: the previous one" || bad "snapshot: $(cat $S/t51c.snap)"
umount $S
logread | tail -30 | grep -q "list t51c: its flash snapshot could not be written" && ok "logged" || bad "no log line"

echo "== dnsmasq slow to restart (over the 2 minutes the restart is waited for)"
mkdir -p /tmp/t51/init.d; cp /etc/init.d/dnsmasq /tmp/t51/init.d/dnsmasq
cat > /tmp/t51/dnsmasq-slow <<'E'
#!/bin/sh
# past the wait (10 s here; 20 where sleep takes no fractions)
[ "$1" = restart ] && sleep 30
exec /bin/sh /etc/rc.common /tmp/t51/init.d/dnsmasq "$@"
E
chmod +x /tmp/t51/dnsmasq-slow; mount -o bind /tmp/t51/dnsmasq-slow /etc/init.d/dnsmasq
echo t51-two.example > /tmp/t51d.txt
t0=$(date +%s); out=$(DETOUR_DNSMASQ_WAIT=10 /usr/libexec/detour/lists-update t51d 2>&1); rc=$?
[ $rc = 3 ] && echo "$out" | grep -q "still restarting" && ok "exit 3 after $(( $(date +%s) - t0 )) s: still restarting" || bad "rc $rc: $out"
[ "$(st t51d ok)" = false ] && st t51d message | grep -q "^dnsmasq is still restarting" && ok "status: not in force yet" || bad "status: $(cat $R/t51d.status)"
[ "$(cat $S/t51d.snap)" = t51-two.example ] && ok "the snapshot: the new data (they are good, dnsmasq is only slow)" || bad "snapshot: $(cat $S/t51d.snap)"
waitfor true "st t51d ok" 200 && st t51d message | grep -q "dnsmasq took long" && ok "the restart ended: the status corrected" || bad "late status: $(cat $R/t51d.status)"
umount /etc/init.d/dnsmasq
pidof dnsmasq >/dev/null && ok "dnsmasq runs" || { bad "dnsmasq down"; /etc/init.d/dnsmasq start; }

cleanup
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

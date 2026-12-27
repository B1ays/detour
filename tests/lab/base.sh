#!/bin/sh
# The lab router's state between the tests, so that none of them depends on what the one before left behind.
#   base.sh save      remember it (all.sh does after t1, t2 and t10 have set the lab up)
#   base.sh restore   put back what differs, wait until the exits work; prints what was left behind
#                     (restore nowait: before the tests that set the exits up themselves)
#   base.sh have      exit 0 when there is a saved state
# Kept: the settings Detour and its tests touch, Detour's files, /etc/hosts, the cron lines; the nft tables and the
# mounts a test added are removed. Not the packages: a difference there is only told.
B=/etc/enodia-lab/base
CFG="detour network firewall dhcp luci_plugins rpcd uhttpd dropbear system dnsproxy nlbwmon"
DIRS="engines lists warp"
# made by Detour while it runs, or read by tests that look after it themselves
RUNTIME=" adstats.json pins.json probes.json ruleset.good dom.save traffic v2fly-names.txt $DIRS "
CL=${LAB_CL:-192.168.1.145}

# the sections in their order (a policy's place counts), then every option; the order of the options does not matter
norm() { uci -q -c "$1" show "$2" | awk -v p="$2" '{ s = $0; sub(/=.*/, "", s); if (split(s, a, ".") == 2) print "0 " sprintf("%05d", NR) " " $0; else print "1 " $0 }' | sort | sed 's/^0 [0-9]* //; s/^1 //'; }
sums() { (cd "$1" 2>/dev/null && find . -type f | sort | xargs -r md5sum); }
tables() { nft list tables | sort; }
st() { ubus call detour status 2>/dev/null | jsonfilter -e "$1" 2>/dev/null; }

case "$1" in
have) [ -f $B/ok ]; exit ;;
save)
	rm -rf $B; mkdir -p $B/config $B/detour; chmod 700 $B
	for c in $CFG; do [ -f /etc/config/$c ] && cp -p /etc/config/$c $B/config/; done
	for d in $DIRS; do mkdir -p /etc/detour/$d; cp -a /etc/detour/$d $B/detour/; done
	ls /etc/detour > $B/names
	cp -p /etc/hosts $B/hosts; cp -p /etc/crontabs/root $B/cron
	tables > $B/tables; sort /etc/apk/world > $B/world
	: > $B/ok; echo "   the lab's state saved"
	exit 0 ;;
restore) ;;
*) echo "usage: base.sh save | restore | have"; exit 1 ;;
esac

[ -f $B/ok ] || { echo "   no saved state"; exit 1; }
T0=$(cut -d. -f1 /proc/uptime); left=; reload=
note() { left="$left
     $*"; }

# a list update of the test before still writes: it ends first
i=0; while pgrep -f libexec/detour/lists-update >/dev/null && [ $i -lt 60 ]; do sleep 1; i=$((i + 1)); done
for m in $(awk '$2 ~ "^/etc/" { print $2 }' /proc/mounts); do umount "$m" && note "mount $m"; done
rm -f /tmp/.uci/* 2>/dev/null
for c in $CFG; do
	[ -f $B/config/$c ] || { [ -f /etc/config/$c ] && { rm -f /etc/config/$c; note "/etc/config/$c"; reload=1; }; continue; }
	norm $B/config $c > /tmp/.base.a; norm /etc/config $c > /tmp/.base.b
	cmp -s /tmp/.base.a /tmp/.base.b && continue
	# the names only: a value may be a key
	note "$c: $({ grep -vxFf /tmp/.base.b /tmp/.base.a | sed 's/^/-/'; grep -vxFf /tmp/.base.a /tmp/.base.b | sed 's/^/+/'; } | cut -d= -f1 | sort -u | head -n 6 | tr '\n' ' ')"
	cp -p $B/config/$c /etc/config/$c; reload=1
done
rm -f /tmp/.base.a /tmp/.base.b
for d in $DIRS; do
	[ "$(sums $B/detour/$d)" = "$(sums /etc/detour/$d)" ] && continue
	note "/etc/detour/$d: $(ls /etc/detour/$d | tr '\n' ' ')"
	rm -rf /etc/detour/$d; cp -a $B/detour/$d /etc/detour/; reload=1
done
for f in $(ls /etc/detour); do
	case "$RUNTIME" in *" $f "*) continue ;; esac
	grep -qxF "$f" $B/names || { rm -rf "/etc/detour/$f"; note "/etc/detour/$f"; }
done
cmp -s $B/hosts /etc/hosts || { cp -p $B/hosts /etc/hosts; /etc/init.d/dnsmasq reload; note "/etc/hosts"; }
cmp -s $B/cron /etc/crontabs/root || { cp -p $B/cron /etc/crontabs/root; /etc/init.d/cron restart; note "cron"; }
tables | grep -vxFf $B/tables > /tmp/.base.t
while read -r _ fam name; do nft delete table $fam $name && note "nft table $fam $name"; done < /tmp/.base.t; rm -f /tmp/.base.t
for n in $(ip netns list | cut -d' ' -f1); do
	for t in $(ip netns exec $n nft list tables 2>/dev/null | awk '$3 != "exnat" { print $2 "/" $3 }'); do
		ip netns exec $n nft delete table ${t%/*} ${t#*/} && note "nft table ${t#*/} in $n"
	done
done
sort /etc/apk/world | cmp -s - $B/world || note "packages (not put back): $({ grep -vxFf /etc/apk/world $B/world | sed 's/^/-/'; grep -vxFf $B/world /etc/apk/world | sed 's/^/+/'; } | cut -c1-40 | tr '\n' ' ')"

[ -n "$reload" ] && { reload_config; sleep 2; }
if pgrep -f /usr/sbin/detourd >/dev/null; then [ -n "$reload" ] && ubus call detour reload >/dev/null 2>&1
else /etc/init.d/detour start; note "the daemon was not running"; sleep 3; fi
for p in $(st '@.policies[@.pinned].name'); do ubus call detour unpin "{\"policy\":\"$p\"}" >/dev/null; note "policy $p pinned"; done
ssh -y -i /root/.ssh/id_dropbear root@$CL 'killall curl wget ping nc' >/dev/null 2>&1 </dev/null
conntrack -D -s $CL >/dev/null 2>&1

for x in $(uci show network | sed -n "s/^network\.\(wgx[12]\)=interface$/\1/p"); do [ -d /sys/class/net/$x ] || { ifup $x; note "$x was down"; }; done
bad=; i=0
while [ "$2" != nowait ] && [ $i -lt 60 ]; do
	bad=; up=" $(st '@.exits[@.healthy=true].name' | tr '\n' ' ')"
	for x in warp alt sbx xrx; do case "$up" in *" $x "*) ;; *) bad="$bad $x" ;; esac; done
	[ -z "$bad" ] && ! pgrep -f libexec/detour/lists-update >/dev/null && break
	sleep 1; i=$((i + 1))
done
[ -n "$bad" ] && note "do not answer after 60 s:$bad"
echo "   state restored in $(( $(cut -d. -f1 /proc/uptime) - T0 )) s${left:+; left behind:$left}"
exit 0

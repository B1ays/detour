#!/bin/sh
# Stage 1 acceptance: install from the signed feed, services up. The uninstall is checked in t1b (the suite's last
# test), with everything switched on.
CL=192.168.1.145
cl() { ssh -y -i /root/.ssh/id_dropbear root@$CL "$@" 2>/dev/null; }
ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
chk() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
FAIL=0
apk del -q detour luci-app-detour >/dev/null 2>&1
echo "== install"
apk add detour 2>&1 | grep -E 'Installing|ERROR|untrusted|Executing' | head -5
apk add -q luci-app-detour >/dev/null 2>&1   # the next tests need the pages too
sleep 3
chk "detour-fw enabled before dnsmasq" "f=\$(ls /etc/rc.d/S*detour-fw); d=\$(ls /etc/rc.d/S*dnsmasq); [ \"\$(basename \$f | sed 's/^S\([0-9]*\).*/\1/')\" -lt \"\$(basename \$d | sed 's/^S\([0-9]*\).*/\1/')\" ]"
chk "daemon running" "pgrep -f /usr/sbin/detourd"
chk "ubus object" "ubus call detour status"
chk "table inet detour" "nft list table inet detour"
chk "watchdog in cron" "grep -q detour/watchdog /etc/crontabs/root"
chk "heartbeat fresh" "[ \$(( \$(date +%s) - \$(cat /tmp/detour/heartbeat) )) -lt 10 ]"
chk "client DNS works" "cl nslookup example.org 192.168.1.1 | grep -q 'Address: [0-9]'"
chk "luci-app-detour installed" "apk info -e luci-app-detour"
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

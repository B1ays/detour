#!/bin/sh
# A-8: 2FA on -> session.login over HTTP /ubus closed; rpcd reinstall reopens it -> daemon closes again;
# 2FA off -> stock ACL back. LuCI login itself is not affected (checked in the browser separately).
uci set detour.main.ssh_guard=0; uci commit detour   # A-9 would restart dropbear and cut this SSH session (tested in t8)
P=bb4ea47fcffb44ec9bb3d3673c9b4ed2
F=/usr/share/rpcd/acl.d/unauthenticated.json
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
waitfor() { i=0; while [ $i -lt ${3:-15} ]; do [ "$(eval "$2")" = "$1" ] && return 0; sleep 1; i=$((i+1)); done; return 1; }
rpc_login() { curl -s http://127.0.0.1/ubus -d '{"jsonrpc":"2.0","id":1,"method":"call","params":["00000000000000000000000000000000","session","login",{"username":"root","password":"x"}]}' | grep -c 'Access denied'; }
open_() { ubus call detour status | jsonfilter -e '@.auth.http_login_open'; }
echo "== baseline (2FA off): stock ACL"
[ "$(open_)" = true ] && [ "$(rpc_login)" = 0 ] && ok "login over /ubus allowed (stock)" || bad "baseline: $(open_), denied $(rpc_login)"
cp $F /tmp/t4-stock.json   # the stock file, put back below as a reinstall of rpcd would
echo "== 2FA on"
uci set luci_plugins.global.enabled=1; uci set luci_plugins.global.auth_login_enabled=1
uci set luci_plugins.$P.enabled=1; uci set luci_plugins.$P.key_root=JBSWY3DPEHPK3PXP; uci set luci_plugins.$P.type_root=totp
uci commit luci_plugins; ubus call detour reload >/dev/null
waitfor false open_ 10 && ok "closed by the daemon" || bad "still open"
[ "$(rpc_login)" = 1 ] && ok "HTTP session.login -> Access denied" || bad "HTTP login not denied"
echo "== an rpcd reinstall brings the stock file back"
# the file a reinstall writes, put back by the test (apk fix may keep the changed file: then nothing was checked)
cp /tmp/t4-stock.json $F
grep -q '"login"' $F && ok "stock file is back" || bad "the stock file did not go back"
waitfor false open_ 75 && [ "$(rpc_login)" = 1 ] && ok "re-closed by the periodic guard (HTTP login denied again)" || bad "not re-closed: open $(open_), denied $(rpc_login)"
echo "== 2FA off -> stock restored"
uci set luci_plugins.$P.enabled=0; uci set luci_plugins.global.auth_login_enabled=0; uci -q delete luci_plugins.$P.key_root; uci commit luci_plugins
ubus call detour reload >/dev/null
waitfor true open_ 10 && ok "restored" || bad "not restored"
grep -q '"login"' $F && [ "$(rpc_login)" = 0 ] && ok "file grants login again, HTTP login allowed" || bad "file / login: denied $(rpc_login)"
rm -f /tmp/t4-stock.json
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"
uci -q delete detour.main.ssh_guard; uci commit detour

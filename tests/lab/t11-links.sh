#!/bin/sh
# share links -> sing-box outbound: field checks for each scheme, then an ss:// link for the lab
# server drives a real sing-box exit end to end.
b64() { ucode -e 'print(b64enc(ARGV[0]))' "$1"; }
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
chk() { # $1 link, $2 jsonfilter expr, $3 expected
	v=$(detour link "$1" 2>&1 | jsonfilter -e "$2" 2>/dev/null)
	[ "$v" = "$3" ] && ok "$(echo "$1" | cut -c1-12)… $2 = $3" || bad "$(echo "$1" | cut -c1-40) $2: got '$v' want '$3'"
}
V='vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&security=reality&pbk=4IwI0ZTNP4TO_ulu7vuHcwPPLCyfkGOdRcj1RsqigH0&sid=ab12&sni=www.apple.com&fp=chrome&flow=xtls-rprx-vision#My%20server'
chk "$V" '@.type' vless
chk "$V" '@.uuid' 11111111-2222-3333-4444-555555555555
chk "$V" '@.flow' xtls-rprx-vision
chk "$V" '@.tls.server_name' www.apple.com
chk "$V" '@.tls.reality.public_key' 4IwI0ZTNP4TO_ulu7vuHcwPPLCyfkGOdRcj1RsqigH0
chk "$V" '@.tls.reality.short_id' ab12
chk "$V" '@.tls.utls.fingerprint' chrome
W='vless://uuid-x@[2001:db8::1]:8443?type=ws&security=tls&path=%2Fws&host=cdn.example.org'
chk "$W" '@.server' 2001:db8::1
chk "$W" '@.transport.type' ws
chk "$W" '@.transport.path' /ws
chk "$W" '@.transport.headers.Host' cdn.example.org
chk "$W" '@.tls.server_name' 2001:db8::1
G='vless://u@h.example:443?type=grpc&serviceName=svc&security=tls&sni=s.example'
chk "$G" '@.transport.service_name' svc
T='trojan://p%40ss@t.example:443#t'
chk "$T" '@.password' p@ss
chk "$T" '@.tls.server_name' t.example
VM=$(b64 '{"v":"2","ps":"vm","add":"vm.example","port":"443","id":"uuid-vm","aid":"0","net":"ws","host":"h.example","path":"/p","tls":"tls"}')
chk "vmess://$VM" '@.server_port' 443
chk "vmess://$VM" '@.transport.headers.Host' h.example
chk "vmess://$VM" '@.tls.server_name' h.example
S1="ss://$(b64 'aes-128-gcm:secret')@ss.example:8388#s"
chk "$S1" '@.method' aes-128-gcm
chk "$S1" '@.password' secret
S2="ss://$(b64 'chacha20-ietf-poly1305:pw@legacy.example:8389')"
chk "$S2" '@.server' legacy.example
chk "$S2" '@.server_port' 8389
H='hysteria2://pa@ss@hy.example:443?sni=sni.example&obfs=salamander&obfs-password=ob&insecure=1#h'
chk "$H" '@.password' pa@ss
chk "$H" '@.obfs.password' ob
chk "$H" '@.tls.insecure' true
# ws behind nginx: h2 in the ALPN kills the Upgrade, so sing-box gets the ALPN without it (the link keeps it)
WA='vless://u@w.example:443?type=ws&security=tls&path=%2Fp&alpn=h2%2Chttp%2F1.1'
chk "$WA" '@.tls.alpn[0]' h2
v=$(ucode -L /usr/share/ucode -e 'import * as l from "detour.links"; print(join(",", l.for_singbox(l.parse(ARGV[0]).outbound).tls.alpn));' -- "$WA")
[ "$v" = "http/1.1" ] && ok "ws: h2 left out of the sing-box ALPN" || bad "ws ALPN for sing-box: got '$v'"
v=$(ucode -L /usr/share/ucode -e 'import * as l from "detour.links"; print(join(",", l.to_xray(l.parse(ARGV[0]).outbound).xray.streamSettings.tlsSettings.alpn));' -- "$WA")
[ "$v" = "http/1.1" ] && ok "ws: h2 left out of the Xray ALPN" || bad "ws ALPN for Xray: got '$v'"
# Xray's custom gRPC path ("/a/b") has no sing-box form: the server is left to Xray
GP='trojan://p@g.example:443?type=grpc&security=tls&serviceName=%2F54584%2Fsvc'
v=$(ucode -L /usr/share/ucode -e 'import * as l from "detour.links"; print(l.singbox_why(l.parse(ARGV[0]).outbound) ?? "none");' -- "$GP")
[ "$v" = "sing-box has no custom gRPC path" ] && ok "grpc custom path needs Xray" || bad "grpc custom path: got '$v'"
v=$(ucode -L /usr/share/ucode -e 'import * as l from "detour.links"; print(l.singbox_why(l.parse(ARGV[0]).outbound) ?? "none");' -- "$G")
[ "$v" = "none" ] && ok "plain grpc serviceName stays on sing-box" || bad "plain grpc: got '$v'"
detour link 'http://x' >/dev/null 2>&1 && bad "http:// accepted" || ok "unsupported scheme rejected"
detour link 'vless://nouser' >/dev/null 2>&1 && bad "broken link accepted" || ok "broken link rejected"

echo "== every converted outbound passes 'sing-box check' ($(sing-box version 2>/dev/null | head -n1))"
for L in "$V" "$W" "$G" "$T" "vmess://$VM" "$S1" "$S2" "$H"; do
	o=$(detour link "$L")
	printf '{"log":{"level":"error"},"outbounds":[%s]}' "$o" > /tmp/lnk.json
	if sing-box check -c /tmp/lnk.json >/tmp/lnk.err 2>&1; then ok "check $(echo "$L" | cut -c1-10)"; else bad "check $(echo "$L" | cut -c1-30): $(head -c 200 /tmp/lnk.err)"; fi
done

echo "== ss:// link for the lab server -> sing-box exit"
PW=$(cat /etc/enodia-lab/ss.pw)
L="ss://$(b64 "2022-blake3-aes-128-gcm:$PW")@10.199.1.2:8443#lab"
# written to a file of its own: that an exit made from a link works is checked in t25 (exit-add) and t15 (LuCI)
rm -f /tmp/t11-sb.json
detour link "$L" /tmp/t11-sb.json && jsonfilter -i /tmp/t11-sb.json -e '@.server_port' 2>/dev/null | grep -qx 8443 || jsonfilter -i /tmp/t11-sb.json -e '@.outbounds[0].server_port' 2>/dev/null | grep -qx 8443 && ok "outbound written" || bad "write: $(head -c 200 /tmp/t11-sb.json 2>&1)"
ls -l /tmp/t11-sb.json | grep -q '^-rw-------' && ok "outbound file mode 600" || bad "mode: $(ls -l /tmp/t11-sb.json)"
rm -f /tmp/t11-sb.json
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"

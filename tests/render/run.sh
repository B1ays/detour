#!/bin/sh
# The rules Detour makes from a configuration, without a router: each tests/render/<name>.uci is put in place of
# /etc/config/detour for a moment, "detour check" and "detour render" read it, nft checks the rules (nft -c: nothing
# is loaded), and <name>.expect says what must be in them:
#   <text>       a line of the rules / dnsmasq config / check output containing it (grep -F)
#   ! <text>     no line contains it
# Runs where Detour's files and ucode, uci and nft are: an OpenWrt (the CI's openwrt/rootfs container, the lab router).
#   sh tests/render/run.sh [name ...]          DETOUR_ROOT=<dir>: Detour's files are copied over / first (CI)
D=$(cd "$(dirname "$0")" && pwd)
FAIL=0; ok() { echo "  ok   $*"; }; bad() { echo "  FAIL $*"; FAIL=1; }
if [ -n "$DETOUR_ROOT" ]; then cp -a "$DETOUR_ROOT"/. /; chmod +x /usr/sbin/detour; fi
command -v detour >/dev/null || { echo "no detour here"; exit 1; }
echo "== external Xray"
ucode "$D/xray.uc" || bad "Xray socket attribution"
XNFT=$(mktemp)
if ucode -e "import { path_rules } from 'detour.xray'; print(path_rules(), '\\n');" > "$XNFT" &&
   nft -c -f "$XNFT"; then ok "nft accepts the Xray observation rules"
else bad "Xray observation rules"; fi
rm -f "$XNFT"
C=/etc/config/detour; SAVE=/tmp/render-test.saved
[ -e "$C" ] && cp -p "$C" "$SAVE"
restore() { if [ -e "$SAVE" ]; then mv "$SAVE" "$C"; else rm -f "$C"; fi; }
trap restore EXIT INT TERM
names=$*; [ -n "$names" ] || names=$(cd "$D" && ls *.uci | sed 's/\.uci$//')
for n in $names; do
	echo "== $n"
	cp "$D/$n.uci" "$C"
	O=/tmp/render-$n; mkdir -p $O
	detour check > $O/check.txt 2>&1
	detour render > $O/all.txt 2>&1 || { bad "detour render failed: $(tail -n 3 $O/all.txt)"; continue; }
	sed '/^# --- dnsmasq/,$d' $O/all.txt > $O/rules.nft
	if nft -c -f $O/rules.nft > $O/nft.txt 2>&1; then ok "nft accepts the rules ($(wc -l < $O/rules.nft) lines)"
	else bad "nft refuses the rules: $(head -n 4 $O/nft.txt)"; fi
	cat $O/all.txt $O/check.txt > $O/text.txt
	while IFS= read -r l; do
		case "$l" in ''|'#'*) continue ;; esac
		case "$l" in
		'! '*) t=${l#! }; grep -qF -- "$t" $O/text.txt && bad "has: $t" || ok "not: $t" ;;
		*) grep -qF -- "$l" $O/text.txt && ok "$l" || bad "missing: $l" ;;
		esac
	done < "$D/$n.expect"
done
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"
exit $FAIL

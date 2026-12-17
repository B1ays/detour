#!/bin/sh
# Build po2lmo (LuCI's .po -> .lmo compiler) from the LuCI sources, once. Used by build-feed.sh to compile
# luci-app-detour's translations (po/<lang>/detour.po -> /usr/lib/lua/luci/i18n/detour.<lang>.lmo).
# Run as root in WSL: sh tools/build-po2lmo.sh   -> /usr/local/bin/po2lmo
# Layout of modules/luci-base/src: po2lmo.c + lib/lmo.c + lib/plural_formula.y (lemon). The sources of one LuCI commit,
# each checked against its SHA-256 below: the release build runs this beside the signing key, so nothing it compiles and
# runs may change under it (a newer LuCI: update LUCI_COMMIT and the sums together).
set -e
command -v po2lmo >/dev/null 2>&1 && { echo "po2lmo: $(command -v po2lmo)"; exit 0; }
command -v cc >/dev/null 2>&1 || { apt-get update -q >/dev/null; apt-get install -y -q gcc >/dev/null; }
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
LUCI_COMMIT=6ebcfe66eca2f9b6c5ef41c8992fa190f499436d
B=https://raw.githubusercontent.com/openwrt/luci/$LUCI_COMMIT/modules/luci-base/src
mkdir -p "$W/lib" "$W/contrib"
for f in po2lmo.c lib/lmo.c lib/lmo.h lib/plural_formula.y contrib/lemon.c contrib/lempar.c; do
	curl -fsSL -o "$W/$f" "$B/$f"
done
cd "$W"
sha256sum -c - <<'SUMS' || { echo "po2lmo: the LuCI sources do not match their sums" >&2; exit 1; }
567caad86e85332a026bc502e10f3f16eb5ef8cb0a7637623217c1a1ba2111ef  po2lmo.c
1c42aaa581a2a9f6333bce2acd39d3651765b74f6f2513af0a3e295434b06153  lib/lmo.c
0cba114fdc0588cd2d372881c1380ae4f4736043aef0d029dfa486c4dde87206  lib/lmo.h
92b89b38b4076dd2ce093784ba781cbb405f3d7fa6068e05ac6ff0e4cb3bdc01  lib/plural_formula.y
2db13d122c17fa204073aec232a1949714b8c8df6e150b8727557750b5848e35  contrib/lemon.c
f0a1197034470e664534f49955e11be36573a76fcb3363a65bbd2abbd0f03968  contrib/lempar.c
SUMS
# gnu17: the old K&R-style prototypes of lemon.c are errors under C23, the default of GCC 15
cc -O2 -std=gnu17 -o contrib/lemon contrib/lemon.c
./contrib/lemon -q -Tcontrib/lempar.c lib/plural_formula.y
cc -O2 -std=gnu17 -I lib -o /usr/local/bin/po2lmo po2lmo.c lib/lmo.c lib/plural_formula.c
echo "po2lmo: /usr/local/bin/po2lmo"

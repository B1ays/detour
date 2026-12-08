#!/bin/sh
# Put the official TrustTunnel client into a package root: tools/fetch-trusttunnel.sh <root> <version> <arch>
# Called by build-feed.sh for packages/trusttunnel-client (control: prepare=tools/fetch-trusttunnel.sh).
# Downloads the TrustTunnelClient release tarball for the CPU family, checks it against the SHA-256 pinned below
# (the digests GitHub publishes for the release assets), and installs trusttunnel_client as
# <root>/usr/bin/trusttunnel_client. The tarball is cached in build/trusttunnel-cache/ (not in git).
# The release binaries are static: one build per CPU family runs on every OpenWrt target of that family.
set -eu
ROOT=$1
VER=${2%-r*}
ARCH=$3
case "$ARCH" in
	aarch64_*) FAM=aarch64 ;;
	x86_64) FAM=x86_64 ;;
	arm_cortex-*) FAM=armv7 ;;
	mips_*) FAM=mips ;;
	mipsel_*) FAM=mipsel ;;
	*) echo "fetch-trusttunnel: no TrustTunnel client release for $ARCH"; exit 1 ;;
esac
# v$VER: the SHA-256 of each family's tarball - a new version needs its digests here
case "$VER/$FAM" in
	1.3.0/aarch64) want=837ec64520d546cdf8e7a327614589f64dc6c4f30e408e3788de7bfaef05b52b ;;
	1.3.0/armv7) want=19a0c479df4b2bce0ea3ea09777fc78be2918d0f7e8360279e1eee543284ac01 ;;
	1.3.0/mips) want=3c2526425bfd8ce33278e43edb7910a3e0e7c45ebec421eed01c1f999d5501bc ;;
	1.3.0/mipsel) want=f80a998d49e978e68afbe622a5faea52aa7d8ff847f960d56a2e9b2a98918635 ;;
	1.3.0/x86_64) want=99e764bb2c080f7a60c441b51ad75fa7ec00e6c8a80afe36030af37201ba32f7 ;;
	*) echo "fetch-trusttunnel: no pinned digest for v$VER $FAM"; exit 1 ;;
esac
NAME=trusttunnel_client-v$VER-linux-$FAM
ASSET=$NAME.tar.gz
REPO=$(cd "$(dirname "$0")/.." && pwd)
CACHE=$REPO/build/trusttunnel-cache/v$VER
URL=https://github.com/TrustTunnel/TrustTunnelClient/releases/download/v$VER/$ASSET
mkdir -p "$CACHE"
[ -s "$CACHE/$ASSET" ] || curl -fsSL -o "$CACHE/$ASSET" "$URL"
have=$(sha256sum "$CACHE/$ASSET" | cut -d' ' -f1)
if [ "$want" != "$have" ]; then
	echo "fetch-trusttunnel: $ASSET checksum mismatch (want $want, have $have)"
	rm -f "$CACHE/$ASSET"
	exit 1
fi
mkdir -p "$ROOT/usr/bin"
tar -xzOf "$CACHE/$ASSET" "$NAME/trusttunnel_client" > "$ROOT/usr/bin/trusttunnel_client"
chmod 755 "$ROOT/usr/bin/trusttunnel_client"
echo "fetch-trusttunnel: TrustTunnel client v$VER ($ASSET, sha256 $have)"

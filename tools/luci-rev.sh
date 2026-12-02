#!/bin/sh
# prepare= of luci-app-detour (tools/build-feed.sh: sh <script> <root> <version> <arch>): detour/rev.json - the
# version of this build and the files of its pages. LuCI asks its scripts as <file>?v=<the version of LuCI itself>,
# so after an upgrade of Detour alone the browser kept the old ones from its cache: a new page with an old shared
# module ("msg.isAds is not a function"). detour/data.js reads rev.json past the cache; a version it has not seen
# yet: these files fetched anew (the cache entries the pages use are replaced), the page loaded again.
R=$1 V=$2
D=$R/www/luci-static/resources
{
	printf '{"rev":"%s","files":[' "$V"
	( cd "$D" && find view/detour detour -type f \( -name '*.js' -o -name '*.css' \) | sort ) | awk '{ printf "%s\"%s\"", (NR > 1 ? "," : ""), $0 }'
	printf ']}\n'
} > "$D/detour/rev.json"

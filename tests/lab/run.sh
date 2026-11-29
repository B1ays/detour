#!/bin/sh
# run.sh <name> [args] - fetch a lab test script to /tmp and run it from the file (not from a pipe:
# commands like ssh/apk read stdin and would swallow the rest of a piped script). tests/lab/lib.sh comes along
# as /tmp/lab-lib.sh (the shared helpers).
n=$1; shift
b=$(basename $n); wget -qO /tmp/lab-$b http://10.0.2.2:8765/$n || { echo "fetch $n failed"; exit 1; }
wget -qO /tmp/lab-lib.sh http://10.0.2.2:8765/tests/lab/lib.sh || { echo "fetch lib.sh failed"; exit 1; }
sh /tmp/lab-$b "$@" < /dev/null

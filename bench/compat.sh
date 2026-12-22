#!/bin/bash
# Runs every test of ssh's features, each in its own network, in parallel. usage: compat.sh [CASE...]
cd "$(dirname "$0")"; P=${PYTHON:-$HOME/.cache/mirage-tools/venv/bin/python}; O=$(mktemp -d); export P
run() { [ -n "$ONLY" ] && [[ " $ONLY " != *" $1 "* ]] && return; LAB_HOOK=$5 timeout 58 ./lab.sh $2 $3 $4 $P compat.py $1 > $O/$1 2>&1 || echo "  (case $1 failed)" >> $O/$1; }
ONLY=$*
for c in exec streams ttys escapes files local remote background agent limits ends x11 plain; do run $c 20 0 0 & done
run hide 20 0 0 '$C $P compat.py sniff > $LAB/sniff' &
run goodbye 60 0 0 &
run busy 40 0 50mbit &
run outage 40 1 0 'sleep 4; for d in "$C:vc" "$S:vs"; do ${d%%:*} tc qdisc change dev ${d##*:} root netem delay 20ms loss 100%; done; sleep 8; for d in "$C:vc" "$S:vs"; do ${d%%:*} tc qdisc change dev ${d##*:} root netem delay 20ms loss 0%; done' &
run silence 40 0 0 'both() { for d in "$C:vc" "$S:vs"; do ${d%%:*} tc qdisc change dev ${d##*:} root netem delay 20ms loss $1; done; }; sleep 4; both 100%; sleep 36; both 0%' &
run noudp 60 0 0 '$S tc qdisc add dev vs ingress; $S tc filter add dev vs parent ffff: protocol ip u32 match ip protocol 17 0xff action drop' &
wait; cat $O/*; ! grep -q 'FAIL\|failed' $O/*; rc=$?; rm -r $O; exit $rc

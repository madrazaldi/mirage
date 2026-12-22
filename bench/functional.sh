#!/bin/bash
# Runs every functional test, each in its own network, in parallel. usage: functional.sh TOOL...
cd "$(dirname "$0")"; P=${PYTHON:-$HOME/.cache/mirage-tools/venv/bin/python}; O=$(mktemp -d)
run() { LAB_HOOK=$5 timeout 58 ./lab.sh $2 $3 $4 $P functional.py $T $1 > $O/${T//\//-}-$1 2>&1 || echo "  (case $1 of $T failed)" >> $O/${T//\//-}-$1; }
for T in "$@"; do
  run password 150 0 0 & run vim 150 0 0 & run session 40 0 0 & run paste 60 2 0 & run modes 20 0 0 & run resize 30 0 0 & run interrupt 100 0 20mbit &
  run bulk 40 1 0 &
  run roam 60 0 0 'sleep 4; $C ip addr add 10.9.0.77/24 dev vc; $C ip addr del 10.9.0.1/24 dev vc; $C ip addr add 10.9.0.77/24 dev vc 2>/dev/null' &
  run outage 60 0 0 'sleep 5; for d in "$C:vc" "$S:vs"; do ${d%%:*} tc qdisc change dev ${d##*:} root netem delay 30ms loss 100%; done; sleep 9; for d in "$C:vc" "$S:vs"; do ${d%%:*} tc qdisc change dev ${d##*:} root netem delay 30ms loss 0%; done' &
  run idle 250 0 0 &
  run tailnet 60 0 0 '$S ip addr add 100.77.0.2/24 dev vs; $C ip addr add 100.77.0.1/24 dev vc; $S tc qdisc add dev vs ingress; $S tc filter add dev vs parent ffff: protocol ip u32 match ip protocol 17 0xff match ip dst 10.9.0.2/32 action drop' &
  run noudp 60 0 0 '$S tc qdisc add dev vs ingress; $S tc filter add dev vs parent ffff: protocol ip u32 match ip protocol 17 0xff action drop' &
done; wait; cat $O/*; ! grep -q 'FAIL\|failed' $O/*; rc=$?; rm -r $O; exit $rc

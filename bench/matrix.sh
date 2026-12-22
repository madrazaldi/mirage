#!/bin/bash
# Typing matrix. usage: matrix.sh OUTDIR PROFILE_NAME RTT LOSS RATE   (9 runs in parallel, mostly idle)
cd "$(dirname "$0")"; P=${PYTHON:-$HOME/.cache/mirage-tools/venv/bin/python}; mkdir -p $1
for app in bash claude codex; do for tool in ssh mosh rust; do
  timeout 75 ./lab.sh $3 $4 $5 $P keys.py $tool $app $1/$2-$tool-$app.json 7 > $1/$2-$tool-$app.txt 2>&1 &
done; done; wait; cat $1/$2-*.txt | sort -k2,2 -k1,1

#!/bin/bash
# E1: start 3.14 targets (idle / low churn / high churn), inject each with sys.remote_exec,
# delete the scripts. Ground truth -> /home/pyf/e1_truth.txt
#   bash e1_run.sh [PYTHON]
set -u
PY="${1:-/usr/bin/python3.14}"
pkill -f e1_target.py 2>/dev/null; sleep 1
rm -f /tmp/e1_*.pid
start() {  # name rate
    local extra=""; [ "$2" != 0 ] && extra="--churn"
    E1_CHURN_RATE="$2" setsid nohup "$PY" /home/pyf/e1_target.py "$1" $extra > "/tmp/e1_$1.log" 2>&1 < /dev/null &
}
start idle 0
start churnlow 20      # ~400 allocations/s
start churnhigh 2000   # ~40k allocations/s
for _ in $(seq 50); do ls /tmp/e1_idle.pid /tmp/e1_churnlow.pid /tmp/e1_churnhigh.pid >/dev/null 2>&1 && break; sleep 0.2; done
sleep 3
OUT=/home/pyf/e1_truth.txt
{
    echo "date=$(date -u +%FT%TZ) python=$PY"
    for n in idle churnlow churnhigh; do
        pid=$(cat /tmp/e1_$n.pid)
        echo "== target $n pid=$pid tids=$(ls /proc/$pid/task | tr '\n' ' ')"
        "$PY" /home/pyf/e1_inject.py "$pid"
    done
    ls /tmp/inj_* 2>/dev/null && echo "WARNING: script files still on disk" || echo "scripts deleted: yes"
} > "$OUT" 2>&1
cat "$OUT"

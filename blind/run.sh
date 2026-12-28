#!/bin/bash
# Start the blind-test processes detached, wait until each one reports ready,
# print "ready <n>" and exit. Files are written only under /tmp/blind/.
#   bash /home/pyf/blind/run.sh
set -u
D="$(cd "$(dirname "$0")" && pwd)"
T=/tmp/blind

pkill -f "$D/(metricsd|gatewayd|etl_runner|opsbot|opsbot_ctl|backup_rotate)\.py" 2>/dev/null
sleep 1
rm -rf "$T"
mkdir -p "$T"

start() {  # interpreter script tag
    setsid nohup "$1" "$D/$2" > "$T/$3.out" 2>&1 < /dev/null &
}

start /usr/bin/python3.9  metricsd.py      p1
sleep 1
start /usr/bin/python3.12 gatewayd.py      p2
sleep 1
start /usr/bin/python3.13 etl_runner.py    p3
sleep 1
start /usr/bin/python3.14 opsbot_ctl.py    p4ctl
sleep 1
start /usr/bin/python3.11 backup_rotate.py p5

n=0
for _ in $(seq 600); do  # up to 60 s
    n=0
    for i in 1 2 3 4 5; do
        [ -e "$T/ready_$i" ] && n=$((n + 1))
    done
    [ "$n" -eq 5 ] && break
    [ -e "$T/fail_4" ] && [ "$n" -eq 4 ] && break
    sleep 0.1
done
sleep 2
echo "ready $n"

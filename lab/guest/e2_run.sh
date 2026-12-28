#!/bin/bash
# E2: run e2_target.py under several interpreters; ground truth -> /home/pyf/e2_truth.jsonl
set -u
pkill -f e2_target.py 2>/dev/null; sleep 1
rm -f /tmp/e2_*.pid /tmp/e2_*.out
for py in ${PYS:-/usr/bin/python3.10 /usr/bin/python3.11 /usr/bin/python3.12 /usr/bin/python3.13 /usr/bin/python3.14}; do
    n=$(basename "$py")
    setsid nohup "$py" /home/pyf/e2_target.py "$n" 100 > "/tmp/e2_$n.out" 2>&1 < /dev/null &
done
for _ in $(seq 100); do [ "$(ls /tmp/e2_*.pid 2>/dev/null | wc -l)" -ge "$(echo ${PYS:-x x x x x} | wc -w)" ] && break; sleep 0.2; done
cat /tmp/e2_*.out > /home/pyf/e2_truth.jsonl
wc -l /home/pyf/e2_truth.jsonl; cut -c1-120 /home/pyf/e2_truth.jsonl

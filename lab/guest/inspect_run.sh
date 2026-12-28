#!/bin/bash
# Inspection ground truth (python.stack / modules / objects) under 3.8-3.14.
# truth -> /home/pyf/inspect_truth.jsonl
set -u
pkill -f inspect_target.py 2>/dev/null; sleep 1
rm -rf /tmp/pyfo /tmp/insp_*.out
n=0
for py in ${PYS:-/usr/bin/python3.8 /usr/bin/python3.9 /usr/bin/python3.10 /usr/bin/python3.11 /usr/bin/python3.12 /usr/bin/python3.13 /usr/bin/python3.14}; do
    b=$(basename "$py")
    setsid nohup "$py" /home/pyf/inspect_target.py "$b" > "/tmp/insp_$b.out" 2>&1 < /dev/null &
    n=$((n + 1))
done
for _ in $(seq 150); do [ "$(cat /tmp/insp_*.out 2>/dev/null | grep -c '^{')" -ge $n ] && break; sleep 0.2; done
cat /tmp/insp_*.out | grep '^{' > /home/pyf/inspect_truth.jsonl
wc -l /home/pyf/inspect_truth.jsonl; grep -v '^{' /tmp/insp_*.out | head

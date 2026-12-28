#!/bin/bash
# taxonomy_text_target.py (techniques as described in the dissertation's text): poc + control under
# each interpreter; truth -> /home/pyf/taxt_truth.jsonl
set -u
pkill -f taxonomy_text_target.py 2>/dev/null; sleep 1
rm -f /tmp/taxt_*.pid /tmp/taxt_*.out
n=0
for py in ${PYS:-/usr/bin/python3.10 /usr/bin/python3.11 /usr/bin/python3.12 /usr/bin/python3.13 /usr/bin/python3.14}; do
    for mode in poc control; do
        b=$(basename "$py")
        setsid nohup "$py" /home/pyf/taxonomy_text_target.py "$b" "$mode" > "/tmp/taxt_${b}_$mode.out" 2>&1 < /dev/null &
        n=$((n + 1))
    done
done
for _ in $(seq 150); do [ "$(ls /tmp/taxt_*.pid 2>/dev/null | wc -l)" -ge $n ] && break; sleep 0.2; done
cat /tmp/taxt_*.out > /home/pyf/taxt_truth.jsonl
wc -l /home/pyf/taxt_truth.jsonl; grep -v '^{' /tmp/taxt_*.out | head; cut -c1-110 /home/pyf/taxt_truth.jsonl

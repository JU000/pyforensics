#!/bin/bash
# Taxonomy PoCs: poc + control under each interpreter; truth -> /home/pyf/tax_truth.jsonl
set -u
pkill -f taxonomy_target.py 2>/dev/null; sleep 1
rm -f /tmp/tax_*.pid /tmp/tax_*.out
n=0
for py in ${PYS:-/usr/bin/python3.10 /usr/bin/python3.11 /usr/bin/python3.12 /usr/bin/python3.13 /usr/bin/python3.14}; do
    for mode in poc control; do
        b=$(basename "$py")
        setsid nohup "$py" /home/pyf/taxonomy_target.py "$b" "$mode" > "/tmp/tax_${b}_$mode.out" 2>&1 < /dev/null &
        n=$((n + 1))
    done
done
for _ in $(seq 150); do [ "$(ls /tmp/tax_*.pid 2>/dev/null | wc -l)" -ge $n ] && break; sleep 0.2; done
cat /tmp/tax_*.out > /home/pyf/tax_truth.jsonl
wc -l /home/pyf/tax_truth.jsonl; grep -v '^{' /tmp/tax_*.out | head; cut -c1-110 /home/pyf/tax_truth.jsonl

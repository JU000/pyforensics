#!/bin/bash
# python.hooks PoCs: poc + control under each interpreter; truth -> /home/pyf/hooks_truth.jsonl
set -u
pkill -f hooks_target.py 2>/dev/null; sleep 1
rm -f /tmp/hooks_*.pid /tmp/hooks_*.out
cc -shared -fPIC -O2 -o /tmp/libpyfpoc.so /home/pyf/hooks_native.c -ldl || exit 1
n=0
for py in ${PYS:-/usr/bin/python3.10 /usr/bin/python3.11 /usr/bin/python3.12 /usr/bin/python3.13 /usr/bin/python3.14}; do
    for mode in poc control; do
        b=$(basename "$py")
        setsid nohup "$py" /home/pyf/hooks_target.py "$b" "$mode" /tmp/libpyfpoc.so > "/tmp/hooks_${b}_$mode.out" 2>&1 < /dev/null &
        n=$((n + 1))
    done
done
for _ in $(seq 150); do [ "$(ls /tmp/hooks_*.pid 2>/dev/null | wc -l)" -ge $n ] && break; sleep 0.2; done
cat /tmp/hooks_*.out > /home/pyf/hooks_truth.jsonl
wc -l /home/pyf/hooks_truth.jsonl; grep -v '^{' /tmp/hooks_*.out | head -20; cut -c1-110 /home/pyf/hooks_truth.jsonl

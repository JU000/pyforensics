#!/bin/bash
# python.code scenario: run code_target.py under several interpreters; truth -> /home/pyf/code_truth.jsonl
set -u
pkill -f code_target.py 2>/dev/null; sleep 1
rm -f /tmp/code_*.pid /tmp/code_*.out
for py in ${PYS:-/usr/bin/python3.10 /usr/bin/python3.11 /usr/bin/python3.12 /usr/bin/python3.13 /usr/bin/python3.14}; do
    n=$(basename "$py")
    setsid nohup "$py" /home/pyf/code_target.py "$n" > "/tmp/code_$n.out" 2>&1 < /dev/null &
done
for _ in $(seq 100); do [ "$(ls /tmp/code_*.pid 2>/dev/null | wc -l)" -ge "$(echo ${PYS:-x x x x x} | wc -w)" ] && break; sleep 0.2; done
sleep 2
cat /tmp/code_*.out > /home/pyf/code_truth.jsonl
wc -l /home/pyf/code_truth.jsonl; cut -c1-100 /home/pyf/code_truth.jsonl

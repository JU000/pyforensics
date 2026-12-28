#!/bin/bash
# Start scenarios/baseline_target.py under every interpreter in the matrix (as user pyf).
# Ground truth (pid, version, exe, tids) goes to /home/pyf/baseline_truth.txt.
set -u
pkill -f baseline_target.py 2>/dev/null; sleep 1
OUT=/home/pyf/baseline_truth.txt; : > "$OUT"
EXES="${PYS:-/usr/bin/python3.10 /usr/bin/python3.12 /usr/bin/python3.13 /usr/bin/python3.14 /usr/bin/python3.13t /usr/bin/python3.14t}"
[ -n "${PYS:-}" ] || EXES="$EXES $(ls -d /home/pyf/.local/share/uv/python/cpython-3.*.*-linux-x86_64-gnu/bin/python3.?? 2>/dev/null | tr '\n' ' ')"
[ -n "${PYS:-}" ] || EXES="$EXES $(ls -d /opt/pystatic/*/bin/python3.?? 2>/dev/null | tr '\n' ' ')"
for exe in $EXES; do
    [ -x "$exe" ] || continue
    log=$(mktemp /tmp/baseline.XXXX)
    nohup "$exe" /home/pyf/baseline_target.py > "$log" 2>&1 &
    sleep 1.5
    echo "$(head -1 "$log")" >> "$OUT"
done
cat "$OUT"

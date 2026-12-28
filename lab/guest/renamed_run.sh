#!/bin/bash
# Interpreters whose file is not called python (RN): the ground-truth program of the inspection
# test (scenarios/inspect_target.py, harmless) under copied and renamed interpreters, and once
# under every normal interpreter as a control.
#   truth -> /home/pyf/renamed_truth.jsonl, renamed_ctl_truth.jsonl, renamed_ps.txt
# Fixed before the dump was analysed:
#   - every process below must be found by python.runtime without options, with its real version;
#   - python.stack / modules / objects are scored against the truth with tools/inspect_score.py;
#   - python.structural and python.hooks must rate a renamed process like its control;
#   - the result is published whatever it is, and the plugins are not changed between dump and score.
set -u
H=/home/pyf; D=/tmp/.rn; T=$H/inspect_target.py
UV=$(ls -d $H/.local/share/uv/python/cpython-3.12.*-linux-x86_64-gnu | head -1)
pkill -f inspect_target.py 2>/dev/null; pkill -f "$H/apps2/" 2>/dev/null; pkill -f more_apps.py 2>/dev/null; sleep 1
rm -rf $D /tmp/pyfo; mkdir -p $D/out
n=0
start() {  # start LABEL CMD...
    local label=$1; shift
    setsid nohup "$@" "$T" "$label" > "$D/out/$label" 2>&1 < /dev/null &
    n=$((n + 1))
}
renamed() { cp "$1" "$D/$2"; start "ren_$2" "$D/$2"; }

renamed /usr/bin/python3.8  kworker
renamed /usr/bin/python3.9  python3.12     # a name that states the wrong version
renamed /usr/bin/python3.10 sshd
renamed /usr/bin/python3.11 rsyslogd
renamed /usr/bin/python3.12 cron
renamed /usr/bin/python3.13 dbus-daemon
renamed /usr/bin/python3.14 agetty
renamed /usr/bin/python3.15 chronyd
renamed /usr/bin/python3.10 atd            # deleted below, while it runs
cp "$UV/bin/python3.12" $D/node; start ren_node env PYTHONHOME="$UV" $D/node
# An interpreter that never was a file: copied into a memfd and executed from there.
start ren_memfd /usr/bin/python3.12 -c 'import os, sys
fd = os.memfd_create("udevd", 0)
os.write(fd, b"") ; data = open("/usr/bin/python3.12", "rb").read()
while data: data = data[os.write(fd, data):]
os.execv(f"/proc/self/fd/{fd}", ["udevd"] + sys.argv[1:])'
for v in 8 9 10 11 12 13 14 15; do start "ctl_3.$v" /usr/bin/python3.$v; done

for _ in $(seq 150); do [ "$(cat $D/out/* | grep -c '^{')" -ge $n ] && break; sleep 0.2; done
rm -f $D/atd
cat $D/out/ren_* | grep '^{' > $H/renamed_truth.jsonl
cat $D/out/ctl_* | grep '^{' > $H/renamed_ctl_truth.jsonl
grep -v '^{' $D/out/* | head
echo "started $n, truth: $(wc -l < $H/renamed_truth.jsonl) renamed, $(wc -l < $H/renamed_ctl_truth.jsonl) controls"
for p in $(cat $H/renamed_truth.jsonl $H/renamed_ctl_truth.jsonl | grep -o '"pid": [0-9]*' | grep -o '[0-9]*'); do
    echo "$p $(cat /proc/$p/comm) $(readlink /proc/$p/exe)"
done | tee $H/renamed_ps.txt
free -m | head -2

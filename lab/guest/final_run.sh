#!/bin/bash
# Final sample image, Linux. Cases A, B, C, D, F as in ir_run.sh, then G (hooks in a login service),
# H (notebook agent) and I (renamed interpreter), with a clean control process for each case but C and H.
# Run as root on a freshly booted guest, so that no earlier experiment is in memory.
# Files: scenario scripts in /home/pyf/ir_src, work dir /home/pyf/ir (truth.json, pids.txt, logs).
set -u
S=/home/pyf/ir_src; W=/home/pyf/ir; A=/home/pyf/apps/v313/bin/python
pgrep -a python && echo "NOTE: python processes above were running before the scenario"
bash $S/ir_run.sh || exit 1
/usr/bin/python3.12 $S/final_setup.py files $S $W || exit 1
run() {  # run LABEL DIR ENV... -- CMD...
    local label=$1 dir=$2; shift 2
    local envs=()
    while [ "$1" != "--" ]; do envs+=("$1"); shift; done; shift
    (cd "$dir" || exit 1; env "${envs[@]}" setsid nohup "$@" > "$W/$label.out" 2>&1 < /dev/null & echo "$label $!" >> $W/pids.txt)
}
# G: the login service with and without the poisoned package
run login_g     $W HOME=$W PYTHONPATH=$W/lib_g PYTHONDONTWRITEBYTECODE=1 -- /usr/bin/python3.11 $S/ir_login.py 8097
run login_g_ctl $W HOME=$W -- /usr/bin/python3.11 $S/ir_login.py 8098
# I: the interpreter copied to another name (it deletes the copy itself), next to a plain 3.15 service
cp /usr/bin/python3.15 $W/run_i/dbus-broker
run sync_i     $W/run_i HOME=$W/home_i PYTHONDONTWRITEBYTECODE=1 -- $W/run_i/dbus-broker $W/run_i/collector.py
run sync_i_ctl $W       HOME=$W -- /usr/bin/python3.15 $S/ir_service.py report-api 8099
# H: the agent sends six cells to a Jupyter kernel, which stays open
run agent_h $W HOME=$W -- $A $S/ai_agent_target.py kernel $W/nb
for _ in $(seq 150); do grep -q '^{' $W/agent_h.out && break; sleep 0.2; done
/usr/bin/python3.12 $S/final_setup.py notebook $W $S/ai_agent_target.py $W/agent_h.out || exit 1
/usr/bin/python3.12 - $W/truth.json <<'EOF'
import json, sys, urllib.request
for body in json.load(open(sys.argv[1]))["G"]["logins"]:
    for port in (8097, 8098):
        r = urllib.request.urlopen(f"http://127.0.0.1:{port}/login", data=json.dumps(body).encode())
        assert json.load(r) == {"login": True}
print("logins sent to G")
EOF
curl -s -o /dev/null -w "8099:%{http_code}\n" http://127.0.0.1:8099/health
sleep 5
echo "--- pids"; cat $W/pids.txt
echo "--- not running"; while read -r l p; do kill -0 "$p" 2>/dev/null || echo "$l $p"; done < $W/pids.txt
echo "--- still on disk?"; ls -d $W/lib_g/reqmetrics $W/run_i/* 2>/dev/null || echo "removed"
echo "--- errors"; grep -l Traceback $W/*.out 2>/dev/null
echo "--- interpreter of I"; readlink /proc/$(awk '$1=="sync_i"{print $2}' $W/pids.txt)/exe
free -m | head -2; true

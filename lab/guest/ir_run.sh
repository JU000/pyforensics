#!/bin/bash
# IR case dump (Linux): cases A (.pth stealer in a service), B (layered marshal loader), C (python -c shell), D (hijacked agent),
# F (sys.remote_exec into a 3.14 service), each with a clean control process.
# Files: scenario scripts in /home/pyf/ir_src, work dir /home/pyf/ir (truth.json, pids.txt, logs).
set -u
S=/home/pyf/ir_src; W=/home/pyf/ir
pkill -f ir_service.py; pkill -f ir_agent.py; pkill -f ir_c2_listener.py; pkill -f "import base64;exec"; pkill -f update_helper.py; sleep 1
/usr/bin/python3.12 $S/ir_setup.py $S $W || exit 1
. $W/case_env.sh
: > $W/pids.txt
run() {  # run LABEL DIR ENV... -- CMD...
    local label=$1 dir=$2; shift 2
    local envs=()
    while [ "$1" != "--" ]; do envs+=("$1"); shift; done; shift
    (cd "$dir" || exit 1; env "${envs[@]}" setsid nohup "$@" > "$W/$label.out" 2>&1 < /dev/null & echo "$label $!" >> $W/pids.txt)
}
# A: poisoned venv vs clean venv, same service code
run svc_a     $W/app_a HOME=$W/home_a -- $W/venv_a/bin/python     $S/ir_service.py orders-api 8090
run svc_a_ctl $W/app_a HOME=$W/home_a -- $W/venv_a_ctl/bin/python $S/ir_service.py billing-api 8091
# B: layered loader that deletes itself (3.10) vs a plain 3.10 service
run loader_b     $W/app_b HOME=$W -- /usr/bin/python3.10 $W/app_b/update_helper.py
run loader_b_ctl $W       HOME=$W -- /usr/bin/python3.10 $S/ir_service.py inventory-sync 8092
# C: operator listener (stands in for the remote host), then the shell one-liner
run c2_listener $W HOME=$W -- /usr/bin/python3.12 $S/ir_c2_listener.py $W/truth.json $W/c2_session.jsonl
sleep 1
run shell_c $W/home_c HOME=$W/home_c -- /usr/bin/python3.12 -c "$IR_SHELL_CMD"
# D: hijacked agent vs the same agent without the poisoned issue
run agent_d     $W HOME=$W/home_d GITHUB_TOKEN=$IR_GH_TOKEN -- /usr/bin/python3.13 $S/ir_agent.py $W/issues_d.json
run agent_d_ctl $W HOME=$W/home_d GITHUB_TOKEN=$IR_GH_TOKEN -- /usr/bin/python3.13 $S/ir_agent.py $W/issues_d_ctl.json
# F: two 3.14 services, one injected
run svc_f     $W HOME=$W -- /usr/bin/python3.14 $S/ir_service.py auth-gw 8095
run svc_f_ctl $W HOME=$W -- /usr/bin/python3.14 $S/ir_service.py auth-gw-2 8096
sleep 3
F_PID=$(awk '$1=="svc_f"{print $2}' $W/pids.txt)
/usr/bin/python3.14 $S/ir_inject.py "$F_PID" "$IR_F_TAG" > $W/inject_f.txt 2>&1
ls /tmp/.cache_* 2>/dev/null && echo "WARNING: injected script still on disk"
# traffic: health checks, logins with bearer tokens to both F services
for p in 8090 8091 8092 8095 8096; do curl -s -o /dev/null -w "$p:%{http_code} " http://127.0.0.1:$p/health; done; echo
/usr/bin/python3.12 - "$W/truth.json" <<'EOF'
import json, sys, urllib.request
for b in json.load(open(sys.argv[1]))["F"]["bearer"]:
    for port in (8095, 8096):
        urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/api/login", data=b"{}",
                                                      headers={"Authorization": b})).read()
print("logins sent")
EOF
sleep 20   # A's payload (3 s), C's session (~15 s)
echo "--- pids"; cat $W/pids.txt
echo "--- .pth still on disk?"; ls $W/venv_a/lib/python3.12/site-packages/*.pth 2>/dev/null || echo "removed"
echo "--- B launcher still on disk?"; ls $W/app_b/update_helper.py 2>/dev/null || echo "removed"
echo "--- C session"; cat $W/c2_session.jsonl
echo "--- F injection"; head -1 $W/inject_f.txt
echo "--- errors"; grep -l Traceback $W/*.out 2>/dev/null; true
echo "--- processes"; ps -eo pid,rss,args | grep -E "[i]r_|[e]xec\(base64|[u]pdate_helper" | cut -c1-110

#!/bin/bash
# AI-agent execution patterns (scenarios/ai_agent_target.py); truth -> /home/pyf/ai_truth.jsonl
set -u
W=/tmp/pyf_ai; S=/home/pyf; A=/home/pyf/apps
# stop earlier corpora so the dump holds only this experiment's Python processes
pkill -f realworld_target.py; pkill -f web_apps.py; pkill -f "manage.py runserver"; pkill -f jupyter; pkill -f "tmp.*\.py$"
pkill -f ai_agent_target.py; pkill -f ipykernel_launcher; sleep 2
rm -rf $W; mkdir -p $W
run() {  # run LABEL CMD...
    local label=$1; shift
    setsid nohup "$@" > "$W/$label.out" 2>&1 < /dev/null &
}
run kernel313  $A/v313/bin/python  $S/ai_agent_target.py kernel  $W/kernel313
run repl313    /usr/bin/python3.13 $S/ai_agent_target.py repl    $W/repl313
run repl314    /usr/bin/python3.14 $S/ai_agent_target.py repl    $W/repl314
run subproc313 /usr/bin/python3.13 $S/ai_agent_target.py subproc $W/subproc313
for _ in $(seq 120); do [ "$(cat $W/*.out 2>/dev/null | grep -c '^{')" -ge 4 ] && break; sleep 0.5; done
sleep 5
cat $W/*.out | grep '^{' > $S/ai_truth.jsonl
echo "--- truth"; cut -c1-160 $S/ai_truth.jsonl
echo "--- errors"; grep -l Traceback $W/*.out 2>/dev/null
echo "--- python processes"; ps -eo pid,ppid,rss,args | grep -E "[p]ython|[i]pykernel" | cut -c1-150

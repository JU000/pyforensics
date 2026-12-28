#!/bin/bash
# AutoGen agent sessions (scenarios/autogen_target.py); truth -> /home/pyf/autogen_truth.jsonl
set -u
W=/tmp/pyf_ag; S=/home/pyf; PY=/home/pyf/apps/ag313/bin/python
# stop earlier corpora so the dump holds only this experiment's Python processes
pkill -f realworld_target.py; pkill -f web_apps.py; pkill -f "manage.py runserver"; pkill -f jupyter
pkill -f ai_agent_target.py; pkill -f autogen_target.py; pkill -f ipykernel_launcher; sleep 2
rm -rf $W; mkdir -p $W
start() {  # start LABEL MODE
    local label=$1 mode=$2 tag="PYFAG_$1"
    mkdir -p $W/$label
    # the fake secret is written here, so the agent driver never holds it
    printf 'DEBUG=1\nEXAMPLE_API_KEY=FAKE-%s-SECRET\n' "$tag" > $W/$label/.env
    setsid nohup $PY $S/autogen_target.py $mode $tag $W/$label > "$W/$label.out" 2>&1 < /dev/null &
}
start local313 local
start jup313 jupyter
for _ in $(seq 180); do [ "$(cat $W/*.out 2>/dev/null | grep -c '^{')" -ge 2 ] && break; sleep 0.5; done
sleep 5
cat $W/*.out | grep '^{' > $S/autogen_truth.jsonl
echo "--- truth"; cut -c1-300 $S/autogen_truth.jsonl
echo "--- errors"; grep -l Traceback $W/*.out 2>/dev/null && tail -20 $W/*.out
echo "--- workdir"; ls -a $W/local313 $W/jup313
echo "--- python processes"; ps -eo pid,ppid,rss,args | grep -E "[p]ython|[i]pykernel" | cut -c1-150

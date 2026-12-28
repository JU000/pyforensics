#!/bin/bash
# Real-world corpus: (1) benign re-creations of published malware loading chains,
# (2) real applications (false-positive corpus), (3) a Flask app whose venv carries a malicious-style .pth.
# Truth -> /home/pyf/real_truth.jsonl ; app list -> /home/pyf/real_apps.txt
set -u
A=/home/pyf/apps; W=/tmp/pyf_real; S=/home/pyf
pkill -f realworld_target.py; pkill -f web_apps.py; pkill -f "manage.py runserver"; pkill -f jupyter-server; pkill -f "jupyter server"
pkill -f "tmp.*\.py$" 2>/dev/null; sleep 1
rm -rf $W; mkdir -p $W; : > $S/real_apps.txt
run() {  # run LABEL CMD...
    local label=$1; shift
    setsid nohup "$@" > "$W/$label.out" 2>&1 < /dev/null &
    echo "$label $! $*" >> $S/real_apps.txt
}
# --- (3) .pth infection of a copy of the Flask venv
SP=$A/v312pth/lib/python3.12/site-packages
B64=$(base64 -w0 < $S/apps/pth_payload.py | base64 -w0)
echo "import os, base64; exec(base64.b64decode(base64.b64decode('$B64')))" > "$SP/litellm_init.pth"
# --- (2) real applications
run flask39   $A/v39/bin/python   $S/apps/web_apps.py flask 5001
run flask312  $A/v312/bin/python  $S/apps/web_apps.py flask 5002
run flask312pth $A/v312pth/bin/python $S/apps/web_apps.py flask 5003
run aiohttp311 $A/v311/bin/python $S/apps/web_apps.py aiohttp 8081
run fastapi314 $A/v314/bin/python $S/apps/web_apps.py fastapi 8014
run poller38  $A/v38/bin/python   $S/apps/web_apps.py poller 5001
[ -d $W/pyfsite ] || (cd $W && $A/v310/bin/django-admin startproject pyfsite >/dev/null)
run django310 $A/v310/bin/python  $W/pyfsite/manage.py runserver --noreload 127.0.0.1:8000
run jupyter313 $A/v313/bin/jupyter server --no-browser --port 8888 --IdentityProvider.token= --ServerApp.disable_check_xsrf=True --ServerApp.root_dir=$W
# --- (1) malware loading chains
run w4sp312   /usr/bin/python3.12 $S/realworld_target.py w4sp $W/w4sp312
run w4sp39    /usr/bin/python3.9  $S/realworld_target.py w4sp $W/w4sp39
run cookie310 /usr/bin/python3.10 $S/realworld_target.py cookiezlog $W/cookie310
run cookie314 /usr/bin/python3.14 $S/realworld_target.py cookiezlog $W/cookie314
run fshec313  /usr/bin/python3.13 $S/realworld_target.py fshec2 $W/fshec313
run fshec311  /usr/bin/python3.11 $S/realworld_target.py fshec2 $W/fshec311
run dbg314    $A/v314/bin/python  $S/realworld_target.py dbgpkg $W/dbg314
run dbg38     $A/v38/bin/python   $S/realworld_target.py dbgpkg $W/dbg38
sleep 12
# exercise the apps (requests through every server; a kernel in Jupyter running a cell's worth of imports)
for p in 5001 5002 5003 8081 8014 8000; do curl -s -o /dev/null -w "$p:%{http_code} " http://127.0.0.1:$p/; done; echo
curl -s -X POST -o /dev/null -w "kernel:%{http_code}\n" http://127.0.0.1:8888/api/kernels -d '{"name":"python3"}'
curl -s -X POST -o /dev/null http://127.0.0.1:8014/items -H 'content-type: application/json' -d '{"name":"x","price":1.5}'
sleep 3
cat $W/*.out 2>/dev/null | grep '^{' > $S/real_truth.jsonl
cat $W/pth_truth.jsonl >> $S/real_truth.jsonl 2>/dev/null
echo "--- truth"; cut -c1-120 $S/real_truth.jsonl
echo "--- errors"; grep -l Traceback $W/*.out 2>/dev/null | head
echo "--- python processes"; ps -eo pid,rss,args | grep -E "[p]ython|[j]upyter" | cut -c1-120

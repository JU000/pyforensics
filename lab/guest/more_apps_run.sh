#!/bin/bash
# Second false-positive corpus (FP2): eight ordinary programs on widely used packages.
#   bash more_apps_run.sh setup   one venv per program, packages from PyPI
#   bash more_apps_run.sh run     start them, exercise them, print the process table
#
# Fixed before the first dump was analysed:
#   - the plugins are not changed for this test; it only measures them;
#   - every `suspicious` row of python.structural and python.hooks in these processes, children
#     included, is a false positive; `info` rows are counted but are not false positives;
#   - the result is published whatever it is.
set -u
S=/home/pyf; A=$S/apps2; W=/tmp/pyf_more
export PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ONLY_BINARY=:all:

mk() {  # mk NAME PYTHON PKG...
    local name=$1 py=$2; shift 2
    [ -x "$A/$name/bin/pip" ] || "$py" -m venv "$A/$name" || { echo "[$name] venv FAILED"; return; }
    if "$A/$name/bin/python" -m pip install -q "$@" > "$A/$name.log" 2>&1
    then echo "[$name] ok $(du -sm "$A/$name" | cut -f1) MB"
    else echo "[$name] pip FAILED"; tail -3 "$A/$name.log"; fi
}

run() {  # run LABEL CMD...
    local label=$1; shift
    setsid nohup "$@" > "$W/$label.out" 2>&1 < /dev/null &
    echo "$label $! $*" >> $S/more_apps.txt
}

case "${1:-}" in
setup)
    mkdir -p $A
    mk celery310     python3.10 celery &
    mk sqlalchemy314 python3.14 sqlalchemy &
    mk pandas313     python3.13 pandas &
    mk sklearn312    python3.12 scikit-learn &
    mk boto39        python3.9  boto3 &
    mk scrapy311     python3.11 scrapy &
    mk gunicorn313   python3.13 gunicorn flask &
    mk ansible312    python3.12 ansible-core &
    wait
    ;;
run)
    rm -rf $W; mkdir -p $W/broker $W/processed; : > $S/more_apps.txt; cd $W
    cat > $W/tasks.py <<'E'
from celery import Celery
app = Celery("tasks", broker="filesystem://")
app.conf.broker_transport_options = {"data_folder_in": "/tmp/pyf_more/broker", "data_folder_out": "/tmp/pyf_more/broker",
                                     "processed_folder": "/tmp/pyf_more/processed", "store_processed": False}
@app.task
def add(x, y):
    return x + y
E
    cat > $W/site_app.py <<'E'
from flask import Flask, jsonify, render_template_string
app = Flask(__name__)
@app.route("/")
def index():
    return render_template_string("<ul>{% for i in items %}<li>{{ i }}</li>{% endfor %}</ul>", items=range(5))
@app.route("/api/<int:n>")
def api(n):
    return jsonify(n=n)
E
    cat > $W/play.yml <<'E'
- hosts: localhost
  connection: local
  gather_facts: true
  tasks:
    - copy: {content: "hello {{ ansible_facts['hostname'] }}\n", dest: /tmp/pyf_more/hello.txt}
    - command: sleep 3000
E
    run site       /usr/bin/python3.12 $S/more_apps.py site 9100
    sleep 1
    run celery310  $A/celery310/bin/celery -A tasks worker --concurrency 1 --loglevel WARNING
    run sqlalchemy314 $A/sqlalchemy314/bin/python $S/more_apps.py sqlalchemy
    run pandas313  $A/pandas313/bin/python $S/more_apps.py pandas
    run sklearn312 $A/sklearn312/bin/python $S/more_apps.py sklearn
    run boto39     $A/boto39/bin/python $S/more_apps.py boto3 9100
    run scrapy311  $A/scrapy311/bin/python $S/more_apps.py scrapy 9100
    run gunicorn313 $A/gunicorn313/bin/gunicorn -w 1 -b 127.0.0.1:9200 site_app:app
    run ansible312 $A/ansible312/bin/ansible-playbook -i localhost, $W/play.yml
    sleep 20
    for i in 1 2 3; do
        curl -s -o /dev/null -w "gunicorn:%{http_code} " http://127.0.0.1:9200/
        curl -s -o /dev/null http://127.0.0.1:9200/api/$i
        $A/celery310/bin/python -c "import tasks; tasks.add.delay($i, 1)"
    done; echo
    sleep 5
    echo "--- tasks left in the broker: $(ls $W/broker | wc -l)"
    echo "--- output"; tail -n 3 $W/*.out
    echo "--- processes"; ps -eo pid,ppid,rss,args > $S/more_ps.txt; grep -E "python|ansible|celery|gunicorn" $S/more_ps.txt | cut -c1-150
    free -m | head -3
    ;;
*) echo "usage: $0 setup|run"; exit 2 ;;
esac

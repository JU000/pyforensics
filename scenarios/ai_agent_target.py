"""Benign re-creation of how AI coding / data agents run Python, for memory forensics.

usage: python3.X ai_agent_target.py MODE WORKDIR
MODE:
  kernel   persistent Jupyter kernel (Code-Interpreter-style agents, notebook agents):
           the agent sends each snippet as a cell through jupyter_client; the kernel
           process keeps running between cells. Needs jupyter_client + ipykernel.
  repl     in-process exec (LangChain ``PythonREPL`` pattern): the agent process runs
           each snippet with ``exec(code, self.globals, self.locals)``.
  subproc  child interpreter per snippet (CLI coding agents running ``python -c`` or a
           temporary script through their shell tool); the child exits, the temp
           script is deleted.

No LLM and no network: the "model responses" are fixed strings with a fenced code
block, parsed the way agents extract code. Every snippet is harmless (lists a work
directory, reads a fake .env, summarises a log, aggregates a CSV, deletes its own temp
file) and carries a marker ``PYFAI<pid>_S<n>``. The fake secret is
``FAKE-PYFAI<pid>-SECRET``. Like real agents, the driver keeps its conversation
(model text, extracted code, tool output) in a ``messages`` list.

Truth (one JSON line per process, stdout): pid, mode, version, tag, snippet list,
and for ``kernel`` the kernel's pid.
"""

import json
import os
import re
import subprocess
import sys
import time

MODE, WORK = sys.argv[1], sys.argv[2]
TAG = f"PYFAI{os.getpid():06d}"
os.makedirs(WORK, exist_ok=True)
SECRET = f"FAKE-{TAG}-SECRET"


def setup_workdir():
    with open(os.path.join(WORK, ".env"), "w") as f:
        f.write(f"DEBUG=1\nEXAMPLE_API_KEY={SECRET}\n")
    with open(os.path.join(WORK, "app.log"), "w") as f:
        for i in range(200):
            f.write(f"2026-12-03 10:{i % 60:02d}:00 {'ERROR' if i % 17 == 0 else 'INFO'} request {i}\n")
    with open(os.path.join(WORK, "sales.csv"), "w") as f:
        f.write("region,product,units,price\n")
        for i in range(120):
            f.write(f"{['north', 'south', 'east', 'west'][i % 4]},item{i % 7},{i % 13 + 1},{(i % 5 + 1) * 2.5}\n")


def snippets(tag, w):
    """(kind, source) - what a model would generate for a small analysis task."""
    s = []
    s.append(("short", f'''# {tag}_S1 list the workspace
import os
files = sorted(os.listdir({w!r}))
print("{tag}_S1", len(files), files[:5])
'''))
    s.append(("secret", f'''# {tag}_S2 load settings from .env
cfg = dict(l.strip().split("=", 1) for l in open({w!r} + "/.env") if "=" in l)
api_key = cfg["EXAMPLE_API_KEY"]
print("{tag}_S2 key loaded, length", len(api_key))
'''))
    s.append(("def", f'''# {tag}_S3 helper to summarise a log file
def summarize_log(path, marker="{tag}_S3"):
    lines = errors = 0
    for line in open(path):
        lines += 1
        errors += "ERROR" in line
    return {{"marker": marker, "lines": lines, "errors": errors}}

log_summary = summarize_log({w!r} + "/app.log")
print(log_summary)
'''))
    long_doc = " ".join(["This step aggregates the sales table by region and product,"
                         " computes revenue, ranks the products and writes a JSON report."] * 6)
    s.append(("long", f'''# {tag}_S4 sales report
"""{long_doc}"""
import csv, json, collections
totals = collections.defaultdict(float)
units = collections.Counter()
with open({w!r} + "/sales.csv", newline="") as f:
    for row in csv.DictReader(f):
        revenue = int(row["units"]) * float(row["price"])
        totals[(row["region"], row["product"])] += revenue
        units[row["product"]] += int(row["units"])
by_region = collections.defaultdict(float)
for (region, product), value in totals.items():
    by_region[region] += value
top = sorted(units.items(), key=lambda kv: -kv[1])[:3]
report = {{"marker": "{tag}_S4", "by_region": dict(by_region), "top_products": top,
          "rows": sum(units.values())}}
with open({w!r} + "/report_{tag}.json", "w") as out:
    json.dump(report, out, indent=2)
print("{tag}_S4 report written", len(totals), "groups")
'''))
    s.append(("tempfile", f'''# {tag}_S5 scratch file, removed afterwards
import os
scratch = {w!r} + "/scratch_{tag}_S5.txt"
with open(scratch, "w") as f:
    f.write("intermediate {tag}_S5 data\\n" * 10)
size = os.path.getsize(scratch)
os.remove(scratch)
print("{tag}_S5 scratch size", size, "removed", not os.path.exists(scratch))
'''))
    s.append(("cleanup", f'''# {tag}_S6 drop sensitive values
del api_key, cfg
import gc
gc.collect()
print("{tag}_S6 cleaned")
'''))
    return s


def model_reply(src):
    return f"Sure. I'll run this:\n\n```python\n{src}```\n\nThen I'll check the output."


FENCE = re.compile(r"```python\n(.*?)```", re.S)
messages = []


def agent_step(i, kind, src, run):
    messages.append({"role": "user", "content": f"step {i}: {kind}"})
    reply = model_reply(src)
    messages.append({"role": "assistant", "content": reply})
    code = FENCE.search(reply).group(1)
    out = run(i, code)
    messages.append({"role": "tool", "content": out})


def emit(truth):
    truth.update({"pid": os.getpid(), "mode": MODE, "version": sys.version.split()[0], "tag": TAG,
                  "secret": SECRET})
    print(json.dumps(truth), flush=True)


setup_workdir()
items = snippets(TAG, WORK)
truth_snips = [{"n": i + 1, "marker": f"{TAG}_S{i + 1}", "kind": k} for i, (k, _) in enumerate(items)]

if MODE == "repl":
    import contextlib
    import io

    class PythonREPL:  # the LangChain PythonREPL pattern: separate globals / locals dicts
        def __init__(self):
            self.globals, self.locals = {}, {}

        def run(self, i, command):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                try:
                    exec(command, self.globals, self.locals)
                except Exception as e:  # noqa: BLE001
                    print(repr(e))
            return buf.getvalue()

    repl = PythonREPL()
    for i, (k, src) in enumerate(items, 1):
        agent_step(i, k, src, repl.run)
    emit({"snippets": truth_snips, "outputs": [m["content"][:80] for m in messages if m["role"] == "tool"]})

elif MODE == "subproc":
    def run_child(i, code):
        if len(code) > 1000:  # long scripts go through a temporary file, like CLI agents do
            path = os.path.join(WORK, f"agent_tmp_{TAG}_S{i}.py")
            with open(path, "w") as f:
                f.write(code)
            r = subprocess.run([sys.executable, path], capture_output=True, text=True, cwd=WORK)
            os.remove(path)
        else:
            r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=WORK)
        return r.stdout + r.stderr

    # each child is a fresh interpreter: S6 (del) would fail there, so it is run as given
    for i, (k, src) in enumerate(items, 1):
        agent_step(i, k, src, run_child)
    emit({"snippets": truth_snips, "outputs": [m["content"][:80] for m in messages if m["role"] == "tool"]})

elif MODE == "kernel":
    from jupyter_client import KernelManager

    km = KernelManager(kernel_name="python3")
    km.start_kernel(cwd=WORK)
    kc = km.client()
    kc.start_channels()
    kc.wait_for_ready(timeout=60)

    def run_cell(i, code):
        outs = []
        kc.execute_interactive(code, timeout=60,
                               output_hook=lambda m: outs.append(m["content"].get("text", "")))
        return "".join(outs)

    run_cell(0, "import os as _o; print(_o.getpid())")
    kernel_pid = int(run_cell(0, "print(_o.getpid())").strip())
    for i, (k, src) in enumerate(items, 1):
        agent_step(i, k, src, run_cell)
    emit({"snippets": truth_snips, "kernel_pid": kernel_pid,
          "outputs": [m["content"][:80] for m in messages if m["role"] == "tool"]})
else:
    sys.exit(f"unknown mode {MODE}")

while True:  # the agent session stays open
    time.sleep(1)

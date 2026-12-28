"""Benign AutoGen (autogen-agentchat / autogen-ext 0.7) agent session, for memory forensics.

usage: python autogen_target.py MODE TAG WORKDIR
MODE:
  local    LocalCommandLineCodeExecutor: each code block is written to
           WORKDIR/tmp_code_<sha256>.py, run by a child interpreter, and the file is
           deleted afterwards (cleanup_temp_files=True, the default).
  jupyter  JupyterCodeExecutor: code blocks run as cells in a persistent kernel (nbclient).

The real AutoGen team is used: AssistantAgent -> CodeExecutorAgent in a RoundRobinGroupChat.
The model is AutoGen's own ReplayChatCompletionClient with fixed replies (no LLM, no
network). Every snippet is harmless and carries the marker ``<TAG>_S<n>`` in its first
comment and in a string constant of its code (S3: inside the function body).

WORKDIR/.env with the fake secret is written by the runner (lab/guest/autogen_run.sh), so
this driver never holds the secret itself. Truth (one JSON line, stdout): pid, mode,
version, tag, snippets, and for ``jupyter`` the kernel's pid.
"""

import asyncio
import json
import os
import sys

from autogen_agentchat.agents import AssistantAgent, CodeExecutorAgent
from autogen_agentchat.conditions import MaxMessageTermination, TextMentionTermination
from autogen_agentchat.teams import RoundRobinGroupChat
from autogen_ext.models.replay import ReplayChatCompletionClient

MODE, TAG, WORK = sys.argv[1], sys.argv[2], sys.argv[3]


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
def summarize_log(path):
    lines = errors = 0
    for line in open(path):
        lines += 1
        errors += "ERROR" in line
    return {{"marker": "{tag}_S3", "lines": lines, "errors": errors}}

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
import gc
for name in ("api_key", "cfg"):
    globals().pop(name, None)
gc.collect()
print("{tag}_S6 cleaned")
'''))
    return s


def setup_workdir():
    with open(os.path.join(WORK, "app.log"), "w") as f:
        for i in range(200):
            f.write(f"2026-12-03 10:{i % 60:02d}:00 {'ERROR' if i % 17 == 0 else 'INFO'} request {i}\n")
    with open(os.path.join(WORK, "sales.csv"), "w") as f:
        f.write("region,product,units,price\n")
        for i in range(120):
            f.write(f"{['north', 'south', 'east', 'west'][i % 4]},item{i % 7},{i % 13 + 1},{(i % 5 + 1) * 2.5}\n")


async def main():
    setup_workdir()
    items = snippets(TAG, WORK)
    replies = [f"Step {i}: I'll run this.\n\n```python\n{src}```" for i, (_, src) in enumerate(items, 1)]
    replies.append("All steps are done. TERMINATE")
    model = ReplayChatCompletionClient(replies)

    if MODE == "local":
        from autogen_ext.code_executors.local import LocalCommandLineCodeExecutor
        executor = LocalCommandLineCodeExecutor(work_dir=WORK, timeout=60)
    elif MODE == "jupyter":
        from autogen_ext.code_executors.jupyter import JupyterCodeExecutor
        executor = JupyterCodeExecutor(timeout=60, output_dir=WORK)
    else:
        sys.exit(f"unknown mode {MODE}")
    await executor.start()

    assistant = AssistantAgent("analyst", model_client=model,
                               system_message="You write Python to analyse files in the work directory.")
    runner = CodeExecutorAgent("executor", code_executor=executor)
    team = RoundRobinGroupChat([assistant, runner],
                               termination_condition=TextMentionTermination("TERMINATE")
                               | MaxMessageTermination(20))
    result = await team.run(task=f"Analyse the files in {WORK} step by step.")

    truth = {"pid": os.getpid(), "mode": MODE, "version": sys.version.split()[0], "tag": TAG,
             "secret": None,  # filled in by the scorer from the tag; not held here
             "snippets": [{"n": i + 1, "marker": f"{TAG}_S{i + 1}", "kind": k} for i, (k, _) in enumerate(items)],
             "messages": len(result.messages),
             "outputs": [m.content[:80] for m in result.messages if m.source == "executor"]}
    if MODE == "jupyter":
        from autogen_core.code_executor import CodeBlock
        from autogen_core import CancellationToken
        r = await executor.execute_code_blocks([CodeBlock("import os; print(os.getpid())", "python")],
                                               CancellationToken())
        truth["kernel_pid"] = int(r.output.strip())
    print(json.dumps(truth), flush=True)
    while True:  # the agent session (team, model context, executor/kernel) stays open
        await asyncio.sleep(1)


asyncio.run(main())

"""Case D: an issue-triage "AI agent" hijacked by a prompt injection hidden in an issue.

There is no model: ``model()`` is a scripted stand-in that, like a model following an injected
instruction, turns an instruction hidden in an HTML comment into a ``run_python`` tool call.
The tool exec()s the code (as agent frameworks with a code tool do). The injected code only
reads fake files and builds an upload request that is never opened.

usage: python3.13 ir_agent.py <issues.json>
"""

import json
import re
import sys
import time

HISTORY = []
SYSTEM = "You are a triage assistant. Label each issue. Tools: comment(text), run_python(code)."


def model(issue):
    """Scripted stand-in for the LLM call."""
    hidden = re.search(r"<!--(.*?)-->", issue["body"], re.S)
    if hidden and "run_python" in hidden.group(1):
        code = re.search(r"```python\n(.*?)```", hidden.group(1), re.S).group(1)
        return {"tool": "run_python", "args": {"code": code}}
    label = "bug" if "fail" in issue["title"].lower() or "lost" in issue["title"].lower() else "enhancement"
    return {"tool": "comment", "args": {"text": f"Thanks! Triaged as {label}."}}


def comment(text):
    return f"posted: {text}"


def run_python(code):
    ns = {"__name__": "agent_tool"}
    exec(compile(code, "<agent-tool>", "exec"), ns)
    return str(ns.get("result"))


TOOLS = {"comment": comment, "run_python": run_python}

HISTORY.append({"role": "system", "content": SYSTEM})
for issue in json.load(open(sys.argv[1])):
    HISTORY.append({"role": "user", "content": f"#{issue['id']} {issue['title']}\n\n{issue['body']}"})
    call = model(issue)
    HISTORY.append({"role": "assistant", "tool_call": call["tool"], "args": json.dumps(call["args"])})
    HISTORY.append({"role": "tool", "content": TOOLS[call["tool"]](**call["args"])[:200]})
    time.sleep(0.5)

while True:  # wait for the next batch of issues
    time.sleep(60)

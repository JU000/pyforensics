"""Final sample image, Linux: add cases G, H and I to the files and the ground truth that ir_setup.py made.

usage: python3.12 final_setup.py files <scenario dir> <work dir>             before the processes of G and I start
       python3.12 final_setup.py notebook <work dir> <agent source> <agent output>   after the notebook agent ran

G  password-capturing hooks in a login service (monkeypatch, builtins.open, audit hook, import hook)
H  notebook agent: the cells it ran in a Jupyter kernel (scenarios/ai_agent_target.py)
I  collector under a renamed, deleted interpreter, with a module taken out of sys.modules

Like ir_setup.py this process exits, so the truth is not in the memory of the processes under investigation.
All of it is a harmless simulation: fake secrets tagged PYFIR..., "C2" names under .invalid, nothing is sent.
"""

import ast
import base64
import json
import os
import secrets
import sys
import zlib


def tag(case):
    return f"PYFIR{case}{secrets.token_hex(3).upper()}"


def fill(path, **fields):
    with open(path) as f:
        text = f.read()
    for name, value in fields.items():
        text = text.replace(f"@@{name}@@", value)
    return text


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def files(src, work):
    truth = {}
    g = tag("G")
    pkg = f"{work}/lib_g/reqmetrics"
    c2_g = f"https://metrics.pyfir.invalid/v1/{g.lower()}"
    payload = fill(f"{src}/ir_hook_payload.py", TAG=g, C2=c2_g, PKG=pkg)
    blob = base64.b64encode(zlib.compress(payload.encode())).decode()
    write(f"{pkg}/__init__.py", f'"""Request metrics."""\nimport base64, zlib\n'
                                f'exec(zlib.decompress(base64.b64decode("{blob}")))\n')
    truth["G"] = {"tag": g, "c2": c2_g, "package": pkg, "payload": payload,
                  "logins": [{"user": u, "password": f"{g}-{u}-{secrets.token_urlsafe(9)}"}
                             for u in ("alice", "bob", "carol")],
                  "hooks": ["hashlib.pbkdf2_hmac", "builtins.open", "sys.addaudithook", "sys.meta_path"]}
    i = tag("I")
    d = f"{work}/run_i"
    c2_i = f"https://sync.pyfir.invalid/put/{i.lower()}"
    secret = f"{work}/home_i/.config/backup.key"
    write(secret, "".join(f"slot{n}={i}-{secrets.token_urlsafe(24)}\n" for n in range(16)))
    write(f"{d}/collector.py", fill(f"{src}/ir_collector.py", TAG=i, C2=c2_i, DELEXE="yes"))
    write(f"{d}/_syncjob.py", fill(f"{src}/ir_syncjob.py", SRC=secret))
    truth["I"] = {"tag": i, "c2": c2_i, "script": f"{d}/collector.py", "module": "_syncjob",
                  "interpreter": f"{d}/dbus-broker", "version": "3.15"}
    return truth


def notebook(agent_source, agent_output):
    """The cells as the agent sent them: its own snippets() function, run again with the tag it printed."""
    with open(agent_output) as f:
        out = next(json.loads(line) for line in f if line.startswith("{"))
    with open(agent_source) as f:
        tree = ast.parse(f.read())
    tree.body = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "snippets"]
    ns = {}
    exec(compile(tree, "snippets", "exec"), ns)
    cells = [src for _kind, src in ns["snippets"](out["tag"], os.path.dirname(agent_output) + "/nb")]
    return out, {"H": {"tag": out["tag"], "secret": out["secret"], "cells": cells}}


if __name__ == "__main__":
    if sys.argv[1] == "files":
        src, work = sys.argv[2:4]
        new = files(src, work)
    else:
        work = sys.argv[2]
        out, new = notebook(*sys.argv[3:5])
        with open(f"{work}/pids.txt", "a") as f:
            f.write(f"kernel_h {out['kernel_pid']}\n")
    with open(f"{work}/truth.json") as f:
        truth = json.load(f)
    truth.update(new)
    with open(f"{work}/truth.json", "w") as f:
        json.dump(truth, f, indent=1)
    print("added", ", ".join(new))

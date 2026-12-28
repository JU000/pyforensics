"""IR case dump, Windows: start the case processes listed in launch.json (written by ir_setup_win.py).

Each process gets the parent's environment plus its own overrides, no console window, and
stdout/stderr in <work dir>\\<label>.out. Writes "<label> <pid>" lines to <work dir>\\pids_launch.txt;
ir_run_win.ps1 then maps launchers to their interpreter child (venv python.exe redirector,
PyInstaller onefile bootloader).

usage: C:\\pyf\\py312\\python.exe ir_launch_win.py <work dir>
"""

import json
import os
import subprocess
import sys
import time

W = sys.argv[1]
FLAGS = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
lines = []
for p in json.load(open(os.path.join(W, "launch.json"), encoding="utf-8")):
    env = dict(os.environ, **p["env"])
    env.pop("PYTHONUTF8", None)
    with open(os.path.join(W, p["label"] + ".out"), "wb") as out:
        child = subprocess.Popen([p["exe"], *p["args"]], cwd=p["cwd"], env=env, stdin=subprocess.DEVNULL,
                                 stdout=out, stderr=subprocess.STDOUT, creationflags=FLAGS, close_fds=True)
    lines.append(f"{p['label']} {child.pid}\n")
    time.sleep(0.5)
with open(os.path.join(W, "pids_launch.txt"), "w") as f:
    f.writelines(lines)
print("".join(lines), end="")

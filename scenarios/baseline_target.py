"""Baseline target for linux.python.runtime: a long-running interpreter with extra threads.

Run under each interpreter in the matrix; the dump should show one runtime per
process with 1 + N_THREADS Python threads whose native TIDs match /proc/<pid>/task.
Harmless: only sleeps and holds marker strings.
"""

import os
import sys
import threading
import time

N_THREADS = 2
MARKER = "PYF_BASELINE_MARKER_" + sys.version.split()[0]
keep = [MARKER, {"marker": MARKER}, MARKER.encode()]


def worker(i: int) -> None:
    name = f"{MARKER}_worker{i}"  # noqa: F841 - stays in the frame
    while True:
        time.sleep(1)


for i in range(N_THREADS):
    threading.Thread(target=worker, args=(i,), daemon=True, name=f"pyf-worker-{i}").start()

time.sleep(0.5)
if os.path.isdir(f"/proc/{os.getpid()}/task"):
    tids = sorted(int(t) for t in os.listdir(f"/proc/{os.getpid()}/task"))
else:  # Windows: the interpreter's own view (OS thread ids)
    tids = sorted(t.native_id for t in threading.enumerate())
print(f"pid={os.getpid()} version={sys.version.split()[0]} exe={sys.executable} tids={tids}", flush=True)
while True:
    time.sleep(1)

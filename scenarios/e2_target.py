"""E2 target: create marker objects of many types, delete half, then idle.

usage: python3.X e2_target.py NAME [N]
Each object carries a unique marker so recovery can be scored per type:
  live set    -> markers ending in _L<i> (kept referenced, control group)
  deleted set -> markers ending in _D<i> (deleted + gc.collect())
Ground truth (pid, version, markers) is printed as JSON lines to stdout.
Harmless: only builds and drops in-memory objects.
"""

import gc
import json
import os
import struct
import sys
import time
RUN = os.environ.get("PYF_RUN", "/tmp")  # pid/output files (Windows: set PYF_RUN)

name = sys.argv[1]
N = int(sys.argv[2]) if len(sys.argv) > 2 else 100
TAG = f"PYFE2{os.getpid():06d}"


class Secret:  # user-defined (heap type) instances
    def __init__(self, token):
        self.token = token


def make(kind: str, label: str, i: int):
    m = f"{TAG}_{kind}_{label}{i}"
    if kind == "str":
        return m + "_" + "s" * (i % 40)              # compact ASCII str, varying size class
    if kind == "ustr":
        return m + "_한글" + "x" * (i % 20)            # non-ASCII (UCS2) str
    if kind == "bytes":
        return (m + "_bytes").encode()
    if kind == "dict":
        return {"marker": m, "k": i}                 # small dict (keys table separate)
    if kind == "list":
        return [m, i, None]
    if kind == "tuple":
        return (m, i)
    if kind == "float":
        return float(f"{os.getpid()}.{i:04d}{1 if label == 'L' else 2}")  # unique double
    if kind == "int":
        return int.from_bytes(struct.pack(">I", os.getpid()) + struct.pack(">I", i) + (b"L" if label == "L" else b"D"), "big")
    if kind == "code":
        return compile(f"def {m}():\n    return {i}\n", f"<{m}>", "exec")
    if kind == "func":
        ns = {}
        exec(f"def {m}():\n    return {i}\n", ns)
        return ns[m]
    if kind == "instance":
        return Secret(m)
    raise ValueError(kind)


KINDS = ["str", "ustr", "bytes", "dict", "list", "tuple", "float", "int", "code", "func", "instance"]
live = {k: [make(k, "L", i) for i in range(N)] for k in KINDS}
dead = {k: [make(k, "D", i) for i in range(N)] for k in KINDS}

# Deleted float/int values are NOT stored here (that would keep them alive); the
# scorer recomputes them from pid and i (value_of in tools/e2_score.py).
truth = {"pid": os.getpid(), "name": name, "version": sys.version.split()[0], "tag": TAG, "n": N}
del dead
gc.collect()
truth["deleted_at"] = time.time()
print(json.dumps(truth), flush=True)
with open(f"{RUN}/e2_{name}.pid", "w") as f:
    f.write(str(os.getpid()))
while True:
    time.sleep(1)

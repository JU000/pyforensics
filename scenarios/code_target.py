"""python.code target: benign simulation of in-memory code-loading tricks.

usage: python3.X code_target.py NAME
Prints one JSON line of ground truth (pid, version, sources, expectations) and idles.
Everything is harmless: payloads only build strings and sleep; the "C2" URL and the
key are fake, nothing touches the network or the disk except the pid/truth files.

What it leaves in memory:
  A  exec(compile(src_a, "<string>"))       code kept in a global  -> unattached + synthetic
  B  marshal.dumps(code_b) kept as bytes     -> marshalled code in a bytes object
     and marshal.loads(blob) -> exec          -> stage code unattached/attached via its function
  C  a second marshal blob, deleted last     -> marshalled code in a freed bytes object
  D  a full .pyc image (magic + header) as bytes -> pyc-image probe
  E  a worker thread parked inside a function defined by exec'd code -> reach=frame
  F  a hot function from "<hot>" run 20000x  -> 3.11+ specialised bytecode, dumped .pyc
                                                must equal a fresh compile (deopt check)
"""

import importlib.util
import json
import marshal
import os
import sys
import threading
import time
RUN = os.environ.get("PYF_RUN", "/tmp")  # pid/output files (Windows: set PYF_RUN)

name = sys.argv[1]
TAG = f"PYFC{os.getpid():06d}"

SRC_A = f'''
STAGE_A_MARKER = "{TAG}_A"
def {TAG}_a_helper(x):
    return "http://c2.invalid/a/" + str(x)
'''

SRC_B = f'''
STAGE_B_MARKER = "{TAG}_B"
FAKE_KEY = b"\\x00{TAG}-fake-key"
def {TAG}_b_beacon(n):
    return ["http://c2.invalid/b/%d" % i for i in range(n)]
'''

SRC_C = f'''
STAGE_C_MARKER = "{TAG}_C_deleted"
def {TAG}_c_gone():
    return "http://c2.invalid/c"
'''

SRC_D = f'''
STAGE_D_MARKER = "{TAG}_D_pyc"
def {TAG}_d_loader():
    return 42
'''

SRC_E = f'''
import time
def {TAG}_e_worker(stop):
    while not stop.is_set():
        time.sleep(0.2)
'''

SRC_F = f'''
class {TAG}_F:
    def __init__(self):
        self.value = 3
        self.items = [1, 2, 3]
def {TAG}_f_hot(o, n):
    t = 0
    for i in range(n):
        t += o.value + len(o.items) + i
    return t
'''

# A: compiled code object kept as data (and executed once)
code_a = compile(SRC_A, "<string>", "exec")
ns_a = {}
exec(code_a, ns_a)

# B: marshal blob kept; loaded + executed (its <module> code is then garbage, its function lives)
blob_b = marshal.dumps(compile(SRC_B, f"/tmp/{TAG}_stage_b.py", "exec"))
ns_b = {}
exec(marshal.loads(blob_b), ns_b)
ns_b[f"{TAG}_b_beacon"](3)

# C: marshal blob created now, deleted right before idling (small enough for pymalloc)
blob_c = marshal.dumps(compile(SRC_C, f"/tmp/{TAG}_stage_c.py", "exec"))
len_c = len(blob_c)

# D: .pyc image in memory (magic + flags + mtime + size + marshal)
pyc_d = importlib.util.MAGIC_NUMBER + b"\0" * 12 + marshal.dumps(compile(SRC_D, f"/tmp/{TAG}_stage_d.py", "exec"))

# E: worker thread parked inside exec'd code
ns_e = {}
exec(compile(SRC_E, "<stage_e>", "exec"), ns_e)
stop = threading.Event()
worker = threading.Thread(target=ns_e[f"{TAG}_e_worker"], args=(stop,), daemon=True)
worker.start()

# F: hot function, specialised by the adaptive interpreter (3.11+)
ns_f = {}
exec(compile(SRC_F, "<hot>", "exec"), ns_f)
ns_f[f"{TAG}_f_hot"](ns_f[f"{TAG}_F"](), 20000)

truth = {
    "pid": os.getpid(), "name": name, "version": sys.version.split()[0], "tag": TAG,
    "len_blob_b": len(blob_b), "len_blob_c": len_c, "len_pyc_d": len(pyc_d),
    "sources": {"<string>": SRC_A, f"/tmp/{TAG}_stage_b.py": SRC_B, f"/tmp/{TAG}_stage_c.py": SRC_C,
                f"/tmp/{TAG}_stage_d.py": SRC_D, "<stage_e>": SRC_E, "<hot>": SRC_F},
    "worker_tid": worker.native_id,
}
print(json.dumps(truth), flush=True)
with open(f"{RUN}/code_{name}.pid", "w") as f:
    f.write(str(os.getpid()))
del blob_c  # the loader drops its blob
while True:
    time.sleep(1)

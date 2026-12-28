"""E1 injector (PEP 768): sys.remote_exec() a harmless script into a target, then delete it.

usage: python3.14 e1_inject.py <pid>
The injected script only sets fake indicators (no network, no persistence):
a fake C2 URL and a fake key stored in the target's __main__ namespace.
Prints the ground truth (path, tag, full script source) for the experiment log.
"""

import os
import secrets
import sys
import time

pid = int(sys.argv[1])
tag = secrets.token_hex(4)
RUN = os.environ.get("PYF_RUN", "/tmp")  # pid/output files (Windows: set PYF_RUN)
script = f"{RUN}/inj_{tag}.py"
done = f"{RUN}/inj_done_{tag}"
source = (
    "import __main__\n"
    f"# PYF_E1_SOURCE_MARKER_{tag}\n"
    f"__main__.PYF_FAKE_C2 = 'http://c2.invalid/beacon/{tag}'\n"
    f"__main__.PYF_FAKE_KEY = bytes.fromhex('{secrets.token_hex(16)}')\n"
    f"open({done!r}, 'w').write('ok')\n"
)
with open(script, "w") as f:
    f.write(source)

t0 = time.time()
sys.remote_exec(pid, script)
for _ in range(200):
    if os.path.exists(done):
        break
    time.sleep(0.05)
else:
    sys.exit(f"script did not run in pid {pid}")

os.unlink(script)
os.unlink(done)
print(f"injected={script} tag={tag} pid={pid} ran_after={time.time() - t0:.2f}s (script deleted)")
print("----- source -----")
print(source, end="")
print("------------------", flush=True)

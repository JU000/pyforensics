"""E1 target: a benign long-running 3.14 process that will receive sys.remote_exec().

usage: python3.14 e1_target.py NAME [--churn]
  --churn  keep allocating/freeing small objects (incl. 512-byte requests) so freed
           pymalloc blocks get reused, approximating a busy application.
Writes its pid to /tmp/e1_<NAME>.pid.
"""

import os
import random
import sys
import time
RUN = os.environ.get("PYF_RUN", "/tmp")  # pid/output files (Windows: set PYF_RUN)

name = sys.argv[1]
churn = "--churn" in sys.argv
with open(f"{RUN}/e1_{name}.pid", "w") as f:
    f.write(str(os.getpid()))
print(f"pid={os.getpid()} version={sys.version.split()[0]} churn={churn}", flush=True)

rng = random.Random(1234)
pool = []
RATE = int(os.environ.get("E1_CHURN_RATE", "2000"))  # allocations per 50 ms tick
while True:
    if churn:
        # bytes objects of every pymalloc size class (header 33 B -> lengths 0..479 cover
        # all classes 48..512); random lifetime via a bounded pool with random eviction
        for _ in range(RATE):
            pool.append(os.urandom(rng.randrange(0, 480)))
            if len(pool) > 5000:
                pool[rng.randrange(len(pool))] = pool[-1]
                pool.pop()
        time.sleep(0.05)
    else:
        time.sleep(0.1)  # short sleeps so the eval breaker is checked often

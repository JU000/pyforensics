"""Check the .pyc files that `code --dump` wrote for one process: each must load with the target
version's own marshal and disassemble. Run it with the interpreter version the process ran.

usage: python3.X ir_pyc_check.py <pyc dir> <pid>
"""

import dis
import glob
import io
import marshal
import os
import sys

ok, errs = 0, []
for f in sorted(glob.glob(os.path.join(sys.argv[1], f"pid.{sys.argv[2]}.*.pyc"))):
    try:
        c = marshal.loads(open(f, "rb").read()[16:])
        dis.dis(c, file=io.StringIO())
        ok += 1
    except Exception as e:
        errs.append(f"{os.path.basename(f)} {type(e).__name__}: {e}")
print(sys.argv[2], sys.version.split()[0], f"ok={ok} bad={len(errs)}")
for e in errs[:8]:
    print("  ", e)

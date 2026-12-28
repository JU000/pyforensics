"""Verify .pyc files reconstructed by linux.python.code against the real interpreter.

usage: python3.X code_pyc_check.py DIR PID
Loads every ``pid.<PID>.code.*.pyc`` / ``pid.<PID>.marshal.*.pyc`` in DIR with *this*
interpreter's marshal (the version the dump came from). Where the original source is
known (E2 markers ``PYFE2<pid>_code_{L|D}<i>`` / ``_func_{L|D}<i>``) the reconstructed code is
compared field by field with a fresh compile of that source. Nothing is executed.
"""

import glob
import marshal
import os
import re
import sys

FIELDS = ["co_code", "co_names", "co_varnames", "co_freevars", "co_cellvars", "co_filename", "co_name",
          "co_firstlineno", "co_argcount", "co_posonlyargcount", "co_kwonlyargcount", "co_flags",
          "co_stacksize", "co_nlocals"]
OPT = ["co_qualname", "co_linetable", "co_exceptiontable"]


def same(a, b, path="") -> list:
    diffs = []
    for f in FIELDS + [f for f in OPT if hasattr(a, f)]:
        va, vb = getattr(a, f), getattr(b, f)
        if va != vb:
            diffs.append(f"{path}{f}: {va!r} != {vb!r}"[:200])
    ca, cb = a.co_consts, b.co_consts
    if len(ca) != len(cb):
        diffs.append(f"{path}co_consts len {len(ca)} != {len(cb)}")
    else:
        for i, (x, y) in enumerate(zip(ca, cb)):
            if hasattr(x, "co_code") and hasattr(y, "co_code"):
                diffs += same(x, y, f"{path}co_consts[{i}].")
            elif x != y or type(x) is not type(y):
                diffs.append(f"{path}co_consts[{i}]: {x!r} != {y!r}"[:200])
    return diffs


def expected(code):
    m = re.fullmatch(r"(PYFE2\d+_(code|func)_[LD](\d+))", code.co_name) or \
        re.fullmatch(r"<(PYFE2\d+_code_[LD](\d+))>", code.co_filename)
    if not m:
        return None
    name = m.group(1)
    i = int(re.split(r"_[LD]", name)[-1])
    kind = "func" if "_func_" in name else "code"
    src = f"def {name}():\n    return {i}\n"
    mod = compile(src, f"<{name}>" if kind == "code" else "<string>", "exec")
    if code.co_name == "<module>":
        return mod
    return next(c for c in mod.co_consts if hasattr(c, "co_code"))


def main(d, pid):
    ok = bad = verified = 0
    for p in sorted(glob.glob(os.path.join(d, f"pid.{pid}.*.pyc"))):
        data = open(p, "rb").read()
        try:
            code = marshal.loads(data[16:])
        except Exception as e:  # noqa: BLE001
            bad += 1
            print("LOAD-FAIL", os.path.basename(p), e)
            continue
        ok += 1
        exp = expected(code)
        if exp is not None:
            diffs = same(code, exp)
            verified += 1
            if diffs:
                bad += 1
                print("MISMATCH", os.path.basename(p), diffs[:3])
    print(f"{sys.version.split()[0]} pid {pid}: loaded={ok} verified_against_source={verified} problems={bad}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

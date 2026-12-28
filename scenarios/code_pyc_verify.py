"""Verify .pyc files dumped from a code_target.py process against its known sources.

usage: python3.X code_pyc_verify.py DIR TRUTH_JSONL
For the truth line of *this* interpreter's version, every dumped .pyc of that pid whose
co_filename is one of the target's sources is compared (code_pyc_check.same) with the
matching code object of a fresh compile. Nothing is executed.
"""

import glob
import json
import marshal
import os
import sys

from code_pyc_check import same


def walk(c):
    yield c
    for k in c.co_consts:
        if hasattr(k, "co_code"):
            yield from walk(k)


def key(c):
    return (c.co_name, c.co_firstlineno)


def main(d, truth_path):
    me = sys.version.split()[0]
    t = next(json.loads(x) for x in open(truth_path) if json.loads(x)["version"] == me)
    srcs = t["sources"]
    loaded = verified = bad = 0
    seen = set()
    for p in sorted(glob.glob(os.path.join(d, f"pid.{t['pid']}.*.pyc"))):
        try:
            code = marshal.loads(open(p, "rb").read()[16:])
        except Exception as e:  # noqa: BLE001
            bad += 1
            print("LOAD-FAIL", os.path.basename(p), e)
            continue
        loaded += 1
        fn = code.co_filename
        if fn not in srcs:
            continue
        ref = {key(c): c for c in walk(compile(srcs[fn], fn, "exec"))}.get(key(code))
        if ref is None:
            print("NO-REF", os.path.basename(p), key(code))
            continue
        diffs = same(code, ref)
        verified += 1
        seen.add((fn, code.co_name))
        if diffs:
            bad += 1
            print("MISMATCH", os.path.basename(p), fn, code.co_name, diffs[:3])
    print(f"{me} pid {t['pid']}: loaded={loaded} verified={verified} problems={bad} "
          f"covered={sorted(seen)}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

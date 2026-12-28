"""Score scenarios/code_target.py (C1) stages A-E against python.code output.

usage: python tools/c1_score.py C1_truth.jsonl CODE.csv
  A  unattached <module> code with filename "<string>" (the exec'd stage A)
  B  marshalled code in a live bytes object (stage B filename) + marshal-origin on stage B code
  C  the deleted stage C blob recovered from freed memory (raw-marshal, stage C filename)
  D  the in-memory .pyc image decoded (bytes-pyc, stage D filename)
  E  the worker's <stage_e> function code reached from a frame
(F, de-specialised bytecode, is checked on the dumped .pyc with code_pyc_verify.py.)
"""

import csv
import json
import sys
from collections import defaultdict


def fname(r):  # column was "Filename" before 2026-12-08, now "File" (as in stack/modules)
    return r.get("File", r.get("Filename", ""))



def main(truth_p, code_p):
    truths = [json.loads(x) for x in open(truth_p, encoding="utf-8") if x.strip()]
    rows = defaultdict(list)
    lines = open(code_p, encoding="utf-8").read().splitlines()
    while lines and not lines[0].startswith("TreeDepth,"):  # skip the "Volatility 3 Framework" banner
        lines.pop(0)
    for r in csv.DictReader(lines):
        rows[int(r["PID"])].append(r)
    total = defaultdict(int)
    for t in sorted(truths, key=lambda t: [int(x) for x in t["version"].split(".")]):
        rs, tag = rows[t["pid"]], t["tag"]
        fn = lambda r, s: fname(r).endswith(f"{tag}_{s}.py")  # noqa: E731
        ok = {
            "A": any("unattached" in r["Tags"] and fname(r) == "<string>" and r["Name"] == "<module>"
                     and r["State"] == "live" for r in rs),
            "B": any(r["Kind"] == "marshal/bytes-object" and fn(r, "stage_b") for r in rs)
                 and any("marshal-origin" in r["Tags"] and fn(r, "stage_b") for r in rs),
            "C": any(r["Kind"].startswith("marshal/") and r["Kind"] != "marshal/bytes-object"
                     and fn(r, "stage_c") for r in rs),
            "D": any(r["Kind"] == "marshal/bytes-pyc" and fn(r, "stage_d") for r in rs),
            "E": any(fname(r) == "<stage_e>" and "frame" in r["Reach"] for r in rs),
        }
        unatt = sum("unattached" in r["Tags"] for r in rs)
        for k, v in ok.items():
            total[k] += v
        print(t["version"], t["pid"], " ".join(f"{k}={'ok' if v else 'MISS'}" for k, v in ok.items()),
              f"unattached={unatt}")
    print("total", dict(total), "of", len(truths))


if __name__ == "__main__":
    main(*sys.argv[1:3])

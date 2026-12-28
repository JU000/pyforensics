"""Score scenarios/taxonomy_text_target.py by exact object address.

usage: python tools/t2_score.py TRUTH.jsonl STRUCTURAL.csv CODE.csv

A technique counts as found when a *suspicious* row of ``python.structural`` has the address of a
planted object, whatever the check is called. For 3.4 it counts when ``python.code`` lists a marshal
stream that starts in the planted bytearray's buffer. The checks that hit are printed, and so is the
number of suspicious rows of the control processes.
"""

import csv
import json
import sys
from collections import defaultdict

TECHS = ["1.12", "1.15", "2.1", "2.2", "2.3", "2.4a", "2.4b", "3.4a", "3.4b"]


def rows(path):
    csv.field_size_limit(10 ** 9)
    by_pid = defaultdict(list)
    with open(path, encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f, escapechar="\\"):
            if (r.get("PID") or "").isdigit():
                by_pid[int(r["PID"])].append(r)
    return by_pid


def main(truth_p, struct_p, code_p):
    truths = [json.loads(x) for x in open(truth_p, encoding="utf-8") if x.startswith("{")]
    struct, code = rows(struct_p), rows(code_p)
    for t in sorted(truths, key=lambda t: ([int(x) for x in t["version"].split(".")[:2]], t["mode"])):
        susp = [r for r in struct[t["pid"]] if r["Severity"] == "suspicious"]
        head = f"{t['version']:9} {t['mode']:8} pid {t['pid']}"
        if t["mode"] == "control":
            print(f"{head} suspicious rows: {len(susp)}", *(f"{r['Check']}:{r['Name']}" for r in susp))
            continue
        found = {}
        for tech in TECHS:
            want = t[tech]
            if "buffer" in want:
                lo, hi = want["buffer"], want["buffer"] + want["len"]
                found[tech] = sorted({r["Kind"] for r in code[t["pid"]]
                                      if r["Kind"].startswith("marshal") and lo <= int(r["Address"], 16) < hi})
            else:
                found[tech] = sorted({r["Check"] for r in susp if int(r["Address"], 16) in want["objects"]})
        print(f"{head} found {sum(map(bool, found.values()))}/{len(TECHS)}")
        for tech, how in found.items():
            print(f"    {tech:5} {', '.join(how) or 'NOT FOUND'}")


if __name__ == "__main__":
    main(*sys.argv[1:4])

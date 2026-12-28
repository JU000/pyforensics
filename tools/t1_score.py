"""Score the taxonomy PoCs (scenarios/taxonomy_target.py) by exact object address.

usage: python tools/t1_score.py results/T1_truth.jsonl results/T1_structural.csv results/T1_code.csv [--md]

A technique counts as detected when a *suspicious* finding of the expected check
points at the planted object's address (id() in the ground truth):
  1.12 dict-only-execution   -> the payload function
  1.15 finalizer-resurrection -> the resurrected object
  2.1  type-pointer-swap     -> the swapped module object
  2.2  type-name-spoof       -> the renamed class
  2.3  module-mimic          -> the hidden ModuleType-subclass instance
  2.4  namespace-substitution -> sys.modules["base64"] replacement AND the module with fake __builtins__
  3.4  python.code marshal   -> a marshal stream whose code filename is /tmp/<TAG>_marshal.py
Control processes give the false-positive count (suspicious findings of any check).
"""

import csv
import json
import sys
from collections import defaultdict


def fname(r):  # column was "Filename" before 2026-12-08, now "File" (as in stack/modules)
    return r.get("File", r.get("Filename", ""))


CHECKS = [("1.12", "dict-only-execution"), ("1.15", "finalizer-resurrection"), ("2.1", "type-pointer-swap"),
          ("2.2", "type-name-spoof"), ("2.3", "module-mimic"), ("2.4", "namespace-substitution"), ("3.4", None)]


def main(truth_p, struct_p, code_p, md=False):
    truths = [json.loads(x) for x in open(truth_p, encoding="utf-8") if x.strip()]
    srows, crows = defaultdict(list), defaultdict(list)
    for r in csv.DictReader(open(struct_p, encoding="utf-8")):
        if r.get("PID"):
            srows[int(r["PID"])].append(r)
    for r in csv.DictReader(open(code_p, encoding="utf-8")):
        if r.get("PID"):
            crows[int(r["PID"])].append(r)
    table = []
    for t in sorted(truths, key=lambda t: (t["version"], t["mode"])):
        rows = [r for r in srows[t["pid"]] if r["Severity"] == "suspicious"]
        by_check = defaultdict(set)
        for r in rows:
            by_check[r["Check"]].add(int(r["Address"], 16))
        if t["mode"] == "control":
            susp_code = [r for r in crows[t["pid"]] if "marshalled-code" in r["Tags"] and "import-residue" not in r["Tags"] and "image-data" not in r["Tags"]]
            table.append((t["version"], "control", None, len(rows), len(susp_code), [r["Check"] + ":" + r["Name"] for r in rows]))
            continue
        res = {}
        for tech, check in CHECKS:
            if tech == "3.4":
                res[tech] = any(r["Kind"].startswith("marshal") and fname(r) == f"/tmp/{t['tag']}_marshal.py"
                                for r in crows[t["pid"]])
                continue
            want = t.get(tech, {})
            if "skipped" in want:
                res[tech] = None
                continue
            if tech == "1.12":
                exp = {want["function"]}
            elif tech == "2.2":
                exp = {want["type"]}
            elif tech == "2.4":
                exp = {want["sys_modules_base64"], want["hooked_module"]}
            else:
                exp = {want["object"]}
            res[tech] = exp <= by_check[check]
        table.append((t["version"], "poc", res, len(rows), None, None))

    if md:
        print("| Version | " + " | ".join(t for t, _ in CHECKS) + " | detected | control: suspicious findings |")
        print("|---|" + "---|" * len(CHECKS) + "---|---|")
        ctrl = {v: (n, nc, names) for v, m, _, n, nc, names in table if m == "control"}
        for v, m, res, n, _, _ in table:
            if m != "poc":
                continue
            cells = ["✅" if res[t] else ("–" if res[t] is None else "❌") for t, _ in CHECKS]
            det = sum(1 for t, _ in CHECKS if res[t])
            cn, cc, names = ctrl.get(v, (None, None, None))
            print(f"| {v} | " + " | ".join(cells) + f" | {det}/{len(CHECKS)} | {cn} structural, {cc} code |")
    else:
        for row in table:
            print(row)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3], "--md" in sys.argv)

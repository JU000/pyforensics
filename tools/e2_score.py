"""Score E2: per process and object kind, how many of the N deleted markers were recovered.

usage: python tools/e2_score.py results/E2_truth.jsonl results/E2_<t>_freed.csv [--md]

A deleted marker i of kind k counts as recovered when a non-live block (free/virgin/dead)
decodes to that exact object:
  str/ustr/bytes  str or bytes object containing "<tag>_<k>_D<i>_"
  list/tuple      container whose first item resolves to "<tag>_<k>_D<i>"
  code/func       code/function object named "<tag>_<k>_D<i>"
  float/int       object of that type with the exact deleted value
  instance        "Secret" object (count only; attribute values are separate objects)
  dict            dict with ma_used=2 (count only; keys table is a separate allocation)
"(str N)" counts the marker string itself among non-live str objects (content evidence
for containers whose payload is a separate allocation); "(code N)" for func counts the
deleted function's own freed code object (3.10 func_clear() NULLs every function field).
"""

import csv
import json
import re
import struct
import sys
from collections import defaultdict

def value_of(kind, pid, i, label="D"):
    """Re-derive the float/int marker values exactly as scenarios/e2_target.py makes them."""
    if kind == "float":
        return float(f"{pid}.{i:04d}{1 if label == 'L' else 2}")
    return int.from_bytes(struct.pack(">I", pid) + struct.pack(">I", i) + (b"L" if label == "L" else b"D"), "big")


KINDS = ["str", "ustr", "bytes", "dict", "list", "tuple", "float", "int", "code", "func", "instance"]


def main(truth_path, csv_path, md=False):
    truths = [json.loads(line) for line in open(truth_path, encoding="utf-8") if line.strip()]
    rows = list(csv.DictReader(open(csv_path, encoding="utf-8")))
    by_pid = defaultdict(list)
    for r in rows:
        by_pid[int(r["PID"])].append(r)

    table = []
    for t in truths:
        tag, n = t["tag"], t["n"]
        objs = by_pid.get(t["pid"], [])
        dead = [r for r in objs if r["State"] != "live"]
        live = [r for r in objs if r["State"] == "live"]
        res = {}
        for k in KINDS:
            pat = re.compile(re.escape(f"{tag}_{k}_D") + r"(\d+)")
            hit, strings = set(), set()
            for r in dead:
                m = pat.search(r["Preview"])
                if m and r["Type"] == ("code" if k == "func" else "str"):
                    strings.add(int(m.group(1)))
                if k in ("str", "ustr") and r["Type"] == "str" and m:
                    hit.add(int(m.group(1)))
                elif k == "bytes" and r["Type"] == "bytes" and m:
                    hit.add(int(m.group(1)))
                elif k in ("list", "tuple") and r["Type"] == k and m:
                    hit.add(int(m.group(1)))
                elif k == "code" and r["Type"] == "code" and m:
                    hit.add(int(m.group(1)))
                elif k == "func" and r["Type"] == "function" and m:
                    hit.add(int(m.group(1)))
            if k == "float":
                vals = {repr(value_of("float", t["pid"], i)) for i in range(n)}
                hit = {r["Preview"].split()[0] for r in dead if r["Type"] == "float" and r["Preview"].split()[0] in vals}
            elif k == "int":
                vals = {str(value_of("int", t["pid"], i)) for i in range(n)}
                hit = {r["Preview"] for r in dead if r["Type"] == "int" and r["Preview"] in vals}
            elif k == "instance":
                hit = {r["Address"] for r in dead if r["Type"] == "Secret"}
            elif k == "dict":
                hit = {r["Address"] for r in dead if r["Type"] == "dict" and r["Preview"] == "ma_used=2"}
            states = defaultdict(int)
            for r in dead:
                if (k in ("str", "ustr") and r["Type"] == "str" and pat.search(r["Preview"])) or \
                   (k == "float" and r["Type"] == "float" and r["Preview"].split()[0] in hit) or \
                   (k == "int" and r["Type"] == "int" and r["Preview"] in hit):
                    states[r["State"]] += 1
            res[k] = (min(len(hit), n), len(strings), dict(states))
        live_ok = sum(1 for r in live if f"{tag}_str_L" in r["Preview"] and r["Type"] == "str")
        table.append((t["name"], t["version"], n, res, live_ok))

    if md:
        print("| Process | Version | " + " | ".join(KINDS) + " | live str control |")
        print("|---|---|" + "---|" * len(KINDS) + "---|")
        for name, ver, n, res, live_ok in table:
            cells = []
            for k in KINDS:
                h, s, _ = res[k]
                extra = f" (str {s})" if k in ("dict", "list", "tuple", "instance") else                     f" (code {s})" if k == "func" else ""
                cells.append(f"{h}/{n}{extra}")
            print(f"| {name} | {ver} | " + " | ".join(cells) + f" | {live_ok}/{n} |")
    else:
        for name, ver, n, res, live_ok in table:
            print(name, ver, {k: f"{v[0]}/{n} str={v[1]} {v[2]}" for k, v in res.items()}, f"live_str={live_ok}/{n}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], "--md" in sys.argv)

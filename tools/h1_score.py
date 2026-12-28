"""Score scenarios/hooks_target.py against linux.python.hooks output by exact address.

usage: python tools/h1_score.py results/H1_truth.jsonl results/H1_hooks.csv [--md]

A planted hook counts as detected when a *suspicious* finding of the expected check
has the hook's address (id() of the callable, or the C function address).
Control processes give the false-positive count (suspicious findings of any check).
"""

import csv
import json
import sys
from collections import defaultdict


def main(truth_p, hooks_p, md=False):
    truths = [json.loads(x) for x in open(truth_p, encoding="utf-8") if x.strip()]
    rows = defaultdict(list)
    for r in csv.DictReader(open(hooks_p, encoding="utf-8")):
        if r.get("PID"):
            rows[int(r["PID"])].append(r)
    ids = sorted({h["id"] for t in truths for h in t["hooks"]})
    table = []
    for t in sorted(truths, key=lambda t: (t["version"], t["mode"])):
        susp = [r for r in rows[t["pid"]] if r["Severity"] == "suspicious"]
        got = {(r["Check"], int(r["Address"], 16)) for r in susp}
        res = {}
        for h in t["hooks"]:
            res[h["id"]] = None if h["addr"] is None else (h["check"], h["addr"]) in got
        planted = {h["addr"] for h in t["hooks"] if h["addr"]}
        extra = [f'{r["Check"]}:{r["Mechanism"]}' for r in susp if int(r["Address"], 16) not in planted]
        table.append((t["version"], t["mode"], res, len(susp), extra, len(rows[t["pid"]])))
    if not md:
        for row in table:
            print(row)
        return
    print("| Version | " + " | ".join(ids) + " | detected | control: suspicious / info |")
    print("|---|" + "---|" * len(ids) + "---|---|")
    ctrl = {v: (n, total) for v, m, _, n, _, total in table if m == "control"}
    for v, m, res, n, extra, _ in table:
        if m != "poc":
            continue
        cells = ["✅" if res.get(i) else ("–" if res.get(i) is None else "❌") for i in ids]
        applicable = [i for i in ids if res.get(i) is not None]
        det = sum(1 for i in applicable if res[i])
        cn, ct = ctrl.get(v, (None, None))
        print(f"| {v} | " + " | ".join(cells) + f" | {det}/{len(applicable)} | {cn} / {ct - cn if ct is not None else None} |")
    for v, m, res, n, extra, _ in table:
        if extra:
            print(f"\n{v} {m}: suspicious findings beyond the planted hooks: {extra}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], "--md" in sys.argv)

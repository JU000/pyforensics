"""Score python.freed's NT heap rows (Heap column ``ntheap*``) on the W10 dump.

Ground truth: every scenario target ends with ``print(json.dumps(truth))``. The JSON text
is a temporary ``str``; when it is over 512 bytes it is a malloc'd (NT heap) object that is
freed right after the print. The same line was captured into ``results/W10_*truth.jsonl``.
For every process whose truth line makes a large str, the score asks whether a freed
``ntheap*`` str row of that PID decodes to that exact text (the preview holds the first
2048 characters; longer lines are compared on that prefix).

Also reported: every freed ``ntheap*`` row by Heap label and type, and rows of PIDs that are
not Python scenario targets (there should be none: only Python processes are scanned).

usage: python tools/w10_ntheap_score.py results/W10_ntheap_freed.csv results/W10_*truth.jsonl
"""

import ast
import collections
import csv
import json
import sys

LIMIT = 2048
TAIL = " [tail lost: glibc prev_size]"


def decode_preview(p: str):
    p = p.replace("\\\\", "\\")  # Volatility's CSV renderer doubles every backslash
    if p.endswith(TAIL):
        p = p[: -len(TAIL)]
    try:
        v = ast.literal_eval(p)
    except (ValueError, SyntaxError):
        return None
    if isinstance(v, bytes):
        v = v.decode("latin-1")
    return v[:-1] if v.endswith("…") else v


def main(csv_path, truth_paths):
    rows = []
    with open(csv_path, encoding="utf-8") as f:
        lines = [ln for ln in f if not ln.startswith("Volatility 3 Framework")]
    rows = [r for r in csv.DictReader(lines) if r["Heap"].startswith("ntheap")]
    truth = {}
    for tp in truth_paths:
        with open(tp, encoding="utf-8") as f:
            for ln in f:
                ln = ln.rstrip("\r\n")
                if not ln.startswith("{"):
                    continue
                try:
                    pid = json.loads(ln)["pid"]
                except (ValueError, KeyError, TypeError):
                    continue
                truth.setdefault(pid, []).append((tp, ln))
    free = [r for r in rows if r["State"] == "free"]
    print("freed ntheap rows by Heap / Type:",
          dict(collections.Counter((r["Heap"], r["Type"]) for r in free)))
    by_pid = collections.defaultdict(list)
    for r in free:
        by_pid[int(r["PID"])].append(r)

    hit = miss = 0
    per_file = collections.Counter()
    per_file_hit = collections.Counter()
    missed = []
    for pid, items in sorted(truth.items()):
        for tp, ln in items:
            if 40 + len(ln) + 1 <= 512:  # ASCII str header 40 B: pymalloc's, not the heap's
                continue
            key = tp.split("/")[-1].split("\\")[-1]
            per_file[key] += 1
            ok = False
            for r in by_pid.get(pid, []):
                if r["Type"] != "str":
                    continue
                s = decode_preview(r["Preview"])
                if s and (s == ln or (len(s) >= LIMIT and ln.startswith(s))):
                    ok = True
                    break
            if ok:
                hit += 1
                per_file_hit[key] += 1
            else:
                miss += 1
                missed.append((pid, key, len(ln)))
    print(f"own truth JSON recovered as freed ntheap str: {hit}/{hit + miss}")
    for k in sorted(per_file):
        print(f"  {k}: {per_file_hit[k]}/{per_file[k]}")
    for m in missed:
        print("  missed: pid", *m)
    others = sorted({int(r["PID"]) for r in free} - set(truth))
    print("PIDs with freed ntheap rows but no truth line:", others)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])

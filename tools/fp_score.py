"""Count false positives on ordinary programs (lab/guest/more_apps_run.sh, or any dump of clean processes).

usage: python tools/fp_score.py APPS.txt PS.txt STRUCTURAL.csv HOOKS.csv
       python tools/fp_score.py APPS.txt PS.txt --pids     # the PIDs to analyse, children included

APPS.txt has "label pid command" lines, PS.txt is `ps -eo pid,ppid,rss,args`.
Every `suspicious` row of python.structural and python.hooks in a listed process, or in a child of one, is
a false positive. `info` rows are counted but are not false positives.
"""

import csv
import sys
from collections import Counter, defaultdict

csv.field_size_limit(10**9)


def processes(apps_p, ps_p):
    labels = {}
    for line in open(apps_p, encoding="utf-8"):
        parts = line.split()
        if len(parts) >= 2:
            labels[int(parts[1])] = parts[0]
    parent, cmd = {}, {}
    for line in open(ps_p, encoding="utf-8"):
        parts = line.split(None, 3)
        if len(parts) == 4 and parts[0].isdigit():
            parent[int(parts[0])], cmd[int(parts[0])] = int(parts[1]), parts[3].strip()
    out = {}
    for pid in parent:
        up, depth = pid, 0
        while up in parent and up not in labels:
            up, depth = parent[up], depth + 1
        if up in labels:
            out[pid] = labels[up] + ("" if depth == 0 else " (child)")
    return out, cmd


def rows_by_pid(path):
    out = defaultdict(list)
    for r in csv.DictReader(open(path, encoding="utf-8"), escapechar="\\"):
        if (r.get("PID") or "").isdigit():
            out[int(r["PID"])].append(r)
    return out


def main(argv):
    procs, cmd = processes(argv[0], argv[1])
    if argv[2] == "--pids":
        print(" ".join(str(p) for p in sorted(procs)))
        return
    struct, hooks = rows_by_pid(argv[2]), rows_by_pid(argv[3])
    total, seen, why = Counter(), 0, Counter()
    print("| Process | PID | Python | `structural` suspicious | `hooks` suspicious | info rows |")
    print("|---|---|---|---|---|---|")
    for pid, label in sorted(procs.items(), key=lambda kv: (kv[1], kv[0])):
        rows = struct[pid] + hooks[pid]
        if not rows:
            continue  # shells and other programs, or a Python process without a row
        seen += 1
        s = [r for r in struct[pid] if r["Severity"] == "suspicious"]
        h = [r for r in hooks[pid] if r["Severity"] == "suspicious"]
        total["structural"] += len(s)
        total["hooks"] += len(h)
        for r in s:
            why[label, "structural", r["Check"], r["Name"], r["Detail"][:160]] += 1
        for r in h:
            why[label, "hooks", r["Check"], r["Mechanism"], f"{r['Hook']} {r['Origin']} {r['Detail']}"[:160]] += 1
        print(f"| {label} | {pid} | {rows[0]['Version']} | {len(s)} | {len(h)} | "
              f"{sum(r['Severity'] == 'info' for r in rows)} |")
    print(f"\n{seen} processes with rows; false positives: {sum(total.values())} "
          f"(structural {total['structural']}, hooks {total['hooks']})")
    silent = [p for p in procs if not struct[p] and not hooks[p] and "python" in cmd[p].split()[0]]
    if silent:
        print("Python processes without any row: " + ", ".join(f"{procs[p]} {p}" for p in silent))
    if why:
        print("\n## Suspicious rows\n")
        for (label, plugin, *rest), n in sorted(why.items()):
            print(f"- {label}, {plugin}, {n}x: " + " | ".join(rest))


if __name__ == "__main__":
    main(sys.argv[1:])

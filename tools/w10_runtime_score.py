"""Score windows.python.runtime on the w10_all dump against the guest's ground truth.

usage: python tools/w10_runtime_score.py results/W10_runtime.csv results/W10_processes.csv results/W10_base_truth.jsonl
Checks per process: found, version (minor from the interpreter path, micro from the
installer list), build flavour, Python TIDs are OS threads of the process, and for the
baseline processes the exact set of Python thread TIDs.
"""

import csv
import re
import sys

INSTALLED = {"3.8": "3.8.10", "3.9": "3.9.13", "3.10": "3.10.11", "3.11": "3.11.9", "3.12": "3.12.10",
             "3.13": "3.13.17", "3.14": "3.14.10", "3.15": "3.15.2"}


def main(rt_csv, procs_csv, base_jsonl):
    rows = {}
    for r in csv.DictReader(open(rt_csv, encoding="utf-8")):
        rows.setdefault(int(r["PID"]), []).append(r)
    truth = list(csv.DictReader(open(procs_csv, encoding="utf-8-sig")))
    base = {}
    for line in open(base_jsonl, encoding="utf-8"):
        m = re.match(r"pid=(\d+) version=(\S+) exe=(\S+) tids=\[(.*)\]", line.strip())
        if m:
            base[int(m.group(1))] = {int(t) for t in m.group(4).split(",") if t.strip()}
    ok = {"found": 0, "version": 0, "build": 0, "tids_os": 0, "base_exact": 0}
    bad = []
    for t in truth:
        pid = int(t["pid"])
        m = re.search(r"\\py3(\d+)(t?)\\python", t["exe"])
        minor, ft = f"3.{m.group(1)}", t["exe"].lower().endswith("t.exe")
        r = rows.get(pid)
        if not r:
            bad.append((t["name"], "not found"))
            continue
        ok["found"] += 1
        r = r[0]
        if r["Version"] == INSTALLED[minor]:
            ok["version"] += 1
        else:
            bad.append((t["name"], f"version {r['Version']} != {INSTALLED[minor]}"))
        if (r["Build"] == "free-threaded") == ft:
            ok["build"] += 1
        else:
            bad.append((t["name"], f"build {r['Build']}"))
        found = {int(x) for x in r["NativeTIDs"].split(",") if x.strip().isdigit()}
        os_tids = {int(x) for x in t["tids"].split()}
        if found and found <= os_tids:
            ok["tids_os"] += 1
        else:
            bad.append((t["name"], f"tids {sorted(found)} vs os {sorted(os_tids)}"))
        if pid in base:
            if found == base[pid]:
                ok["base_exact"] += 1
            else:
                bad.append((t["name"], f"baseline tids {sorted(found)} != {sorted(base[pid])}"))
    n = len(truth)
    print(f"processes {n}: " + ", ".join(f"{k} {v}/{len(base) if k == 'base_exact' else n}" for k, v in ok.items()))
    for b in bad:
        print("  ", *b)


if __name__ == "__main__":
    main(*sys.argv[1:4])

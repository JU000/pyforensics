"""Score the real-world corpus (lab/guest/real_run.sh): malware loading-chain re-creations
must be detected, real applications must stay quiet.

usage: python tools/rw_score.py results/RW_truth.jsonl results/RW_apps.txt results/RW_ps.txt \
           results/RW_code.csv results/RW_structural.csv results/RW_hooks.csv

Malware process (truth line with role != installer):
  flagged   a *suspicious* structural/hooks finding whose Address is one of the truth ids
            (stage functions, loaded module, Proxy objects)
  listed    only an *info* finding at such an address
  code rows are printed but never count: the truth has no code addresses, and the cookiezlog and
  fshec2 targets compile their own payload, so their process also holds an unattached copy of it.
  (Until 2026-12-24 these rows counted, which is how fshec2 was reported as detected.)
Application / system process: every suspicious structural/hooks finding, and every code row tagged
unattached or marshal stream that is not import-residue / image-data, is a false positive.
"""

import csv
import json
import sys
from collections import defaultdict


def fname(r):  # column was "Filename" before 2026-12-08, now "File" (as in stack/modules)
    return r.get("File", r.get("Filename", ""))


CODE_EVIDENCE = ("unattached",)


def rows_by_pid(path):
    out = defaultdict(list)
    for r in csv.DictReader(open(path, encoding="utf-8")):
        if r.get("PID"):
            out[int(r["PID"])].append(r)
    return out


def code_evidence(rows):
    ev = []
    for r in rows:
        tags = r["Tags"]
        if r["Kind"].startswith("marshal"):
            if "import-residue" not in tags and "image-data" not in tags:
                ev.append(f"marshal:{fname(r)}")
        elif any(t in tags.split(",") for t in CODE_EVIDENCE):
            ev.append(f"code:{r['Name']}@{fname(r)}")
    return ev


def ids_of(t):
    ids = set(t.get("functions", []))
    if "module" in t:
        ids.add(t["module"])
    ids.update((t.get("proxies") or {}).values())
    return ids


def main(truth_p, apps_p, ps_p, code_p, struct_p, hooks_p):
    truths = [json.loads(x) for x in open(truth_p, encoding="utf-8") if x.strip()]
    labels = {}
    for line in open(apps_p, encoding="utf-8"):
        parts = line.split()
        if len(parts) >= 2:
            labels[int(parts[1])] = parts[0]
    code, struct, hooks = rows_by_pid(code_p), rows_by_pid(struct_p), rows_by_pid(hooks_p)
    py_pids = set(code) | set(struct) | set(hooks)
    for line in open(ps_p, encoding="utf-8"):  # children (Jupyter kernel) belong to their app
        parts = line.split()
        if len(parts) >= 3 and parts[0].isdigit() and int(parts[1]) in labels and int(parts[0]) not in labels:
            labels[int(parts[0])] = labels[int(parts[1])] + "-child"

    mal = {t["pid"]: t for t in truths if t.get("role") != "installer"}
    print("## Malware loading chains (re-created)\n")
    print("| Case | Version | PID | structural | hooks | info at the same addresses | code (not scored) | result |")
    print("|---|---|---|---|---|---|---|---|")
    results = defaultdict(int)
    for pid, t in sorted(mal.items(), key=lambda kv: (kv[1]["case"], kv[1].get("version", ""))):
        ids = ids_of(t)
        s = sorted({f"{r['Check']}" for r in struct[pid] if r["Severity"] == "suspicious" and int(r["Address"], 16) in ids})
        h = sorted({f"{r['Check']}:{r['Mechanism']}" for r in hooks[pid] if r["Severity"] == "suspicious" and int(r["Address"], 16) in ids})
        i = sorted({r["Check"] for r in struct[pid] + hooks[pid] if r["Severity"] == "info" and int(r["Address"], 16) in ids})
        c = code_evidence(code[pid])
        ver = t.get("version") or (code[pid][0]["Version"] if code[pid] else "?")
        det = "flagged" if (s or h) else "listed" if i else "missed"
        results[det] += 1
        print(f"| {t['case']} | {ver} | {pid} | {', '.join(s) or '-'} | {', '.join(h) or '-'} | "
              f"{', '.join(i) or '-'} | {'; '.join(sorted(set(c))[:3]) or '-'} | {det} |")
    print("\n" + ", ".join(f"{k}: {results[k]}" for k in ("flagged", "listed", "missed")) + f" of {len(mal)} processes")

    print("\n## Applications and system processes (false positives)\n")
    print("| Process | PID | Version | structural susp. | hooks susp. | code evidence | info rows |")
    print("|---|---|---|---|---|---|---|")
    total = 0
    for pid in sorted(py_pids - set(mal)):
        name = labels.get(pid)
        if name is None:
            if any(t["pid"] == pid for t in truths):
                continue  # w4sp installer (exited before the dump)
            r0 = (code[pid] or struct[pid] or hooks[pid])[0]
            name = f"system:{r0['Process']}"
        ver = (code[pid] or struct[pid] or hooks[pid])[0]["Version"]
        s = [f"{r['Check']}:{r['Name']}" for r in struct[pid] if r["Severity"] == "suspicious"]
        h = [f"{r['Check']}:{r['Mechanism']}" for r in hooks[pid] if r["Severity"] == "suspicious"]
        c = code_evidence(code[pid])
        info = sum(1 for r in struct[pid] + hooks[pid] if r["Severity"] == "info")
        total += len(s) + len(h) + len(c)
        print(f"| {name} | {pid} | {ver} | {len(s)} {s[:3] if s else ''} | {len(h)} {h[:3] if h else ''} | "
              f"{len(c)} {c[:3] if c else ''} | {info} |")
    print(f"\nTotal false positives: {total}")


if __name__ == "__main__":
    main(*sys.argv[1:7])

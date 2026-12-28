"""Score the AI-agent experiment (scenarios/ai_agent_target.py, lab/guest/ai_run.sh).

usage: python tools/ai_score.py results/AI_truth.jsonl results/AI_markers.csv \
           results/AI_code_all.csv PYC_DIR results/AI_freed.csv

For every agent snippet (marker ``<tag>_S<n>``) and the fake secret, per process
(agent driver; for ``kernel`` mode also the kernel):
  raw    marker bytes anywhere in the process (linux.markerscan; upper bound)
  code   a code object dumped by ``linux.python.code --all --dump`` whose constants
         (any nesting) contain the marker -> how it is reported (state, reach, tags)
  text   str/bytes objects holding the marker, from ``linux.python.freed
         --include-live`` (live / freed), i.e. source text, transcripts, outputs
"""

import csv
import json
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "plugins"))
from pyforensics import marshal_fmt  # noqa: E402


def fname(r):  # column was "Filename" before 2026-12-08, now "File" (as in stack/modules)
    return r.get("File", r.get("Filename", ""))



def code_strings(path, ver):
    raw = open(path, "rb").read()[16:]
    try:
        code, _ = marshal_fmt.loads(raw, ver)
    except Exception:  # noqa: BLE001
        return set()
    out = set()
    for c in code.walk():
        for k in c.consts:
            if isinstance(k, str):
                out.add(k)
            elif isinstance(k, (tuple, frozenset)):
                out.update(x for x in k if isinstance(x, str))
    return out


def main(truth_p, markers_p, code_p, pyc_dir, freed_p):
    truths = [json.loads(x) for x in open(truth_p, encoding="utf-8") if x.strip()]
    raw = defaultdict(lambda: defaultdict(list))  # pid -> marker -> [mapping]
    for r in csv.DictReader(open(markers_p, encoding="utf-8")):
        raw[int(r["PID"])][r["Marker"]].append(r["Mapping"] or "anon")
    rows = {}
    for r in csv.DictReader(open(code_p, encoding="utf-8")):
        if r["Kind"] == "code":
            rows[(int(r["PID"]), int(r["Address"], 16))] = r
    codes = defaultdict(list)  # pid -> [(strings, row)]
    for fn in os.listdir(pyc_dir):
        parts = fn.split(".")
        if len(parts) != 5 or parts[2] != "code":
            continue
        pid, addr = int(parts[1]), int(parts[3], 16)
        r = rows.get((pid, addr))
        if r is None:
            continue
        ver = tuple(int(x) for x in r["Version"].split(".")[:2])
        codes[pid].append((code_strings(os.path.join(pyc_dir, fn), ver), r))
    text = defaultdict(list)  # pid -> [(state, type, preview)]
    for r in csv.DictReader(open(freed_p, encoding="utf-8")):
        text[int(r["PID"])].append((r["State"], r["Type"], r["Preview"]))

    def code_hits(pid, marker):
        out = []
        for strs, r in codes[pid]:
            if any(marker in s for s in strs):
                out.append(f"{r['Name']}@{fname(r)}[{r['State']},{r['Reach'] or '-'}"
                           f"{',' + r['Tags'] if r['Tags'] else ''}]")
        return sorted(set(out))

    def text_hits(pid, marker):
        src = f"# {marker}"  # the snippet source starts with this comment line
        live = sum(1 for st, t, p in text[pid] if marker in p and st == "live")
        dead = sum(1 for st, t, p in text[pid] if marker in p and st != "live")
        slive = sum(1 for st, t, p in text[pid] if src in p and st == "live")
        sdead = sum(1 for st, t, p in text[pid] if src in p and st != "live")
        return live, dead, slive, sdead

    print("| Mode | Ver | Process | Item | raw hits | code objects with the marker | str/bytes live / freed "
          "| of which source text live / freed |")
    print("|---|---|---|---|---|---|---|---|")
    for t in truths:
        procs = [("agent", t["pid"])] + ([("kernel", t["kernel_pid"])] if t.get("kernel_pid") else [])
        items = [(f"S{s['n']} {s['kind']}", s["marker"]) for s in t["snippets"]] + [("secret", t["secret"] or f"FAKE-{t['tag']}-SECRET")]
        for role, pid in procs:
            for label, marker in items:
                nraw = len(raw[pid][marker])
                ch = code_hits(pid, marker)
                lv, dd, sl, sd = text_hits(pid, marker)
                print(f"| {t['mode']} | {t['version']} | {role} {pid} | {label} | {nraw} | "
                      f"{'; '.join(ch) or '-'} | {lv} / {dd} | {sl} / {sd} |")


if __name__ == "__main__":
    main(*sys.argv[1:6])

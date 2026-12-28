"""Score python.stack / python.modules / python.objects against inspect_target.py truth.

usage: python tools/inspect_score.py TRUTH.jsonl STACK.csv MODULES.csv OBJECTS.csv [SOURCE.py]
Per interpreter version, counts what the plugins recovered exactly:
  objects  - leaf values at the recorded paths (rendering == the target's repr),
             unset __slots__ absent, live instance counts per class (--instances);
  stack    - the waiting worker frame (TID, function, line) and its locals,
             the main thread's <module> frame line, suspended generator/coroutine
             frames (function, line, locals);
  modules  - listed / kind / tier of the app, run-time and hidden modules, the
             standard-library-name note (3.10+).
"""

import csv
import json
import re
import sys
from collections import defaultdict


def rows(path):
    with open(path, encoding="utf-8") as fh:
        return [r for r in csv.DictReader(fh)]


def main():
    truth_p, stack_p, mod_p, obj_p = sys.argv[1:5]
    src = sys.argv[5] if len(sys.argv) > 5 else "scenarios/inspect_target.py"
    src_lines = open(src, encoding="utf-8").read().splitlines()
    main_line = max(i + 1 for i, l in enumerate(src_lines) if l.strip() == "time.sleep(1)")
    stack, mods, objs = rows(stack_p), rows(mod_p), rows(obj_p)
    total = defaultdict(lambda: [0, 0])
    out = []
    for line in open(truth_p, encoding="utf-8"):
        t = json.loads(line)
        pid, ver = str(t["pid"]), t["version"]
        score = defaultdict(lambda: [0, 0])
        misses = []

        def check(cat, ok, what):
            score[cat][1] += 1
            score[cat][0] += bool(ok)
            if not ok:
                misses.append(f"{cat}: {what}")

        # ---- objects
        o = [r for r in objs if r["PID"] == pid]
        by_path = {}
        for r in o:  # the CSV renderer escapes backslashes
            by_path.setdefault(r["Path"], r["Value"].replace("\\\\", "\\"))
        for path, want in t["values"]:
            # python.objects expands an object once, at the first path reaching it:
            # REGISTRY[1] is AGENT2, a global met earlier (truth of the first dump run).
            path = path.replace("__main__.REGISTRY[1].", "__main__.AGENT2.")
            check("objects.values", by_path.get(path) == want, f"{path} = {by_path.get(path)!r} != {want}")
        for path in t.get("unset_slots", []):
            check("objects.unset_slot", path not in by_path, f"{path} listed")
        for cls, n in t["instances"].items():
            got = len({r["Address"] for r in o if re.fullmatch(rf"__main__\.{cls}<instance \d+>", r["Path"])})
            check("objects.instances", got == n, f"{cls}: {got} != {n}")

        # ---- stack
        s = [r for r in stack if r["PID"] == pid]
        for th in t["threads"]:
            fr = [r for r in s if r["TID"] == str(th["tid"]) and r["Origin"] == "thread"
                  and r["Function"].split(".")[-1] == th["function"] and r["Variable"] == ""]
            check("stack.frame", fr and fr[0]["Line"] == str(th["line"]),
                  f"worker frame {[(r['Function'], r['Line']) for r in fr]} want line {th['line']}")
            if fr:
                loc = {r["Variable"]: r["Value"] for r in s if r["Frame"] == fr[0]["Frame"] and r["Variable"]}
                for k, want in th["locals"].items():
                    check("stack.locals", loc.get(k) == want, f"worker {k} = {loc.get(k)!r} != {want}")
        # main thread: TID == PID on Linux; on Windows it has its own TID, so take the
        # thread that is not one of the target's worker threads
        workers = {str(th["tid"]) for th in t["threads"]}
        mod_frames = [r for r in s if (r["TID"] == pid or r["TID"] not in workers)
                      and r["Origin"] == "thread" and r["Function"] == "<module>" and r["Variable"] == ""]
        check("stack.frame", any(r["Line"] == str(main_line) for r in mod_frames),
              f"main <module> {[r['Line'] for r in mod_frames]} want {main_line}")
        for g in t["suspended"]:
            fr = [r for r in s if r["Origin"].startswith(g["kind"] + ":") and r["Variable"] == ""
                  and r["Function"].split(".")[-1] == g["function"]]
            check("stack.suspended", fr and fr[0]["Line"] == str(g["line"]),
                  f"{g['function']} {[(r['Origin'], r['Line']) for r in fr]} want line {g['line']}")
            if fr:
                loc = {r["Variable"]: r["Value"] for r in s if r["Frame"] == fr[0]["Frame"] and r["Variable"]}
                for k, want in g["locals"].items():
                    check("stack.suspended_locals", loc.get(k) == want, f"{g['function']} {k} = {loc.get(k)!r}")

        # ---- modules
        m = [r for r in mods if r["PID"] == pid]
        for name, want in t["modules"].items():
            hit = [r for r in m if r["Name"] == name and r["Listed"] == ("yes" if want["listed"] else "no")]
            check("modules.found", bool(hit), f"{name} listed={want['listed']} missing")
            if not hit:
                continue
            r = hit[0]
            check("modules.kind", r["Kind"] == want["kind"], f"{name} kind {r['Kind']} != {want['kind']}")
            if "tier" in want:
                check("modules.tier", r["Tier"] == want["tier"], f"{name} tier {r['Tier']} != {want['tier']}")
            if want.get("shadow"):
                check("modules.shadow", "standard-library name" in r["Notes"], f"{name} notes {r['Notes']!r}")

        cats = sorted(score)
        line_out = f"{ver:8s} " + "  ".join(f"{c}={score[c][0]}/{score[c][1]}" for c in cats)
        out.append(line_out)
        for c in cats:
            total[c][0] += score[c][0]
            total[c][1] += score[c][1]
        out.extend(f"    MISS {x}" for x in misses)
    out.append("TOTAL    " + "  ".join(f"{c}={v[0]}/{v[1]}" for c, v in sorted(total.items())))
    print("\n".join(out))


if __name__ == "__main__":
    main()

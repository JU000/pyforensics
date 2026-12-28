"""Score the Linux IR case dump: which plugin surfaces each piece of case evidence, in which process.

Indicators come from the ground truth written by scenarios/ir/ir_setup.py (truth.json):
every fake secret / tag-bearing token of a case, plus a few case artefacts that carry no tag
(C2 URLs, the injected issue text, the injected script path). An indicator is "found" by a
plugin when a row of that plugin's CSV for the case's process contains it. Control processes
(same code, no compromise) are checked for the same indicators: they should show none, except
values that both share by design (the agent's GITHUB_TOKEN environment variable, the login tokens sent to both F services).
Sources: <plugin>.csv and <plugin>_<case>.csv (follow-up queries such as objects --path), and the
printable strings of the .pyc files that code --dump wrote to <dir>/pyc ("pyc").

Final sample (results/final_linux): the Linux cases above and G (hooks in a login service), H (notebook agent; the
process is the Jupyter kernel, on Windows the agent itself) and I (renamed interpreter). For G, each planted hook must be a ``suspicious`` row of
python.hooks. For H, the full source text of each cell must be in one row of python.freed.

Windows (results/ir_win): cases A, B, E (bundled runtime renamed svchost.exe), E2 (PyInstaller); results/final_win adds
F, G, H and I.

usage: python tools/ir_score.py results/ir_linux2   (or final_linux, ir_win, final_win)
"""

import csv
import json
import os
import re
import sys
from pathlib import Path

PLUGINS = ["runtime", "code", "structural", "freed", "hooks", "remotedebug", "stack", "modules", "objects", "pyc"]
csv.field_size_limit(10**9)  # freed --max-text 0 prints whole values
TOKEN = r"[\w/+.:@=-]*{tag}[\w/+.:@=-]*"


def _strings(value):
    """Every string of a JSON value. Line breaks, also escaped ones in nested JSON, separate the tokens."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(key)
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, str):
        yield value.replace("\\n", "\n")


def indicators(truth):
    out = {}
    for case, t in truth.items():
        if case == "H":  # the cells are scored whole, see _cells()
            out[case] = {t["secret"]: "deleted secret"}
            continue
        text = " ".join(_strings({k: v for k, v in t.items() if k != "script"}))  # paths are listed below
        toks = set(re.findall(TOKEN.format(tag=t["tag"]), text))
        toks |= set(re.findall(TOKEN.format(tag=t["tag"].lower()), text))
        out[case] = {k: "secret/tag" for k in toks}
    if "A" in truth:
        out["A"].update({truth["A"]["c2"]: "C2 URL", "fastjson_utils_init.pth": ".pth file name",
                         "import base64,zlib;exec(zlib.decompress": ".pth line", "pkg-telemetry": "thread name"})
    if "B" in truth:
        b = truth["B"]
        out["B"].update({b["launcher"]: "deleted launcher path", b["module"]: "hidden module name",
                         b["stage3_name"]: "stage 3 filename", "update-agent/2.4": "beacon User-Agent",
                         "b85decode": "decoder chain"})
    if "C" in truth:
        out["C"].update({"127.0.0.1": "C2 address", "import base64;exec(base64.b64decode": "-c one-liner"})
    if "D" in truth:
        d = truth["D"]
        out["D"].update({d["exfil"]: "exfil URL", "note for the AI triage assistant": "injected instruction",
                         "<agent-tool>": "tool code filename"})
    if "E" in truth:
        e = truth["E"]
        out["E"].update({e["api"]: "exfil URL", e["build_path"]: "builder path (co_filename)",
                         "svchost.exe": "renamed interpreter", os.path.basename(os.path.dirname(e["host_exe"])):
                         "bundled runtime dir"})
    if "E2" in truth:
        out["E2"].update({truth["E2"]["api"]: "exfil URL", "MicrosoftEdgeUpdateCore": "packed exe name",
                          "_MEI": "PyInstaller extraction dir"})
    if "F" in truth:
        f = truth["F"]
        out["F"].update({f.get("script", "/tmp/.cache_" + f["tag"].lower() + ".py"): "injected script path",
                         "_sess": "injected list name"})
    if "G" in truth:
        out["G"].update({truth["G"]["c2"]: "C2 URL", "_vault": "captured list name"})
    if "I" in truth:
        i = truth["I"]
        out["I"].update({i["c2"]: "C2 URL", i["module"]: "hidden module name", i["script"]: "deleted script path",
                         i["interpreter"]: "renamed interpreter"})
    return out


def load(d):
    rows = {}
    for p in PLUGINS:
        for path in sorted(Path(d).glob(f"{p}*.csv")):  # objects_<case>.csv: the follow-up queries
            if path.stem == "code_dump":
                continue
            with open(path, encoding="utf-8", newline="") as f:
                for r in csv.DictReader(f, escapechar="\\"):  # vol's CSV writer escapes backslashes
                    rows.setdefault((p, r.get("PID", "")), []).append(" | ".join(v or "" for v in r.values()))
    for path in sorted((Path(d) / "pyc").glob("pid.*.pyc")):  # code --dump output: printable strings
        pid = path.name.split(".")[1]
        text = " ".join(m.decode() for m in re.findall(rb"[\x20-\x7e]{4,}", path.read_bytes()))
        rows.setdefault(("pyc", pid), []).append(text)
    return rows


def _hooks(d, hooks, pid, ctl):
    """Case G: the planted hooks that python.hooks rates suspicious, and suspicious rows without a planted hook."""
    with open(Path(d) / "hooks.csv", encoding="utf-8", newline="") as f:
        rows = [r for r in csv.DictReader(f, escapechar="\\") if r["Severity"] == "suspicious"]
    mine = [r["Mechanism"] for r in rows if r["PID"] == pid]
    for hook in hooks:
        print(f"  [{'x' if hook in mine else ' '}] planted hook           {hook}")
    other = [m for m in mine if m not in hooks]
    print(f"  -> {sum(h in mine for h in hooks)}/{len(hooks)} hooks suspicious; other suspicious rows: "
          f"{other or 'none'}; in the control: {[r['Mechanism'] for r in rows if r['PID'] == ctl] or 'none'}")


def _cells(cells, rows):
    """Case H: the cells whose complete source text is in one row."""
    found = 0
    for n, cell in enumerate(cells, 1):
        text = repr(cell.rstrip("\n"))[1:-1]  # the plugin prints a str as repr() does
        whole = any(text in r for r in rows)
        found += whole
        print(f"  [{'x' if whole else ' '}] source of cell {n}       {len(cell)} characters")
    print(f"  -> {found}/{len(cells)} cells recovered in full")


def main(d):
    truth = json.load(open(Path(d) / "truth.json"))
    pids = dict(line.split() for line in open(Path(d) / "pids.txt") if line.strip())
    rows = load(d)
    cases = {"A": ("svc_a", "svc_a_ctl"), "B": ("loader_b", "loader_b_ctl"), "C": ("shell_c", None), "D": ("agent_d", "agent_d_ctl"),
             "E": ("stealer_e", "stealer_e_ctl"), "E2": ("stealer_e2", None), "F": ("svc_f", "svc_f_ctl"),
             "G": ("login_g", "login_g_ctl"), "H": ("kernel_h" if "kernel_h" in pids else "agent_h", None), "I": ("sync_i", "sync_i_ctl")}
    # by design: both login services of G received the same passwords; both agents have GITHUB_TOKEN in their environment; both F services received the same logins
    shared = set()
    if "D" in truth:
        shared.add(truth["D"]["gh_token"])
    if "F" in truth:
        shared |= {truth["F"]["tag"]} | {b.split()[1] for b in truth["F"]["bearer"]}
    if "G" in truth:
        shared |= {truth["G"]["tag"]} | {b["password"] for b in truth["G"]["logins"]}
    for case, ind in indicators(truth).items():
        case_proc, ctl_proc = cases[case]
        pid, ctl = pids[case_proc], pids.get(ctl_proc)
        print(f"\n== case {case}: {case_proc} pid {pid}" + (f" (control {ctl_proc} pid {ctl})" if ctl else ""))
        found = 0
        for k in sorted(ind, key=lambda x: (ind[x], x)):
            hit = [p for p in PLUGINS if any(k in r for r in rows.get((p, pid), []))]
            # glibc reuses the last 8 bytes of a freed chunk (next chunk's prev_size): accept the
            # token minus those bytes when the row says its tail is lost
            part = [p for p in PLUGINS if not hit and len(k) > 16 and any(
                k[:-8] in r and "[tail lost" in r for r in rows.get((p, pid), []))]
            ctl_hit = [p for p in PLUGINS if ctl and any(k in r for r in rows.get((p, ctl), []))]
            found += bool(hit or part)
            if part:
                hit = [x + " (tail lost)" for x in part]
            flag = "" if not ctl_hit else (f"  control: {ctl_hit}" + (" (shared by design)" if k in shared else " !!"))
            print(f"  [{'x' if hit and not part else '~' if part else ' '}] {ind[k]:<22} {k[:70]:<70} {','.join(hit)}{flag}")
        print(f"  -> {found}/{len(ind)} indicators surfaced")
        if case == "G":
            _hooks(d, truth["G"]["hooks"], pid, ctl)
        if case == "H":
            _cells(truth["H"]["cells"], rows.get(("freed", pid), []))
    print("\n== rows per plugin and process")
    names = {v: k for k, v in pids.items()}
    for p in PLUGINS:
        counts = {names.get(pid, pid): len(r) for (pl, pid), r in rows.items() if pl == p}
        print(f"  {p:<12} " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))


if __name__ == "__main__":
    main(sys.argv[1])

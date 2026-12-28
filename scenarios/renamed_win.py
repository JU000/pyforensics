"""Interpreters whose DLL is not called pythonXY.dll (RNW), for the Windows lab VM. Harmless.

    python renamed_win.py SHARE_OUT        (C:\\pyf\\py3XX hold the python.org interpreters)

Copies python.exe, pythonXY.dll and the C runtime of each version to a folder of its own, gives both files other
names, and writes the new DLL name over the old one in the import table of the copied python.exe (same length).
Each copy then runs scenarios/inspect_target.py, and every normal interpreter runs it once as a control.
Every renamed DLL is a file that only one process maps, so no other process holds its pages.

Fixed before the dump was analysed:
  - every process below must be found by python.runtime without options, with its real version;
  - python.stack / modules / objects are scored against the truth with tools/inspect_score.py;
  - python.structural, python.hooks and python.code must rate a renamed process like its control;
  - the result is published whatever it is, and the plugins are not changed between dump and score.
"""

import json
import os
import shutil
import subprocess
import sys
import time

ROOT, WORK, RUN = r"C:\pyf", r"C:\pyf\rn", r"C:\pyf\run_rn"
TARGET = os.path.join(ROOT, "rn_target.py")
CASES = [  # version, exe name, DLL name (as long as pythonXY.dll)
    ("38", "svchost.exe", "msvcore8.dll"),
    ("39", "RuntimeBroker.exe", "python38.dll"),  # a name that states the wrong version
    ("310", "OneDriveUpd.exe", "wlansvc10.dll"),
    ("311", "dllhost.exe", "python312.dll"),  # again the wrong version
    ("312", "taskhostw.exe", "netprof12.dll"),
    ("313", "conhostsvc.exe", "mfcore413.dll"),
    ("314", "SearchIdx.exe", "d3dcomp14.dll"),
    ("315", "ctfmonsvc.exe", "winhttp15.dll"),
]


def build(ver, exe, dll):
    src, dst = os.path.join(ROOT, "py" + ver), os.path.join(WORK, "v" + ver)
    old = f"python{ver}.dll"
    assert len(old) == len(dll), (old, dll)
    os.makedirs(dst)
    shutil.copyfile(os.path.join(src, old), os.path.join(dst, dll))
    for name in os.listdir(src):
        if name.lower().startswith("vcruntime"):
            shutil.copyfile(os.path.join(src, name), os.path.join(dst, name))
    data = open(os.path.join(src, "python.exe"), "rb").read()
    assert data.count(old.encode() + b"\0") == 1, (ver, data.count(old.encode() + b"\0"))
    with open(os.path.join(dst, exe), "wb") as fh:
        fh.write(data.replace(old.encode() + b"\0", dll.encode() + b"\0"))
    return os.path.join(dst, exe)


def start(label, exe, home):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env["PYF_RUN"] = RUN
    if home:
        env["PYTHONHOME"] = home
    out = os.path.join(WORK, label + ".out")
    p = subprocess.Popen([exe, TARGET, label], stdin=subprocess.DEVNULL, stdout=open(out, "wb"),
                         stderr=open(out + ".err", "wb"), env=env, cwd=WORK, creationflags=0x08000000)
    return label, p, out


def truth(out):
    with open(out, encoding="utf-8", errors="replace") as fh:
        return [line for line in fh if line.startswith("{") and line.endswith("}\n")]


def main(share):
    for d in (WORK, RUN):
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    procs = [start("ren_" + v, build(v, exe, dll), os.path.join(ROOT, "py" + v)) for v, exe, dll in CASES]
    procs += [start("ctl_" + v, os.path.join(ROOT, "py" + v, "python.exe"), None) for v, _, _ in CASES]
    end = time.time() + 60
    while time.time() < end and not all(truth(o) for _, _, o in procs):
        time.sleep(0.5)
    ps = []
    for label, p, out in procs:
        ps.append(f"{label} {p.pid} {'running' if p.poll() is None else 'EXITED %s' % p.returncode} {p.args[0]}")
        err = open(out + ".err", encoding="utf-8", errors="replace").read()
        if err:
            ps.append("    " + err[-600:])
    for kind, name in (("ren_", "renamed_truth.jsonl"), ("ctl_", "renamed_ctl_truth.jsonl")):
        with open(os.path.join(share, name), "w", encoding="utf-8", newline="\n") as fh:
            fh.writelines(line for label, _, out in procs if label.startswith(kind) for line in truth(out)[:1])
    ps.append(json.dumps({v: [exe, dll] for v, exe, dll in CASES}))
    with open(os.path.join(share, "renamed_ps.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(ps) + "\n")
    print("\n".join(ps))


if __name__ == "__main__":
    main(sys.argv[1])

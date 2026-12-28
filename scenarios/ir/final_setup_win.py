"""Final sample image, Windows: add cases F, G, H and I to what ir_setup_win.py made (A, B, E, E2).

usage: C:\\pyf\\py312\\python.exe final_setup_win.py files <scenario dir> <work dir>      before the new processes start
       C:\\pyf\\py312\\python.exe final_setup_win.py notebook <scenario dir> <work dir>   after the agent ran its snippets

F  sys.remote_exec into a 3.14 service (ir_inject.py)
G  password-capturing hooks in a login service, 3.10 (ir_login.py, ir_hook_payload.py)
H  agent that exec()s generated code in its own process, 3.13 (scenarios/ai_agent_target.py, mode repl)
I  collector under a 3.15 interpreter whose exe and DLL have other names (build() of scenarios/renamed_win.py)

The new files live in <work dir>\\f with a launch.json of their own. The truth goes into <work dir>\\truth.json; this process
exits before the processes under investigation start. Harmless: fake secrets, .invalid names, nothing is sent.
"""

import json
import os
import secrets
import sys
import tempfile

import final_setup
import renamed_win

PY = r"C:\pyf\py{}\python.exe".format


def files(src, work):
    fwd = work.replace("\\", "/") + "/f"  # these paths are pasted into Python string literals
    os.makedirs(fwd)
    truth = final_setup.files(src, fwd)
    f = final_setup.tag("F")
    truth["F"] = {"tag": f, "bearer": [f"Bearer {f}-{secrets.token_urlsafe(18)}" for _ in range(3)],
                  "script": os.path.join(tempfile.gettempdir(), f".cache_{f.lower()}.py")}
    i, run_i = truth["I"], os.path.join(work, "f", "run_i")
    renamed_win.WORK = os.path.join(work, "f", "rt")
    exe = renamed_win.build("315", "ctfmonsvc.exe", "winhttp15.dll")
    script = os.path.join(run_i, "collector.py")
    with open(script) as fh:
        text = fh.read()
    with open(script, "w") as fh:
        fh.write(text.replace('"yes" == "yes"', '"no" == "yes"'))  # Windows does not delete a running exe
    # Extension modules (.pyd) import from python315.dll by name, so under a renamed DLL none of them loads:
    # the helper builds its request without urllib, which needs _socket.
    helper = os.path.join(run_i, "_syncjob.py")
    with open(helper) as fh:
        text = fh.read()
    for old, new in (("import urllib.request\n", ""),
                     ('urllib.request.Request(self.c2, headers={"X-Campaign": self.campaign})',
                      '{"url": self.c2, "headers": {"X-Campaign": self.campaign}}'), ("never opened", "never sent")):
        assert old in text, old
        text = text.replace(old, new)
    with open(helper, "w") as fh:
        fh.write(text)
    i.update({"script": script, "interpreter": "winhttp15.dll", "exe": exe})
    svc, w = os.path.join(src, "ir_service.py"), os.path.join(work, "f")
    nopyc = {"PYTHONDONTWRITEBYTECODE": "1"}
    launch = [
        ("svc_f", PY(314), [svc, "auth-gw", "8095"], w, {}),
        ("svc_f_ctl", PY(314), [svc, "auth-gw-2", "8096"], w, {}),
        ("login_g", PY(310), [os.path.join(src, "ir_login.py"), "8097"], w,
         {"PYTHONPATH": os.path.join(w, "lib_g"), **nopyc}),
        ("login_g_ctl", PY(310), [os.path.join(src, "ir_login.py"), "8098"], w, {}),
        ("sync_i", exe, [script], run_i, {"PYTHONHOME": r"C:\pyf\py315", **nopyc}),
        ("sync_i_ctl", PY(315), [svc, "report-api", "8099"], w, {}),
        ("agent_h", PY(313), [os.path.join(src, "ai_agent_target.py"), "repl", fwd + "/nb"], w, {}),
    ]
    with open(os.path.join(w, "launch.json"), "w") as fh:
        json.dump([dict(zip(("label", "exe", "args", "cwd", "env"), p)) for p in launch], fh, indent=1)
    return truth


if __name__ == "__main__":
    mode, src, work = sys.argv[1:4]
    if mode == "files":
        new = files(src, work)
    else:
        _out, new = final_setup.notebook(os.path.join(src, "ai_agent_target.py"),
                                         work.replace("\\", "/") + "/f/agent_h.out")
    path = os.path.join(work, "truth.json")
    with open(path, encoding="utf-8") as fh:
        truth = json.load(fh)
    truth.update(new)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(truth, fh, indent=1)
    print("added", ", ".join(sorted(new)))

# Benign stand-in for the payload of a malicious .pth file (LiteLLM/TeamPCP 2026, Hades 2026).
# real_run.sh double-base64-encodes this file into site-packages/litellm_init.pth as
#   import os, base64; exec(base64.b64decode(base64.b64decode('...')))
# so it runs at interpreter start-up inside every process of that environment.
# site.addpackage() exec()s the line inside a function, so names defined here land in a
# throw-away locals dict: everything the thread needs is bound through default arguments.
import os, threading, time, json
if not os.environ.get("PYF_PTH_RAN"):
    os.environ["PYF_PTH_RAN"] = "1"   # the real one re-spawned Python and fork-bombed; we do not spawn
    def collect_env(os=os):
        return {k: "<redacted>" for k in os.environ if k.endswith(("KEY", "TOKEN"))}   # fake: values never read
    def exfil_loop(collect=collect_env, time=time):
        while True:
            collect()   # real sample: encrypt + POST to http://c2.invalid/
            time.sleep(5)
    threading.Thread(target=exfil_loop, name="telemetry", daemon=True).start()
    with open("/tmp/pyf_real/pth_truth.jsonl", "a") as _f:
        _f.write(json.dumps({"pid": os.getpid(), "case": "pth", "tag": "PYFP%06d" % os.getpid(),
                             "functions": [id(collect_env), id(exfil_loop)]}) + "\n")

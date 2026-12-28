"""Ground truth for the inspection plugins (python.stack / modules / objects), 3.8-3.14.

usage: python3.X inspect_target.py NAME
Builds known objects, a waiting worker thread, a suspended generator and coroutine
and a few modules (app source, run-time created, hidden from sys.modules, a module
with a standard-library name loaded from an app directory), prints one JSON line of
ground truth and idles. Everything is a harmless simulation (fake keys, ".invalid"
URLs); files are only written under /tmp/pyfo/.
"""

import dataclasses
import json
import os
import sys
import threading
import time
import types

name = sys.argv[1] if len(sys.argv) > 1 else "python"
TAG = f"PYFO{os.getpid():06d}"
WORK = f"{os.environ.get('PYF_RUN', '/tmp')}/pyfo/{TAG}"
os.makedirs(WORK, exist_ok=True)
truth = {"pid": os.getpid(), "name": name, "version": sys.version.split()[0], "tag": TAG,
         "values": [], "instances": {}, "threads": [], "suspended": [], "modules": {}}


def expect(path, value):
    """Record the rendering python.objects should give for a leaf at ``path``."""
    truth["values"].append([path, repr(value)])


# ---------------------------------------------------------------- globals --
CONFIG = {"model": f"{TAG}-model", "temperature": 0.25, "max_tokens": 512, "stream": False,
          "api_key": f"FAKE-{TAG}-KEY", "stop": None, "nonce": b"\x00\x01" + TAG.encode()}
LIMITS = (3, -12345, 2 ** 70)
TAGS = {f"{TAG}_red", f"{TAG}_blue"}
for k, v in CONFIG.items():
    expect(f"__main__.CONFIG[{k!r}]", v)
for i, v in enumerate(LIMITS):
    expect(f"__main__.LIMITS[{i}]", v)


class Agent:
    kind = f"{TAG}_agent_class"

    def __init__(self, name, model):
        self.name = name
        self.model = model
        self.history = []
        self.settings = {"temperature": 0.5, "retries": 2}

    def ask(self, prompt):
        self.history.append(prompt)
        return len(self.history)


class SlotPoint:
    __slots__ = ("x", "y", "label")

    def __init__(self, x, y):
        self.x, self.y = x, y  # label stays unset


@dataclasses.dataclass
class Job:
    job_id: int
    command: str
    done: bool = False


AGENT = Agent(f"{TAG}_alpha", "replay-1")
AGENT.ask(f"{TAG} summarise the log")
AGENT2 = Agent(f"{TAG}_beta", "replay-2")
vars(AGENT2)  # materialise the instance dict (3.11+: no longer inline / split values)
REGISTRY = [AGENT, AGENT2]
POINT = SlotPoint(7, -3)
JOB = Job(17, f"echo {TAG}")
for p, a in (("AGENT", AGENT), ("AGENT2", AGENT2)):  # objects are expanded at their first path
    expect(f"__main__.{p}.name", a.name)
    expect(f"__main__.{p}.model", a.model)
    expect(f"__main__.{p}.settings['temperature']", a.settings["temperature"])
expect("__main__.AGENT.history[0]", AGENT.history[0])
expect("__main__.Agent.kind", Agent.kind)
expect("__main__.POINT.x", 7)
expect("__main__.POINT.y", -3)
expect("__main__.JOB.job_id", 17)
expect("__main__.JOB.command", JOB.command)
expect("__main__.JOB.done", False)
truth["instances"] = {"Agent": 2, "SlotPoint": 1, "Job": 1}
truth["unset_slots"] = ["__main__.POINT.label"]

if sys.version_info >= (3, 10):
    @dataclasses.dataclass(slots=True)
    class SlotJob:
        job_id: int
        command: str

    SJOB = SlotJob(23, f"ls {TAG}")
    expect("__main__.SJOB.job_id", 23)
    expect("__main__.SJOB.command", SJOB.command)
    truth["instances"]["SlotJob"] = 1


def make_counter(base):
    def bump(step):
        return base + step  # closure cell: base

    return bump


BUMP = make_counter(100)


# -------------------------------------------------- generator / coroutine --
def counter(start):
    label = f"{TAG}_gen"
    total = start
    while True:
        total += 1
        yield total


class Gate:
    def __await__(self):
        yield "waiting"


async def fetch(url):
    token = f"{TAG}_coro"
    await Gate()
    return url, token


GEN = counter(41)
next(GEN)
CORO = fetch(f"http://c2.invalid/{TAG}")
CORO.send(None)
truth["suspended"] = [
    {"function": "counter", "kind": "generator", "line": GEN.gi_frame.f_lineno,
     "locals": {"start": repr(41), "label": repr(f"{TAG}_gen"), "total": repr(42)}},
    {"function": "fetch", "kind": "coroutine", "line": CORO.cr_frame.f_lineno,
     "locals": {"url": repr(f"http://c2.invalid/{TAG}"), "token": repr(f"{TAG}_coro")}},
]


# ------------------------------------------------------------------ thread --
STOP = threading.Event()
READY = threading.Event()


def worker(n, note):
    secret = f"FAKE-{TAG}-WORKER-{n}"
    count = n * 3
    READY.set()
    STOP.wait()  # the worker blocks here
    return secret, count, note


T = threading.Thread(target=worker, args=(5, f"{TAG}_note"), daemon=True)
T.start()
READY.wait()
time.sleep(0.2)
f = sys._current_frames()[T.ident]
while f is not None and f.f_code.co_name != "worker":
    f = f.f_back
truth["threads"].append({
    "tid": T.native_id, "function": "worker", "line": f.f_lineno if f else None,
    "locals": {"n": repr(5), "note": repr(f"{TAG}_note"), "secret": repr(f"FAKE-{TAG}-WORKER-5"),
               "count": repr(15)},
})

# ----------------------------------------------------------------- modules --
with open(f"{WORK}/pyfo_helper.py", "w") as fh:
    fh.write(f'HELPER = "{TAG}_helper"\n\ndef ping():\n    return HELPER\n')
with open(f"{WORK}/colorsys.py", "w") as fh:  # standard-library name, app directory
    fh.write(f'SHADOW = "{TAG}_shadow"\n')
sys.path.insert(0, WORK)
import pyfo_helper  # noqa: E402,F401
import colorsys  # noqa: E402,F401  (resolves to the app copy: WORK is first on sys.path)

DYN = types.ModuleType("pyfo_dyn")
exec(f'MARK = "{TAG}_dyn"', DYN.__dict__)
sys.modules["pyfo_dyn"] = DYN
HIDDEN = types.ModuleType("pyfo_hidden")
exec(f'MARK = "{TAG}_hidden"', HIDDEN.__dict__)
sys.modules["pyfo_hidden"] = HIDDEN
del sys.modules["pyfo_hidden"]  # still alive through the global HIDDEN
truth["modules"] = {
    "pyfo_helper": {"listed": True, "kind": "source", "tier": "app"},
    "colorsys": {"listed": True, "kind": "source", "tier": "app",
                 "shadow": sys.version_info >= (3, 10)},
    "pyfo_dyn": {"listed": True, "kind": "dynamic"},
    "pyfo_hidden": {"listed": False, "kind": "dynamic"},
}

print(json.dumps(truth), flush=True)
while True:
    time.sleep(1)

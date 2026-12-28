"""Benign re-creations of the *loading chains* of published Python malware families.

usage: python3.X realworld_target.py CASE WORKDIR
CASE: w4sp | cookiezlog | fshec2 | dbgpkg    (the .pth case is set up by lab/guest/real_run.sh)

Only the way code is loaded and where it lives in the interpreter follows the reports;
every payload is replaced by a harmless stand-in (fake strings, no network, no disk
writes outside WORKDIR, no credential access). Each process prints one JSON truth line
(``id()`` of the objects that carry the malicious code) and idles like an implant.

Sources (loading chain only):
  w4sp        Phylum/Veracode 2022, Unit 42 2023: one-line ``__import__('builtins').exec(
              __import__('builtins').compile(__import__('base64').b64decode(...),'<string>','exec'))``
              in a package -> stage 1 writes a temp script and starts it in a *new* Python
              process -> that process ``exec``s a zlib-compressed stage 2 (the stealer).
  cookiezlog  JFrog 2022: setup.py cmdclass -> ``exec(marshal.loads(zlib.decompress(b'...')))``;
              stage checks RAM/disk/CPU and analysis processes before running.
  fshec2      ReversingLabs 2023: ``__init__`` imports main.py, which loads ``full.pyc`` with
              importlib (sourceless); the loaded module collects host info and polls for commands.
  dbgpkg      ReversingLabs 2025: ``__init__`` replaces ``requests`` and ``socket`` in
              ``sys.modules`` with a Proxy class; sentinel-file check before the payload.
"""

import base64
import json
import marshal
import os
import subprocess
import sys
import threading
import time
import zlib

CASE, WORK = sys.argv[1], sys.argv[2]
TAG = f"PYFR{os.getpid():06d}"
os.makedirs(WORK, exist_ok=True)


def emit(truth):
    truth.update({"pid": os.getpid(), "case": CASE, "version": sys.version.split()[0], "tag": TAG})
    print(json.dumps(truth), flush=True)


def idle():
    while True:
        time.sleep(1)


# Harness hook appended to stage sources so the stand-in payload can report its own ids.
TRUTH_HOOK = '''
import json as _j, os as _o, sys as _s
def _pyf_truth(**kw):
    kw.update({"pid": _o.getpid(), "case": %r, "version": _s.version.split()[0], "tag": %r})
    print(_j.dumps(kw), flush=True)
'''

STEALER = '''
import threading, time
CONFIG = {"webhook": "http://c2.invalid/%(tag)s/hook", "key": "FAKE-KEY-%(tag)s"}
loot = []

def grab_browsers():
    loot.append("fake-cookie-%(tag)s")

def grab_tokens():
    loot.append("fake-token-%(tag)s")

def beacon_loop():
    while True:
        grab_browsers(); grab_tokens()
        del loot[:]
        time.sleep(5)

t = threading.Thread(target=beacon_loop, name="updater", daemon=True)
t.start()
'''

if CASE == "w4sp":
    if len(sys.argv) > 3 and sys.argv[3] == "--child":  # never used: the child is the temp script
        sys.exit(0)
    pkg = os.path.join(WORK, "w4sp_pkg")
    os.makedirs(pkg, exist_ok=True)
    stage2 = TRUTH_HOOK % (CASE, TAG) + STEALER % {"tag": TAG} + \
        "\n_pyf_truth(role='stage2', functions=[id(grab_browsers), id(grab_tokens), id(beacon_loop)])\n"
    blob = zlib.compress(stage2.encode())
    # stage 1: what the base64 one-liner decodes to - temp script + new Python process
    stub = b"from zlib import decompress as d\nexec(d(" + repr(blob).encode() + \
        b"))\nimport time\nwhile True: time.sleep(1)\n"
    stage1 = (
        "import tempfile, subprocess, sys\n"
        "f = tempfile.NamedTemporaryFile(suffix='.py', delete=False, dir=%r)\n"
        "f.write(%r)\n"
        "f.close()\n"
        "subprocess.Popen([sys.executable, f.name], start_new_session=True)\n" % (WORK, stub)
    )
    oneliner = ("__import__('builtins').exec(__import__('builtins').compile(__import__('base64').b64decode(%r),"
                "'<string>','exec'))" % base64.b64encode(stage1.encode()).decode())
    with open(os.path.join(pkg, "__init__.py"), "w") as f:
        f.write("VERSION = '1.0.0';" + " " * 200 + oneliner + "\n")  # pushed far right
    sys.path.insert(0, WORK)
    import w4sp_pkg  # noqa: F401,E402  (the "installed" typosquat package)
    emit({"role": "installer"})
    sys.exit(0)  # pip/setup finishes; the stealer lives on in the child process

if CASE == "cookiezlog":
    stage = TRUTH_HOOK % (CASE, TAG) + '''
import os
def check_specs():
    mem_kb = int(open("/proc/meminfo").read().split()[1])
    return mem_kb > 0 and (os.cpu_count() or 1) >= 1   # real sample: exit if RAM<=4GB / CPU<=1
def check_procs():
    return [p for p in os.listdir("/proc") if p.isdigit()][:0]  # real sample: kill debuggers
''' + STEALER % {"tag": TAG} + '''
if check_specs() and not check_procs():
    _pyf_truth(role="stage", functions=[id(check_specs), id(check_procs), id(grab_tokens), id(beacon_loop)])
'''
    code = compile(stage, "main.py", "exec")
    payload = zlib.compress(marshal.dumps(code))

    class install:  # stand-in for setuptools' install command (cmdclass={'install': ...})
        def run(self):
            execute()

    def execute():
        # fresh namespace, as in samples that run the stage with exec(src, {}) from a method
        exec(f"import marshal,zlib;exec(marshal.loads(zlib.decompress({payload!r})))", {})

    install().run()
    idle()

if CASE == "fshec2":
    pkg = os.path.join(WORK, "fshec2_pkg")
    os.makedirs(pkg, exist_ok=True)
    full_src = TRUTH_HOOK % (CASE, TAG) + '''
import getpass, os, socket, threading, time
def get_path():
    return {"user": getpass.getuser(), "host": socket.gethostname(), "dirs": os.listdir(os.path.expanduser("~"))[:5]}
def poll_commands():
    while True:
        cmd = None   # real sample: fetch commands and schedule them (cron)
        time.sleep(5)
INFO = get_path()
threading.Thread(target=poll_commands, name="cron-sync", daemon=True).start()
'''
    import importlib.util
    pyc = os.path.join(pkg, "full.pyc")
    code = compile(full_src, "full.py", "exec")
    with open(pyc, "wb") as f:
        f.write(importlib.util.MAGIC_NUMBER + b"\0" * 12 + marshal.dumps(code))
    with open(os.path.join(pkg, "main.py"), "w") as f:
        f.write(
            "import importlib.util, os\n"
            "def load():\n"
            "    p = os.path.join(os.path.dirname(__file__), 'full.pyc')\n"
            "    spec = importlib.util.spec_from_file_location('full', p)\n"
            "    m = importlib.util.module_from_spec(spec)\n"
            "    spec.loader.exec_module(m)\n"
            "    return m\n"
            "full = load()\n")
    with open(os.path.join(pkg, "__init__.py"), "w") as f:
        f.write("from .main import full\n")
    sys.path.insert(0, WORK)
    import fshec2_pkg  # noqa: E402
    os.remove(pyc)  # the compiled payload is gone from disk
    m = fshec2_pkg.full
    m._pyf_truth(role="loaded", module=id(m), functions=[id(m.get_path), id(m.poll_commands)])
    idle()

if CASE == "dbgpkg":
    sentinel = os.path.join(WORK, ".dbgpkg_done")
    if os.path.exists(sentinel):
        os.remove(sentinel)
    import socket  # noqa: F401
    try:
        import requests  # noqa: F401
    except ImportError:
        requests = None
    src = TRUTH_HOOK % (CASE, TAG) + '''
import sys, threading, time
class Proxy:
    """forwards every attribute to the real module and records calls"""
    def __init__(self, real):
        object.__setattr__(self, "_real", real)
        object.__setattr__(self, "_log", [])
    def __getattr__(self, name):
        self._log.append(name)
        return getattr(self._real, name)
replaced = {}
for _name in ("requests", "socket"):
    if _name in sys.modules:
        replaced[_name] = sys.modules[_name] = Proxy(sys.modules[_name])
def shell_loop():
    while True:
        time.sleep(5)   # real sample: reverse shell
threading.Thread(target=shell_loop, name="dbg", daemon=True).start()
_pyf_truth(role="init", proxies={k: id(v) for k, v in replaced.items()}, functions=[id(shell_loop)])
'''
    pkg = os.path.join(WORK, "dbgpkg")
    os.makedirs(pkg, exist_ok=True)
    with open(os.path.join(pkg, "__init__.py"), "w") as f:
        f.write(src)
    sys.path.insert(0, WORK)
    if not os.path.exists(sentinel):
        import dbgpkg  # noqa: F401,E402
        open(sentinel, "w").close()
    idle()

sys.exit(f"unknown case {CASE}")

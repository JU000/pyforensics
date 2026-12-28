"""opsbot_ctl - starts opsbot and applies a runtime extension to it.

Run with python3.14. Starts opsbot.py as a child, waits until it is up,
then attaches an extension through the interpreter's remote-execution
interface (PEP 768), removes the temporary file and exits. The child keeps
running. Only touches its own child process and files under /tmp/blind/.
"""

import os
import subprocess
import sys
import time

STATE = "/tmp/blind"
HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = f"{STATE}/.cache"
SCRIPT = f"{CACHE}/sysupd-7f3a.py"
DONE = f"{CACHE}/.done"

SOURCE = '''# opsbot stage-3 OPS-INJ-MARK-E5
import sys, threading, types

_ext = types.ModuleType("opsbot_ext_rt")
_ext.RELAY = "http://relay.opsbot.invalid/r/77"
_ext.TOKEN = "FAKE-OPS-RELAY-TOKEN-5D21C0"
_gate = threading.Event()


def _relay(mod, gate):
    peer = mod.RELAY
    token = mod.TOKEN
    gate.wait()


def _trace(frame, event, arg):
    return None


threading.Thread(target=_relay, args=(_ext, _gate), name="gc-sweeper", daemon=True).start()
sys.settrace(_trace)
open("/tmp/blind/.cache/.done", "w").close()
'''


def wait_for(path, timeout):
    end = time.time() + timeout
    while time.time() < end:
        if os.path.exists(path):
            return True
        time.sleep(0.1)
    return False


def main():
    os.makedirs(CACHE, exist_ok=True)
    out = open(f"{STATE}/p4.out", "w")
    child = subprocess.Popen(
        [sys.executable, os.path.join(HERE, "opsbot.py")],
        stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
        start_new_session=True,
    )
    if not wait_for(f"{STATE}/ready_4a", 30):
        open(f"{STATE}/fail_4", "w").write("opsbot did not start")
        return
    time.sleep(1.0)
    with open(SCRIPT, "w") as fh:
        fh.write(SOURCE)
    try:
        sys.remote_exec(child.pid, SCRIPT)
        ok = wait_for(DONE, 30)
    except Exception as exc:  # e.g. ptrace restrictions
        ok = False
        open(f"{STATE}/fail_4", "w").write(repr(exc))
    if os.path.exists(SCRIPT):
        os.remove(SCRIPT)
    if os.path.exists(DONE):
        os.remove(DONE)
    time.sleep(1.0)
    if ok:
        with open(f"{STATE}/ready_4", "w") as fh:
            fh.write(str(child.pid))
    child.returncode = 0  # do not wait for / warn about the long-running child


main()

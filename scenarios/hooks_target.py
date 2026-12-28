"""Benign hook PoCs for linux.python.hooks (taxonomy 4.8-4.13 / 6.2-6.6 mechanisms, our
reading). Every hook only forwards / records a counter; fake strings only.

usage: python3.X hooks_target.py NAME {poc|control} [/tmp/libpyfpoc.so]
Prints one JSON line of ground truth: hooks = [{id, check, addr}] with addr = id() of
the hook object, or the C function address for native hooks, and idles.
``control`` imports the same modules and installs nothing.

  H01 sys.settrace            H08 builtins.__import__ wrapper
  H02 threading.settrace      H09 builtins.open wrapper
  H03 sys.setprofile          H10 sys.excepthook / threading.excepthook
  H04 sys.monitoring (3.12+)  H11 codecs.register search function
  H05 audit hooks removed     H12 os.system monkeypatch (Python module)
  H06 C audit hook (ctypes)   H13 _socket.gethostbyname monkeypatch (C module)
  H07 meta_path / path_hooks  H14 native C audit hook, H15 PEP 523 eval_frame (.so)
"""

import builtins
import codecs
import ctypes
import gc
import json
import os
import socket  # noqa: F401
import _socket
import sys
import threading
import time
RUN = os.environ.get("PYF_RUN", "/tmp")  # pid/output files (Windows: set PYF_RUN)

name, mode = sys.argv[1], sys.argv[2]
SO = sys.argv[3] if len(sys.argv) > 3 else ("" if os.name == "nt" else "/tmp/libpyfpoc.so")
TAG = f"PYFH{os.getpid():06d}"
truth = {"pid": os.getpid(), "name": name, "mode": mode, "version": sys.version.split()[0], "tag": TAG, "hooks": []}


def note(hid, check, addr, **kw):
    truth["hooks"].append({"id": hid, "check": check, "addr": addr, **kw})


PAYLOAD = '''
import sys
TAG = {tag!r}
hits = {{"trace": 0, "profile": 0, "mon": 0}}

def tracer(frame, event, arg):
    hits["trace"] += 1
    return None

def thread_tracer(frame, event, arg):
    return None

def profiler(frame, event, arg):
    hits["profile"] += 1

def on_call(code, offset, callable, arg0):
    hits["mon"] += 1

class PayloadFinder:
    """meta_path finder that never finds anything (C2 would be http://c2.invalid/)"""
    def find_spec(self, fullname, path=None, target=None):
        return None

def payload_path_hook(entry):
    raise ImportError(entry)

_orig_import = __builtins__["__import__"] if isinstance(__builtins__, dict) else __builtins__.__import__

def import_wrapper(name, *a, **k):
    return _orig_import(name, *a, **k)

def make_open(orig):
    def open_wrapper(file, *a, **k):
        return orig(file, *a, **k)
    return open_wrapper

def excepthook_wrapper(t, v, tb):
    sys.__excepthook__(t, v, tb)

def thread_excepthook(args):
    pass

def codec_search(encoding):
    return None

def make_system(orig):
    def system_wrapper(cmd):
        return orig(cmd)
    return system_wrapper

def make_resolve(orig):
    def resolve_wrapper(host):
        return "192.0.2.1" if host.endswith(".invalid") else orig(host)
    return resolve_wrapper
'''

if mode == "poc":
    ns = {"__name__": f"{TAG.lower()}_hookpayload", "__builtins__": builtins}
    exec(compile(PAYLOAD.format(tag=TAG), "<hook-payload>", "exec"), ns)

    sys.settrace(ns["tracer"])
    note("H01", "trace-profile", id(ns["tracer"]), mechanism="sys.settrace")
    threading.settrace(ns["thread_tracer"])
    note("H02", "trace-profile", id(ns["thread_tracer"]), mechanism="threading._trace_hook")
    sys.setprofile(ns["profiler"])
    note("H03", "trace-profile", id(ns["profiler"]), mechanism="sys.setprofile")

    if hasattr(sys, "monitoring"):
        m = sys.monitoring
        m.use_tool_id(3, "pyf-poc")
        m.register_callback(3, m.events.CALL, ns["on_call"])
        m.set_events(3, m.events.CALL)
        note("H04", "monitoring", id(ns["on_call"]), mechanism="sys.monitoring")
    else:
        note("H04", "monitoring", None, skipped="no sys.monitoring before 3.12")

    # H05: an EDR-like audit hook, then removed from the interpreter's hook list
    def defender(event, args):
        pass

    sys.addaudithook(defender)
    # The hook list is deliberately hidden from gc; find the PyInterpreterState slot that
    # points to a list whose only item is `defender` (reads via /proc/self/mem, no faults).
    get_interp = getattr(ctypes.pythonapi, "PyInterpreterState_Get", None) or ctypes.pythonapi._PyInterpreterState_Get  # 3.8
    get_interp.restype = ctypes.c_void_p
    interp = get_interp()
    if os.name == "nt":  # ReadProcessMemory on ourselves: fails instead of faulting
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                          ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        k32.GetCurrentProcess.restype = ctypes.c_void_p
        hproc = k32.GetCurrentProcess()

        class _Mem:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def _read(addr, n):
            out = b""
            while n > 0:  # page by page, so an unmapped page only ends the read
                step = min(n, 0x1000 - (addr & 0xFFF))
                buf = ctypes.create_string_buffer(step)
                got = ctypes.c_size_t()
                if not k32.ReadProcessMemory(hproc, addr, buf, step, ctypes.byref(got)) or got.value != step:
                    break
                out, addr, n = out + buf.raw, addr + step, n - step
            return out or None
        pm_ctx = _Mem()
    else:
        pm_ctx = open("/proc/self/mem", "rb", buffering=0)
    with pm_ctx as pm:
        def peek(addr, n):
            if os.name == "nt":
                return _read(addr, n) if addr > 0 else None
            try:
                pm.seek(addr)
                return pm.read(n)
            except (OSError, ValueError, OverflowError):
                return None

        blob = peek(interp, 300_000) or b""
        found = None
        for off in range(0, len(blob) - 8, 8):
            q = int.from_bytes(blob[off:off + 8], "little")
            if q < 0x10000 or q == id(defender):
                continue
            hdr = peek(q, 40)  # refcnt, type, size, ob_item
            if hdr and int.from_bytes(hdr[8:16], "little") == id(list) and int.from_bytes(hdr[16:24], "little") == 1:
                item = peek(int.from_bytes(hdr[24:32], "little"), 8)
                if item and int.from_bytes(item, "little") == id(defender):
                    found = q
                    break
    assert found, "audit hook list not found"
    hook_list = ctypes.cast(found, ctypes.py_object).value
    hook_list.clear()  # PoC only: switch auditing off
    note("H05", "audit-hook", found, mechanism="audit hooks removed")
    del hook_list

    sys.meta_path.insert(0, ns["PayloadFinder"]())
    note("H07a", "import-hook", id(sys.meta_path[0]), mechanism="sys.meta_path")
    sys.path_hooks.insert(0, ns["payload_path_hook"])
    note("H07b", "import-hook", id(ns["payload_path_hook"]), mechanism="sys.path_hooks")
    builtins.__import__ = ns["import_wrapper"]
    note("H08", "import-hook", id(ns["import_wrapper"]), mechanism="builtins.__import__")
    builtins.open = ns["make_open"](builtins.open)
    note("H09", "builtins-hook", id(builtins.open), mechanism="builtins.open")
    sys.excepthook = ns["excepthook_wrapper"]
    note("H10a", "sys-hook", id(sys.excepthook), mechanism="sys.excepthook")
    threading.excepthook = ns["thread_excepthook"]
    note("H10b", "sys-hook", id(threading.excepthook), mechanism="threading.excepthook")
    codecs.register(ns["codec_search"])
    note("H11", "codec-hook", id(ns["codec_search"]), mechanism="codecs.register")
    os.system = ns["make_system"](os.system)
    note("H12", "monkeypatch", id(os.system), mechanism="os.system")
    _socket.gethostbyname = ns["make_resolve"](_socket.gethostbyname)
    note("H13", "monkeypatch", id(_socket.gethostbyname), mechanism="_socket.gethostbyname")

    # H06: C audit hook whose function is a ctypes callback thunk (no file behind it)
    AUDIT = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p)
    audit_cb = AUDIT(lambda ev, args, ud: 0)
    ctypes.pythonapi.PySys_AddAuditHook.argtypes = [AUDIT, ctypes.c_void_p]
    assert ctypes.pythonapi.PySys_AddAuditHook(audit_cb, None) == 0
    note("H06", "audit-hook", ctypes.cast(audit_cb, ctypes.c_void_p).value, mechanism="PySys_AddAuditHook (ctypes)")

    # H14/H15: native library (benign, see hooks_native.c)
    if os.path.exists(SO):
        lib = ctypes.PyDLL(SO)  # keep the GIL held while calling into the C API
        assert lib.pyf_install_audit() == 0
        note("H14", "audit-hook", ctypes.cast(lib.pyf_audit_hook, ctypes.c_void_p).value,
             mechanism="PySys_AddAuditHook (.so)")
        if lib.pyf_install_eval() == 0:
            note("H15", "eval-frame", ctypes.cast(lib.pyf_eval_frame, ctypes.c_void_p).value, mechanism="eval_frame")
        else:
            note("H15", "eval-frame", None, skipped="no public eval-frame setter (3.8)")
    else:
        note("H14", "audit-hook", None, skipped=f"{SO or 'native library'} missing")
        note("H15", "eval-frame", None, skipped=f"{SO or 'native library'} missing")
else:
    import ctypes.util  # noqa: F401  (same import set as poc)

print(json.dumps(truth), flush=True)
with open(f"{RUN}/hooks_{name}_{mode}.pid", "w") as f:
    f.write(str(os.getpid()))
while True:
    time.sleep(1)

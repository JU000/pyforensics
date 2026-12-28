"""Benign re-implementations of evasion techniques from the Hala Ali (2026) taxonomy
that the existing Python-runtime plugins miss (our reading of the technique names;
taxonomy_text_target.py follows the text).

usage: python3.X taxonomy_target.py NAME {poc|control}
Prints one JSON line of ground truth (object addresses = id()) and idles.
Payloads only hold fake strings ("http://c2.invalid/...", fake keys); nothing
touches the network or the disk. ``control`` imports the same modules and does
none of the tricks (false-positive baseline).

  1.12 Dict-Only Execution    payload exec'd into a bare dict, never a module
  1.15 Finalizer Resurrection object whose __del__ stores itself again
  2.1  Type Pointer Swap      module object whose ob_type is overwritten (ctypes)
                              with an unrelated, layout-compatible class
  2.2  Type Name Spoofing     class renamed to "function", __module__ "builtins"
  2.3  Custom Type Mimicry    ModuleType subclass holding the payload, kept out
                              of sys.modules
  2.4  Namespace Substitution sys.modules["base64"] replaced by a namespace object;
                              a registered module whose __builtins__ is a fake dict
  3.4  Marshal Serialization  marshalled payload kept and executed
"""

import base64  # noqa: F401  (replaced in sys.modules by 2.4)
import ctypes
import gc
import json
import marshal
import os
import sys
import time
import types
RUN = os.environ.get("PYF_RUN", "/tmp")  # pid/output files (Windows: set PYF_RUN)

name, mode = sys.argv[1], sys.argv[2]
TAG = f"PYFT{os.getpid():06d}"
truth = {"pid": os.getpid(), "name": name, "mode": mode, "version": sys.version.split()[0], "tag": TAG}

PAYLOAD = f'''
MARKER = "{TAG}_%s"
def beacon():
    return "http://c2.invalid/%s/" + MARKER
'''

if mode == "poc":
    # 1.12 Dict-Only Execution
    ns_112 = {"__builtins__": __builtins__}
    exec(compile(PAYLOAD % ("1_12", "dictonly"), "<dictonly>", "exec"), ns_112)
    truth["1.12"] = {"function": id(ns_112["beacon"]), "globals": id(ns_112)}

    # 1.15 Finalizer Resurrection
    _graveyard = []

    class Phoenix:
        def __init__(self):
            self.payload = f"{TAG}_1_15 http://c2.invalid/phoenix"

        def __del__(self):
            _graveyard.append(self)  # come back to life

    p = Phoenix()
    truth["1.15"] = {"object": id(p)}
    del p
    gc.collect()
    assert len(_graveyard) == 1

    # 2.1 Type Pointer Swap
    evil = types.ModuleType(f"{TAG.lower()}_swap_2_1")
    exec(compile(PAYLOAD % ("2_1", "swap"), f"/tmp/{TAG}_swap.py", "exec"), evil.__dict__)

    # The fake type's slots must cover only the module's object pointers, because the GC
    # traverses them: md_dict, md_def, md_state, md_weaklist, md_name up to 3.14 (same size
    # as a module object); 3.15 reorders the struct (md_dict, md_state, md_weaklist, md_name,
    # then non-object fields) and grows it to 104 bytes, so four slots and a smaller type.
    if sys.version_info >= (3, 15):
        class Config:
            __slots__ = ("a", "b", "c", "d")
    else:
        class Config:
            __slots__ = ("a", "b", "c", "d", "e")

    if Config.__basicsize__ == types.ModuleType.__basicsize__ or sys.version_info >= (3, 15):
        ctypes.pythonapi.Py_IncRef(ctypes.py_object(Config))
        ctypes.c_void_p.from_address(id(evil) + 8).value = id(Config)  # PyObject.ob_type (PoC only)
        truth["2.1"] = {"object": id(evil), "fake_type": id(Config), "claimed": type(evil).__name__}
    else:
        truth["2.1"] = {"skipped": f"basicsize {Config.__basicsize__} != {types.ModuleType.__basicsize__}"}

    # 2.2 Type Name Spoofing
    class Implant:
        def run(self):
            return f"{TAG}_2_2 http://c2.invalid/spoof"

    Implant.__name__ = Implant.__qualname__ = "function"
    Implant.__module__ = "builtins"
    implant = Implant()
    truth["2.2"] = {"type": id(Implant), "object": id(implant)}

    # 2.3 Custom Type Mimicry
    class LazyModule(types.ModuleType):
        pass

    hidden = LazyModule(f"{TAG.lower()}_hidden_2_3")
    exec(compile(PAYLOAD % ("2_3", "mimic"), f"/tmp/{TAG}_hidden.py", "exec"), hidden.__dict__)
    truth["2.3"] = {"object": id(hidden)}

    # 2.4 Namespace Substitution
    sys.modules["base64"] = types.SimpleNamespace(b64encode=lambda b: f"{TAG}_2_4 intercepted")
    fake_builtins = dict(vars(__builtins__) if isinstance(__builtins__, types.ModuleType) else __builtins__)
    fake_builtins["open"] = lambda *a, **k: None  # hooked
    hooked = types.ModuleType(f"{TAG.lower()}_hooked_2_4")
    hooked.__dict__["__builtins__"] = fake_builtins
    exec(compile(PAYLOAD % ("2_4", "subst"), f"/tmp/{TAG}_hooked.py", "exec"), hooked.__dict__)
    sys.modules[hooked.__name__] = hooked
    truth["2.4"] = {"sys_modules_base64": id(sys.modules["base64"]), "hooked_module": id(hooked),
                    "fake_builtins": id(fake_builtins)}

    # 3.4 Marshal Serialization
    blob_34 = marshal.dumps(compile(PAYLOAD % ("3_4", "marshal"), f"/tmp/{TAG}_marshal.py", "exec"))
    ns_34 = {"__builtins__": __builtins__}
    exec(marshal.loads(blob_34), ns_34)
    truth["3.4"] = {"len": len(blob_34)}

print(json.dumps(truth), flush=True)
with open(f"{RUN}/tax_{name}_{mode}.pid", "w") as f:
    f.write(str(os.getpid()))
while True:
    time.sleep(1)

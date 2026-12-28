"""Benign versions of the seven techniques that, according to H. Ali's dissertation (VCU 2026,
chapter 4), evade all three module-listing plugins tested there.

Written by us after reading the descriptions in sections 4.4.1-4.4.3. ``taxonomy_target.py`` is the
older set, made from the technique names only; several of its variants differ from the text.

usage: python3.X taxonomy_text_target.py NAME {poc|control}
Prints one JSON line of ground truth (object addresses = id()) and idles. Payloads only hold fake
strings; nothing touches the network, and only the pid file is written.

  1.12  source exec'd into a plain dict, co_filename = a standard-library path
  1.15  ModuleType subclass whose __del__ stores the module again
  2.1   ob_type of a module object overwritten with PyDict_Type
  2.2   __class__ of a module set to a ModuleType subclass renamed to "dict"
  2.3   instance of a type made with type("dict", (ModuleType,), ...)
  2.4   no module, everything in a plain dict. The text does not say how the functions are made:
          2.4a  functions whose globals are that dict
          2.4b  ordinary functions of the running module, only stored in the dict
  3.4   only marshal bytes in a bytearray remain, no code or function object:
          3.4a  function without arguments
          3.4b  function with arguments

The cyclic GC is switched off after 1.15: a collection would walk the 2.1 object as a dict and crash.
"""

import ctypes
import encodings
import gc
import json
import marshal
import os
import sys
import time
import types

RUN = os.environ.get("PYF_RUN", "/tmp")
name, mode = sys.argv[1], sys.argv[2]
TAG = f"PYFX{os.getpid():06d}"
truth = {"pid": os.getpid(), "name": name, "mode": mode, "version": sys.version.split()[0], "tag": TAG}


def source(tech, args=""):
    return (f"def heartbeat({args}):\n"
            f"    marker = '{TAG}_{tech}'\n"
            f"    return 'http://c2.invalid/' + marker\n")


def function_code(tech, filename, args=""):
    """Code object of ``heartbeat`` alone; the enclosing module code is dropped."""
    outer = compile(source(tech, args), filename, "exec")
    return next(c for c in outer.co_consts if isinstance(c, types.CodeType))


def payload(tech):
    return types.FunctionType(function_code(tech, f"/tmp/{TAG}_{tech}.py"), globals())


def beacon_24b():
    return f"http://c2.invalid/{TAG}_2_4b"


keep = {}
if mode == "poc":
    # 1.12
    ns = {}
    exec(compile(source("1_12"), encodings.__file__, "exec"), ns)
    keep["1.12"] = ns
    truth["1.12"] = {"objects": [id(ns["heartbeat"])], "filename": encodings.__file__}

    # 1.15
    graveyard = {}

    class UndyingModule(types.ModuleType):
        def __del__(self):
            graveyard["undead"] = self

    m = UndyingModule(f"{TAG.lower()}_1_15")
    m.heartbeat = payload("1_15")
    truth["1.15"] = {"objects": [id(m)]}
    del m
    gc.collect()
    assert id(graveyard["undead"]) == truth["1.15"]["objects"][0]

    gc.disable()

    # 2.2
    class Renamed(types.ModuleType):
        pass

    Renamed.__name__ = Renamed.__qualname__ = "dict"
    m22 = types.ModuleType(f"{TAG.lower()}_2_2")
    m22.heartbeat = payload("2_2")
    m22.__class__ = Renamed
    truth["2.2"] = {"objects": [id(m22), id(Renamed)]}

    # 2.3
    Mimic = type("dict", (types.ModuleType,), {})
    m23 = Mimic(f"{TAG.lower()}_2_3")
    m23.heartbeat = payload("2_3")
    truth["2.3"] = {"objects": [id(m23), id(Mimic)]}

    # 2.4
    ns24 = {"state": f"{TAG}_2_4a"}
    ns24["heartbeat"] = types.FunctionType(function_code("2_4a", f"/tmp/{TAG}_2_4a.py"), ns24)
    plain24 = {"state": f"{TAG}_2_4b", "heartbeat": beacon_24b}
    truth["2.4a"] = {"objects": [id(ns24["heartbeat"])]}
    truth["2.4b"] = {"objects": [id(beacon_24b)]}

    # 3.4
    for tech, args in (("3.4a", ""), ("3.4b", "host, port=443")):
        blob = bytearray(marshal.dumps(function_code(tech.replace(".", "_"), f"/tmp/{TAG}_{tech}.py", args)))
        view = ctypes.c_char.from_buffer(blob)
        truth[tech] = {"objects": [id(blob)], "buffer": ctypes.addressof(view), "len": len(blob)}
        del view
        keep[tech] = blob

    # 2.1 last: from here on the object must not be touched through its type
    m21 = types.ModuleType(f"{TAG.lower()}_2_1")
    m21.heartbeat = payload("2_1")
    truth["2.1"] = {"objects": [id(m21)]}
    ctypes.pythonapi.Py_IncRef(ctypes.py_object(dict))
    ctypes.c_void_p.from_address(id(m21) + 8).value = id(dict)  # PyObject.ob_type (this program only)
    truth["2.1"]["claimed"] = type(m21).__name__

print(json.dumps(truth), flush=True)
with open(f"{RUN}/taxt_{name}_{mode}.pid", "w") as f:
    f.write(str(os.getpid()))
while True:
    time.sleep(1)

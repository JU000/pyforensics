# DF — DFRWS 2025 plugins run on our 3.8 PoC dump

**Result:** on the same 3.8.20 processes, the DFRWS 2025 plugins list the objects that the PoCs keep in
`__main__`, with the type each object claims. None of the seven taxonomy techniques is reported as such. For 2.2,
the renamed class makes `Py_Function` and `Py_Code` stop processing `__main__`. pyforensics flags 7/7 on the same
dump (`M3839_py38_39.md`).

This is a run of the published code, not a judgement of its design. The DFRWS suite is built to show what an
application *is and is doing* (classes, modules, functions, code, stacks). Detecting forged or hidden objects is
outside its stated scope and is named in its future work (`docs/compare_dfrws2025.md`).

## Setup
- **Code:** github.com/HalaAli198/Volatility-3-Plugins-for-Python-Runtime-Analysis (AGPL-3.0), `Linux_Plugins/`,
  `python_symbol_table.py` and the bundled 3.8 ISF `python_data_structures.json`.
  - The code was **run only**, from a separate copy of Volatility outside this repository. Nothing from it is in
    pyforensics.
- **Volatility 3 2.28.2.** The plugins request `linux.pslist` version 2.0.0, which this release no longer provides
  (it is 4.1.1), so Volatility refuses to load them. In the local copy only that requirement was changed to 4.0.0.
  No other line was changed.
- **Analysis host Python 3.8.10.** The plugins rebuild code objects with the host's `types.CodeType`. On a 3.13 host
  this fails for every 3.8 code object. With a 3.8 host the code objects are rebuilt and disassembled.
- **Dump:** `E:\pyf-dumps\m3839` (deadsnakes 3.8.20, the same processes scored in `M3839_py38_39.md`).
- **Plugins:** `Py_Class`, `Py_Module`, `Py_Function`, `Py_Code`, `Py_Stack_Call`, each with `--pid`.
  `Py_Stack_Var` needs a target frame name and was not run.
- **Processes:** T1 PoC 15776 and control 15778; H1 PoC 15808 and control 15810; C1 15747.
- **Outputs:** `results/DF_<plugin>_<pid>.out`.

## Taxonomy PoC (pid 15776)

"Shown" means the object or its contents appear in some plugin's output. "Identified" means the output names the
technique or the object's real kind.

| Technique | What the DFRWS output shows | Shown | Identified | pyforensics |
|---|---|---|---|---|
| 1.12 Dict-Only Execution | `Py_Class`: the `__main__` global `ns_112` is a dict with `MARKER` and a disassembled `beacon` | ✅ (as a global) | ❌ | ✅ `dict-only-execution` |
| 1.15 Finalizer Resurrection | `Py_Class`: the global list `_graveyard` with the payload string | ✅ (as a global) | ❌ | ✅ `finalizer-resurrection` |
| 2.1 Type Pointer Swap | `Py_Class`: global `evil`, type `Config`, value `CPython Extension` | ✅ | ❌ (reported as `Config`) | ✅ `type-pointer-swap`: structure is a module |
| 2.2 Type Name Spoofing | `Py_Class`: class `Implant` shown as `'function'`. `Py_Function` / `Py_Code` treat the instance as a function and stop at a NULL pointer: **no `__main__` function or code is listed** (rc 1) | ✅ | ❌ | ✅ `type-name-spoof` |
| 2.3 Custom Type Mimicry | `Py_Class`: global `hidden`, type `LazyModule`, with its dict. `Py_Module` does not list it | ✅ (as a global) | ❌ | ✅ `module-mimic` |
| 2.4 Namespace Substitution | `Py_Module`: `base64` with its real path (from `__main__`'s import), and the module `pyft015776_hooked_2_4`. The substitute in `sys.modules` and the fake `__builtins__` are not reported | partly | ❌ | ✅ `namespace-substitution` (the `sys.modules` entry and the fake `__builtins__`) |
| 3.4 Marshal Serialization | `Py_Class`: global `blob_34` as raw bytes (`b'c\x00...'`), and `ns_34` with a disassembled `beacon` | ✅ (raw bytes) | ❌ (not decoded as code) | ✅ `marshal/bytes-object` |

Control (15778): `Py_Function` and `Py_Code` complete (rc 0) and list nothing unusual.

### Why so much is shown: the PoCs keep their objects as `__main__` globals
`taxonomy_target.py` stores every artifact in a module-level variable (`evil`, `hidden`, `ns_112`, `blob_34`, ...)
so that the ground truth can record its address. `Py_Class` walks the `__main__` namespace, so it lists all of them.
A program that does not keep such names, for example one that runs the same steps inside a function and keeps the
objects only through their effect (`sys.modules`, a thread, a closure), would leave less in the `__main__` walk.
pyforensics does not depend on these names (structural checks over the GC lists, `sys.modules` and the heap).
A variant of the PoC without module-level names is the fairer test and needs a new dump.

## Hook PoC (15808) and code-stage PoC (15747)
- **Hooks:** the suite has no notion of interpreter hooks. `Py_Class` lists the `__main__` globals of the hook PoC
  (`ns`, `audit_cb`, `defender`, ...), and `Py_Function` lists the three functions defined in `__main__`. Which hooks
  are installed (trace/profile, audit, `meta_path`, `eval_frame`, builtins, codecs, ...) is not reported.
  pyforensics: 15/15 on 3.8 (`M3839_py38_39.md`).
- **Code stages:** `Py_Code` lists no code for 15747. `Py_Class` shows the stage sources, because the PoC keeps them
  as globals (`SRC_A`–`SRC_F`), plus the code object `code_a`, the marshal blob `blob_b` and the in-memory `.pyc`
  `pyc_d` as raw bytes. The deleted blob C is not shown, and the stage A code is not marked as unattached.
  pyforensics: stages A–F, including the deleted blob (`C1_code.md`).

## Practical notes for running the suite on current Volatility
- **`linux.pslist` version requirement:** 2.0.0; Volatility 3 2.28.2 provides 4.1.1.
- **Host Python must match the target's minor version:** code objects are rebuilt with the host's `types.CodeType`.
- **Process name filter:** `python3.8` only. Other versions also need a new ISF and new values for the constants
  listed in `docs/compare_dfrws2025.md` §2b.

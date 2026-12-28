# T1 — taxonomy PoCs vs. python.structural / python.code

> **3.8 / 3.9:** validated on real dumps in `results/M3839_py38_39.md`; same outcome as the versions in this report.

**Result: 7 of 7 techniques are detected on every tested version (3.10.22, 3.11.18, 3.12.3, 3.13.18, 3.14.10).
The matching control processes produce 0 suspicious findings.**

## Compared with the dissertation's text (added 2026-12-26)
The PoCs were made from the technique names. We have since read chapter 4 of the dissertation. Its seven
techniques hide a *module* from three plugins that list modules (`py_interpreter`, `py_gc`, `py_heap`).

| Technique | Dissertation | Our PoC | Same? |
|---|---|---|---|
| 1.12 Dict-Only Execution | source exec'd into a plain dict, `co_filename` set to a standard-library path | same, but `co_filename` is `<dictonly>` | mechanism yes, file name no |
| 1.15 Finalizer Resurrection | `ModuleType` subclass that `__del__` stores again | ordinary class | mechanism yes, object no |
| 2.1 Type Pointer Swap | module's `ob_type` points to `PyDict_Type` | points to an ordinary class | mechanism yes, target no |
| 2.2 Type Name Spoofing | a module's `__class__` set to a `ModuleType` subclass renamed `dict` | ordinary class renamed `function`, `__module__` set to `builtins` | no |
| 2.3 Custom Type Mimicry | instance of a `ModuleType` subclass created with the name `dict` | subclass named `LazyModule` | mechanism yes, name no |
| 2.4 Namespace Substitution | no module at all: functions and state live in a plain dict | `sys.modules` entry and `__builtins__` replaced | **no, a different trick** |
| 3.4 Marshal Serialization | only a `bytearray` of marshal data remains | `bytes` object, and the loaded function stays alive | no |

So 7 of 7 holds for our variants only. The techniques as the text describes them are tested in
`T2_taxonomy_text.md`.

## Setup
- Scenario: `scenarios/taxonomy_target.py NAME {poc|control}`. These are benign re-implementations, written by us from the technique names and short descriptions (the text-based versions are in `T2_taxonomy_text.md`). They use fake C2 strings and contact neither the network nor the disk.
  - `poc` plants all seven techniques in one process.
  - `control` imports the same modules and does none of the tricks, so it gives the false-positive baseline.
- Guest: Ubuntu 24.04. Distro/deadsnakes interpreters, five versions × {poc, control} = 10 processes, captured in one dump (`E:\pyf-dumps\t1_taxonomy`). Launcher: `lab/guest/tax_run.sh`.
- Ground truth: `results/T1_truth.jsonl`. The scenario prints `id()` of each planted object, i.e. the exact address.
- Plugins:
  - `linux.python.structural` produced `results/T1_structural.csv`.
  - `linux.python.code` produced `results/T1_code.csv`.
- Scoring: `python tools/t1_score.py results/T1_truth.jsonl results/T1_structural.csv results/T1_code.csv --md`. A technique counts as detected only if a **suspicious** finding of the expected check names the planted object's **exact address**. Info-level findings never count.

## Results

| Version | 1.12 | 1.15 | 2.1 | 2.2 | 2.3 | 2.4 | 3.4 | detected | control: suspicious findings |
|---|---|---|---|---|---|---|---|---|---|
| 3.10.22 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 7/7 | 0 structural, 0 code |
| 3.11.18 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 7/7 | 0 structural, 0 code |
| 3.12.3 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 7/7 | 0 structural, 0 code |
| 3.13.18 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 7/7 | 0 structural, 0 code |
| 3.14.10 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 7/7 | 0 structural, 0 code |

Info-level findings in the controls number 3–5 per process:
- `sys.modules['os.path']` is an alias of `posixpath`.
- A few stdlib modules are dropped from `sys.modules`, e.g. `sys.monitoring` (3.12+).
- `collections.namedtuple` methods run with a non-module globals dict.
- `enum.property` is named like a builtin.

## How each technique is caught (3.12.3 PoC, abridged)

| Tech. | Check | Finding |
|---|---|---|
| 1.12 Dict-Only Execution | dict-only-execution | function `beacon`: `__globals__` is no module's namespace, `globals.__name__=None`, keys `MARKER, __builtins__, beacon` |
| 1.15 Finalizer Resurrection | finalizer-resurrection | `Phoenix`: FINALIZED bit set but object is alive on gen2; `tp_finalize` set |
| 2.1 Type Pointer Swap | type-pointer-swap | claims `Config`, structure is a module (`pyft…_swap_2_1`): ob_type is not ModuleType or a subclass. Also reported by module-mimic: a module-structured object claiming `Config`, not in `sys.modules` |
| 2.2 Type Name Spoofing | type-name-spoof | heap type named like built-in `function` and claiming module `builtins`; the real built-in type is a static object |
| 2.3 Custom Type Mimicry | module-mimic | `LazyModule`: ModuleType subclass instance not registered in `sys.modules` |
| 2.4 Namespace Substitution | namespace-substitution | `sys.modules['base64']` holds a `types.SimpleNamespace`; module `pyft…_hooked_2_4`: `__builtins__` is a dict that is not the interpreter's builtins |
| 3.4 Marshal Serialization | python.code | marshal stream (bytes object) with code filename `/tmp/PYFT…_marshal.py`. The function it defines is also reported by dict-only-execution |

## Principle
None of the checks trust `ob_type`/`tp_name` to decide what an object *is*.
- Objects are enumerated from the GC lists, which hold every container object.
- An object is classified by layout invariants:
  - module: `md_dict` is a valid dict and `md_name` is a str, matching the dict's `__name__`
  - function: code / globals / name fields are valid
- Each object is then compared with what its type pointer claims.
- References are resolved through dict tables read directly from memory, not through `tp_dict`/`__dict__` lookups.

## Fixes made while validating (false positives in controls → 0)
- A module whose `md_name` differs from `__name__` (e.g. `_frozen_importlib`) is not a type swap.
- `ExceptionGroup`/`BaseExceptionGroup` (real heap types in `builtins`) and `enum.property` are graded **info**: they are named like builtins but their `__module__` is legitimate.
- C extension modules (`md_def` set, e.g. `_io` registered as `io`) are an info-level name mismatch.
- Static type names resolved by symbol (`types.SimpleNamespace`, `object`, …), so they are named even when their `tp_name` page is not resident.
- python.code: a bytes object that starts with a full `.pyc` header and whose code comes from the interpreter's stdlib directory is the importlib `get_data()` read buffer, and is now tagged `import-residue`. On 3.14 three freed buffers (`re/_compiler.py`, `re/_parser.py`, `re/_casefix.py`) were otherwise reported. A headerless `marshal.dumps` blob is always reported.

## Limitations
- The PoCs are our own re-implementations, so the detectors were developed with knowledge of them. The 0-FP controls run the same import set but are not a broad corpus of real applications.
- Single dump, single run per version (3.8/3.9: `M3839_py38_39.md`, 3.15: `M315_py315.md`, Windows: `W10_windows.md`).
- 2.1 relies on the swapped type having the module's basic size (the PoC asserts this). A swap to an unrelated layout would break the object far earlier.
- That the techniques evade the earlier plugins is the taxonomy's finding. The DFRWS 2025 plugins were later run on the 3.8 PoCs: `DF_dfrws2025_run.md`.

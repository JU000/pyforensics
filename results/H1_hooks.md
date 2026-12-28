# H1 — hook PoCs vs. python.hooks

> **3.8 / 3.9:** validated on real dumps in `results/M3839_py38_39.md`; same outcome as the versions in this report.

**Result: every planted hook is detected, by exact address, on 3.10.22, 3.11.18, 3.12.3, 3.13.18 and 3.14.10:**
- 16 of 16 on 3.10 and 3.11, which have no `sys.monitoring`.
- 17 of 17 on 3.12+.

**The control processes produce 0 suspicious findings.**

## Setup
- **Scenario:** `scenarios/hooks_target.py NAME {poc|control}` and `scenarios/hooks_native.c`.
  - The hooks only forward the call or count it, and the strings are fake.
  - `hooks_native.c` is a benign `.so` built in the guest without Python headers. It holds an eval_frame hook that forwards to `_PyEval_EvalFrameDefault`, and a C audit hook that returns 0.
  - The Python payload is compiled from `<hook-payload>`.
  - `control` imports the same modules and installs nothing.
- **Guest:** five interpreters × {poc, control} = 10 processes, in one dump (`E:\pyf-dumps\h1_hooks`). Launcher: `lab/guest/hooks_run.sh`.
- **Ground truth:** `results/H1_truth.jsonl`. Each hook's address is `id()` of the callable, or the C function address (`ctypes.cast`).
- **Plugin output:** `linux.python.hooks` produced `results/H1_hooks.csv`.
- **Scoring:** `python tools/h1_score.py results/H1_truth.jsonl results/H1_hooks.csv --md`. A hook counts as detected only if a **suspicious** finding of the expected check has the hook's exact address.

| ID | Mechanism | Check |
|---|---|---|
| H01 | `sys.settrace` | trace-profile (`PyThreadState.c_traceobj`) |
| H02 | `threading.settrace` | trace-profile (`threading._trace_hook`) |
| H03 | `sys.setprofile` | trace-profile (`c_profileobj`) |
| H04 | `sys.monitoring` tool 3 CALL callback (3.12+) | monitoring (`interp->monitoring_callables`) |
| H05 | audit hook registered, then the hook list emptied (found by scanning `PyInterpreterState`; the list is hidden from `gc`) | audit-hook: empty list |
| H06 | `PySys_AddAuditHook` with a ctypes callback (anonymous memory) | audit-hook: runtime chain |
| H07a/b | `sys.meta_path` finder / `sys.path_hooks` entry | import-hook |
| H08 | `builtins.__import__` wrapper | import-hook (≠ `interp->import_func`) |
| H09 | `builtins.open` wrapper | builtins-hook |
| H10a/b | `sys.excepthook` / `threading.excepthook` | sys-hook (≠ `__excepthook__`) |
| H11 | `codecs.register` search function | codec-hook (`interp->codec_search_path`) |
| H12 | `os.system` replaced by a wrapper (Python module) | monkeypatch |
| H13 | `_socket.gethostbyname` replaced (C module) | monkeypatch |
| H14 | `PySys_AddAuditHook` from a native `.so` | audit-hook: runtime chain, origin `/tmp/libpyfpoc.so` |
| H15 | PEP 523 `eval_frame` from a native `.so` | eval-frame |

## Results

| Version | H01 | H02 | H03 | H04 | H05 | H06 | H07a | H07b | H08 | H09 | H10a | H10b | H11 | H12 | H13 | H14 | H15 | detected | control: suspicious / info |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 3.10.22 | ✅ | ✅ | ✅ | – | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 16/16 | 0 / 1 |
| 3.11.18 | ✅ | ✅ | ✅ | – | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 16/16 | 0 / 1 |
| 3.12.3 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 17/17 | 0 / 2 |
| 3.13.18 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 17/17 | 0 / 1 |
| 3.14.10 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 17/17 | 0 / 1 |

Each PoC process has exactly as many suspicious rows as planted hooks, so there are no duplicates. The info rows in the controls are the distribution's real defaults:
- setuptools' `_distutils_hack.DistutilsMetaFinder` in `sys.meta_path`
- on 3.12, Ubuntu's apport `sys.excepthook` (`/usr/lib/python3/dist-packages/apport_python_hook.py`)

Example (3.13 PoC, abridged):
```
trace-profile  sys.settrace        thread 14891  function tracer  <hook-payload>:6  c_func=python3.13+0x2ecdf0
monitoring     sys.monitoring      tool 3 (pyf-poc) event CALL  function on_call  <hook-payload>:16
audit-hook     sys.addaudithook    interp->audit_hooks  (empty list)  audit hooks were registered and later removed
audit-hook     PySys_AddAuditHook  runtime chain #0  cpointer anon+0x10  anonymous memory
audit-hook     PySys_AddAuditHook  runtime chain #1  cpointer libpyfpoc.so+0x180  /tmp/libpyfpoc.so
eval-frame     PEP 523 eval_frame  interp->eval_frame  cpointer libpyfpoc.so+0x190  /tmp/libpyfpoc.so
import-hook    sys.meta_path       meta_path[0]  instance pyfh014891_hookpayload.PayloadFinder  <module ... not in sys.modules>
import-hook    builtins.__import__ builtins  function import_wrapper  interp->import_func is 0x79542cb99940
monkeypatch    _socket.gethostbyname  C module  function make_resolve.<locals>.resolve_wrapper  <hook-payload>:52
```

## Principle
Each interposition point is read where the interpreter itself keeps it, not through the Python APIs that report on it:
- per-thread `PyThreadState` slots
- `PyInterpreterState` (audit list, eval_frame, import_func, codec search path, monitoring callables)
- the `_PyRuntime` C audit chain
- `sys` / `builtins` / module dicts, read directly

Each one is compared with the interpreter's default. The comparisons rely on invariants the interpreter keeps:
- `sys.__excepthook__`
- `interp->import_func` (the original `__import__`)
- `sys.addaudithook` has no removal, so an empty hook list means hooks were removed
- importlib's own finders

A replaced callable is then described: Python function with file:line, C function with its mapping, or class with its module.

## Other workloads (false-positive check)
`linux.python.hooks` was run on four earlier dumps: `c1b_code`, `e2r_t0`, `e1_t0`, and `embedded_gdb` (python3.10–3.14 plus gdb with an embedded libpython3.12). There were no errors.

- **C1/E2/E1:** 0 suspicious findings. Info rows are the setuptools finder and Ubuntu apport only.
- **embedded_gdb:** one suspicious finding, which is a genuine non-default hook. gdb's embedded interpreter inserts `GdbRemoveReadlineFinder` into `sys.meta_path`; the class is defined in its `__main__`, which has no `__file__`. Its origin is outside the Python installation, so it is graded suspicious. An analyst would recognise it from the process name. This is the kind of hook the triage is meant to surface.

Bugs found and fixed through this run:
- `threading._trace_hook = None` was reported in the embedded process. The None check now uses the type name rather than the `_Py_NoneStruct` symbol.
- The origin text for a module without `__file__` said "not in sys.modules". It now says "without __file__".
- Hook pointers into `libffi.so` are no longer treated as library origin, because they are ctypes callback trampolines.
- When libffi is linked into the interpreter (uv / python-build-standalone), those trampolines are a second mapping of
  the interpreter executable. A pointer into such an extra mapping, outside the file's loaded image, is `suspicious`
  (`results/M315_py315.md`: H06 on uv 3.15).

## Limitations
- **Triage uses origin only.** Severity says whether a hook's code lives in the interpreter installation. The filename is attacker-controlled, so a payload compiled with a stdlib-looking filename would be graded `info` (it is still listed).
- **Removed C audit hooks leave no trace.** Unlinking an entry from the C audit chain cannot be distinguished from never having had one. An emptied Python hook list *is* detectable, because the list object stays in place.
- **monkeypatch is name-based:** an attribute in a module that holds a function defined in another namespace under another name, or any Python function inside a C module.
  - Stdlib aliases and decorator wrappers with stdlib origin are suppressed.
  - Patches of class attributes (e.g. `socket.socket.connect`) are not yet covered.
- **Coverage gaps:** free-threaded builds are not covered. 3.8/3.9 are validated in `M3839_py38_39.md`, 3.15 in `M315_py315.md`, Windows in `W10_windows.md`.

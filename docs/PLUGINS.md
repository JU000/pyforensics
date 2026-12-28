# Plugin reference

What each plugin reports, its options, and where it was tested. For a first look, see the [README](../README.md). Versions and limits
are in [SUPPORTED_VERSIONS.md](SUPPORTED_VERSIONS.md).

The names below are the Linux ones. The same nine plugins exist for Windows as `windows.python.<name>`, with the same options.
Windows results: [W22H2](../results/W22H2_windows.md). All work on CPython 3.8–3.15, except `remotedebug`: `sys.remote_exec` exists only from 3.14.

| Find | Detect | Recover | Inspect |
|---|---|---|---|
| [runtime](#runtime) | [structural](#structural), [hooks](#hooks), [code](#code), [remotedebug](#remotedebug) | [freed](#freed), [code](#code) `--dump` | [stack](#stack), [modules](#modules), [objects](#objects) |

## All commands

```
vol -s <symbols> -p plugins -f memory.vmem linux.python.runtime [--pid PID ...] [--threads] [--scan-all]
vol -s <symbols> -p plugins -f memory.vmem linux.python.structural [--pid PID ...]
vol -s <symbols> -p plugins -f memory.vmem linux.python.hooks [--pid PID ...]
vol -s <symbols> -p plugins -f memory.vmem -o out/ linux.python.code [--pid PID ...] [--all] [--refs] [--dump] [--no-marshal]
vol -s <symbols> -p plugins -f memory.vmem -o out/ linux.python.remotedebug [--pid PID ...] [--sources] [--dump] [--no-freed] [--needle STR ...]
vol -s <symbols> -p plugins -f memory.vmem linux.python.freed [--pid PID ...] [--type str bytes ...] [--include-live] [--no-malloc] [--builtin-only] [--max-text N]
vol -s <symbols> -p plugins -f memory.vmem linux.python.stack [--pid PID ...] [--locals] [--generators] [--depth N] [--max-text N]
vol -s <symbols> -p plugins -f memory.vmem linux.python.modules [--pid PID ...] [--hidden] [--app-only] [--verify]
vol -s <symbols> -p plugins -f memory.vmem linux.python.objects [--pid PID ...] [--module NAME ...] [--path a.b.c ...] [--address 0x... ...] [--depth N] [--instances] [--imported] [--dunders] [--max-text N]
```

- `-s` is only needed for the symbols of a Linux kernel. Volatility fetches Windows kernel symbols itself.
- List options take several values after one flag, as in Volatility: `--pid 1 2 3`, `--type str bytes`, `--path a.b c.d`. Repeating the
  flag keeps only the last one.
- `-r csv` / `-r json` for scripting. The columns `PID`, `Process`, `Version` start every table, and `File`, `InterpID`, `Address` mean the
  same thing in every plugin that has them. Some plugins name an address column after what it points to (`PyRuntime`, `Interp` in
  `runtime`, `Module` in `modules`, `Frame` in `stack`). With `runtime --threads`, the `Interp` column holds the `PyThreadState` address of each
  thread row.
- `--max-text N` (`stack`, `objects`): characters or bytes shown per `str`, `bytes` and `bytearray` value, default 200. `--max-text 0` shows the
  whole value, for example an encoded payload held in a global. In `freed` it applies to large values in the C heap, default 2048.
- Warnings explain empty results: no CPython process among the selected ones, a free-threaded build that the plugin does not handle, a
  `--module` / `--path` that exists nowhere, or a process skipped because its memory could not be read.

## runtime

One row per process: CPython version, build (default or free-threaded), `_PyRuntime`, interpreters, and which interpreter thread is which
OS thread.

- Finds the interpreter by file name, or by its content (`_PyRuntime`) when the file was renamed, on Linux and Windows. `--scan-all` also
  finds 3.13+ without symbols.
- Python 3.13+ is located through the `_Py_DebugOffsets` cookie at the start of `_PyRuntime`. Older versions are located through the
  interpreter's exported dynamic symbols in memory (Linux `.dynsym`, Windows `pythonXY.dll` export table; where that table is not in
  memory, by structure).

Tested in [R1](../results/R1_runtime_baseline.md), [RN](../results/RN_renamed.md) (renamed, Linux) and [RNW](../results/RNW_renamed_windows.md) (renamed, Windows).

## structural

Checks all objects known to the garbage collector and compares the claimed type with the object's layout and origin.

- **Forged objects and modules:** type pointer swap, built-in name spoofing, module mimicry or substitution in `sys.modules`, fake
  `__builtins__`, dict-only execution, finalizer resurrection.
- **Functions compiled from a string**, defined in a script's namespace or run with a library module's globals (`exec` of decoded source, `.pth`
  payloads).
- **Code provenance:** a library `co_filename` that the function's namespace does not back up (another module's, or one that no import made,
  so without `ModuleSpec`), and functions of one library file whose line ranges cannot come from one compilation.
- Functions with the same code in many namespaces are one row with a count. Library-generated code is graded `info`.

Tested in [T1](../results/T1_taxonomy.md) (own variants of seven published techniques: 7 of 7), [T2](../results/T2_taxonomy_text.md) (the techniques as published: 6 found,
1 in one of two forms, after two fixes) and [RW](../results/RW_realworld.md) (loading chains of published malware: 7 of 9 processes flagged, 2 listed as `info`). False
positives on real applications: [RW](../results/RW_realworld.md), [FP2](../results/FP2_apps.md).

## hooks

Reports what differs from the interpreter's default hook state.

- **Interpreter level:** trace and profile functions per thread, `sys.monitoring` callbacks, Python and C audit hooks and emptied hook lists,
  PEP 523 `eval_frame`, `meta_path` / `path_hooks` / `__import__`, builtins replacements, `sys` and `threading` hooks, codec search functions.
- **Program level:** monkeypatched module functions, methods replaced by code from no module, functions whose `__code__` was swapped for code of
  another file, instance attributes that hide a method of their class, Python handlers in the C-level signal table, `logging` filters,
  switched-off loggers (always `info`).
- **Grading:** each hook is described (file and line, or C mapping) and graded by origin. A library file name counts only when the function lives in
  that module and the module has not been removed from `sys.modules`. Audit hooks, builtins replacements and `sys.monitoring` tools from "stdlib" files
  stay `suspicious`. importlib's own finders are recognised by identity, not by name. On bundled runtimes (embeddable zip, PyInstaller)
  the archived standard library with relative file names is recognised by `sys.stdlib_module_names`.

Tested in [H1](../results/H1_hooks.md) (17 planted hooks) and [RW](../results/RW_realworld.md) (real programs). On Windows, the two hooks that need a native library (H14, H15) were
not run, and four checks were tested on Linux only: swapped `__code__`, instance methods, signal handlers, log filters.

## code

Scans for code objects by type pointer and lists those that do not belong.

- `unattached`: no function, frame, generator, constant or lazy import refers to it. The holder of each one is reported as `held-by`. Code
  owned by Cython functions, `ForwardRef` caches or library extension data counts as attached.
- `freed`: deleted code. On 3.11+ also freed code objects in glibc chunks and Windows NT heap blocks, recognised by structure.
- `synthetic-filename` and `marshal-origin`.
- Marshalled code in bytes objects, `.pyc` images, and raw or freed memory, read by a version-aware `marshal` parser in pure Python.

`--dump` writes `.pyc` files for the target's Python version, complex and 3.14+ slice constants included:

- 3.11+ bytecode is de-specialised first.
- Freed code is written as a partial `.pyc`. Unreadable items become `'<pyf-lost>'`. Local slots, constants and names that were cut short are padded to
  what the bytecode uses, so that the file can be disassembled; in the tests all of them could.
- Only constants and names are kept in two cases: up to 3.10, a freed code object whose bytecode object is gone; on 3.11+, freed bytecode that was
  overwritten so that its inline caches run past the end, which would crash `marshal.loads`.

Tested in [C1](../results/C1_code.md) and [M315](../results/M315_py315.md).

## remotedebug

Traces of a script injected with `sys.remote_exec` (PEP 768): the script path in the thread state, the freed copy of the path, and the freed
source of the script. Python 3.14 and later.

Tested in [E1](../results/E1_pep768_residue.md).

## freed

Deleted objects, decoded by type.

- **Small objects** (up to 512 bytes): freed pymalloc blocks and dead free-list entries. Heap column `pymalloc`.
- **Large `str` and `bytes`:** in glibc malloc chunks, live ones by type pointer and freed ones by their structure. This includes chunks whose header glibc
  overwrote in a large bin, objects merged into a larger free chunk, and tails lost to the next chunk's `prev_size`. Heap column `malloc`,
  `malloc/largebin`, `malloc/coalesced`; on Windows `ntheap`, `ntheap/coalesced`, `ntheap/lfh`, `ntheap/virtual`.
- **Text without an object header**, 128 characters or more, for example from a freed `bytearray` or `StringIO` buffer. Type `text`, heap `malloc/raw` or
  `ntheap/raw`; the owner is unknown.
- `--no-malloc` skips the large ones and the raw text. `--builtin-only` limits the rows to built-in types.

Tested in [E2](../results/E2_freed_residue.md) and [W10_ntheap](../results/W10_ntheap.md).

## stack

The Python call stack of each thread: function, file, and line from the version's line table.

- `--locals`: values of the variables. Functions are shown with their default arguments, where payloads often keep a URL or key.
- `--generators`: frames of suspended generators and coroutines, which is where asyncio programs wait.

Tested in [IN](../results/IN_inspect.md): every item of one test scenario per version was correct.

## modules

The content of `sys.modules`: kind (builtin, frozen, extension, source, bytecode, namespace, c-module, dynamic, not-a-module, other), origin
(stdlib, site, app), loader, and notes (not a module, standard-library name from elsewhere, created at run time, a loader that only looks like
importlib's).

- `--hidden`: module objects that are alive but missing from `sys.modules`.
- `--app-only`: leaves out built-in, frozen, C and standard-library modules, except those with notes. With it, `--verify` does not check the
  standard library either.
- `--verify`: compares the code in memory with the module's `.py` / `.pyc` in the OS file cache, and default arguments and module constants with the literals
  in the `.py`.

`--verify` adds the column `File check` with `py:<result> pyc:<result>`:

| Result | Meaning |
|---|---|
| `match(n)`, `differs(n)` | `n` code objects match or differ. Notes say which ones and why |
| `no code in memory` | nothing to compare |
| `not cached`, `partial n/m` pages, `absent`, `not found`, `not parsed` | why nothing was compared |
| `values:differs(n)` | `n` default arguments or module constants whose live value is not the literal in the `.py`. Notes give both values. Another module may have set a constant legitimately |
| `other-file(n)` | `n` functions of the module run code compiled from another file |

The files are read from the memory image, so only what the OS still had cached can be checked. A difference means that the process runs
other code than the file holds now: tampering, but also an upgrade under a running process.

Tested in [IN](../results/IN_inspect.md) and [MV](../results/MV_module_files.md).

## objects

Values as a tree, starting from module globals, a dotted `--path`, or any `--address` that another plugin printed.

- Instance attributes in every version's storage (dict, managed dict, inline values, `__slots__`), classes with methods, functions with their default
  arguments and closure variables.
- Containers including `deque`; `decimal.Decimal`; the contents of `bytearray`, `StringIO` and `BytesIO`. Instances of heap types named like built-ins are
  expanded.
- The globals of functions that run in a namespace of no module, as `<path>.__globals__`.
- `--instances`: live instances per class.

Tested in [IN](../results/IN_inspect.md) and in internal test 1 ([BL](../results/BL_score.md)).

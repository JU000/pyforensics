# Supported versions and platforms

This page lists what pyforensics supports and where each claim was checked on a real memory dump.
"Validated" means a real dump was analysed and the output was scored against ground truth that the
target process wrote itself. The evidence is in `results/`.

## Summary

| | Supported | Validated on real dumps |
|---|---|---|
| Volatility | 3, framework 2.28.2 (latest release at the time of writing) | 2.28.2 |
| Memory image OS | Linux, x86-64 (`Intel64`): `linux.python.*` | Ubuntu 24.04, kernel 6.8.0-147-generic (VMware `.vmem`/`.vmss`) |
| | Windows x64: `windows.python.*` (same 9 plugins) | Windows 10 Pro 22H2 (build 19045.2965), python.org 3.8.10–3.15.2 (`results/W22H2_windows.md`); before that a preview build, 16184 (`results/W10_windows.md`) |
| C library | glibc | glibc 2.39 (Ubuntu 24.04) |
| CPython | 3.8 – 3.15, default (GIL) build | 3.8.20, 3.9.25, 3.10.22, 3.11.18, 3.12.3, 3.12.16, 3.13.18, 3.14.10, 3.15.2 |
| Free-threaded CPython (3.13t / 3.14t / 3.15t) | `python.runtime`; `python.remotedebug` script path | 3.13.18t, 3.14.10t, 3.15.2t |
| Interpreter builds | interpreter executables and programs that embed `libpython` | Ubuntu, deadsnakes, uv / python-build-standalone, gdb (embeds `libpython3.12.so`) |
| Python debug symbols / ISF | not needed | none were used |

Only the kernel ISF is needed (`-s`, as for every Linux plugin). Python symbols are not used: layouts come
from `_Py_DebugOffsets` (3.13+) or from the bundled offset tables (all versions), and symbol addresses come
from the `.dynsym` of the mapped interpreter or `libpython`, read from the dump.

## How each version is handled

| CPython | `_PyRuntime` found by | Struct layouts from | Bundled table | Patch version from |
|---|---|---|---|---|
| 3.8 | `.dynsym` of the mapped binary | table | 3.8.20 | `PY_VERSION` strings in the image (majority vote) |
| 3.9 | `.dynsym` | table | 3.9.25 | same |
| 3.10 | `.dynsym` | table | 3.10.22 | same |
| 3.11 | `.dynsym` | table | 3.11.14 | `Py_Version` |
| 3.12 | `.dynsym` | table | 3.12.3, 3.12.16 | `Py_Version` |
| 3.13 | `_Py_DebugOffsets` cookie scan (no symbols) | memory; table adds the fields `_Py_DebugOffsets` does not carry | 3.13.18 | `_Py_DebugOffsets.version` |
| 3.14 | `_Py_DebugOffsets` cookie scan | memory + table | 3.14.10 | `_Py_DebugOffsets.version` |
| 3.15 | `_Py_DebugOffsets` cookie scan (3.15 field layout) | memory + table | 3.15.2 | `_Py_DebugOffsets.version` |

- **Other patch releases** use the bundled table of the same minor version: the closest release at or below
  the target, else the newest one. `python.runtime` reports this in the Note column (`offsets from same-minor:<table>`).
  - Evidence: the 3.11.18 dump was analysed with the 3.11.14 table, and every plugin was correct. A 3.11.18 table
    generated afterwards is identical to 3.11.14.
  - The 3.12.3 and 3.12.16 tables differ only in `sizeof(_PyRuntimeState)`, which no plugin uses for layout.
- **On 3.13+, memory wins.** Fields present both in `_Py_DebugOffsets` and in the table are cross-checked, and any
  disagreement is reported.
- **New tables** are generated with `tools/gen_offsets` (`offsets.c` built against the CPython headers of a release
  with `Py_BUILD_CORE`). The plugins contain no hard-coded offsets.
- **When `.dynsym` pages are paged out** (≤3.12), core type addresses are recovered from run-time structures instead:
  - the function type is the `ob_type` shared by values of `sys.modules` module dicts whose `func_globals` is that
    module's dict (`TypeResolver._anchor_function`, `results/BL_score.md`).

## Plugins × versions

✅ validated against ground truth on a real dump · ▲ runs, not separately scored · — not applicable · ✗ not supported

| Plugin | 3.8 | 3.9 | 3.10 | 3.11 | 3.12 | 3.13 | 3.14 | 3.15 | 3.13t / 3.14t / 3.15t | Evidence |
|---|---|---|---|---|---|---|---|---|---|---|
| `python.runtime` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | `R1_runtime_baseline.md`, `M3839_py38_39.md`: 11/11 processes, 31/31 threads ↔ TIDs; `M315_py315.md` (3.15 and 3.15t) |
| `python.code` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✗ | `C1_code.md`, `M3839_py38_39.md`, `M315_py315.md`; dumped `.pyc` load in the target interpreter |
| `python.structural` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✗ | `T1_taxonomy.md` 7/7 on every version (own variants; as published: `T2_taxonomy_text.md`), 3.15 in `M315_py315.md`; `RW_realworld.md` loading chains: 7 of 9 processes flagged, 2 listed as `info` |
| `python.hooks` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✗ | `H1_hooks.md`: 15/15 (3.8: no eval-frame setter), 16/16 (3.9–3.11), 17/17 (3.12+, `sys.monitoring`) |
| `python.freed` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✗ (mimalloc) | `E2_freed_residue.md`, `M3839_py38_39.md`, `M315_py315.md` |
| `python.stack` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✗ | `IN_inspect.md`: frames 14/14, locals 28/28, generators 14/14; 3.15 in `M315_py315.md` (`M315*_stack.csv`) |
| `python.modules` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✗ | `IN_inspect.md`; 3.15 in `M315_py315.md`; `--verify`: `MV_module_files.md` |
| `python.objects` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✗ | `IN_inspect.md`: values 171/171; 3.15 in `M315_py315.md` |
| `python.remotedebug` | — | — | — | — | — | — | ✅ | ✅ | — / ▲ / ✅ ¹ | `E1_pep768_residue.md`, `M315_py315.md` (PEP 768 exists from 3.14 on) |

An internal test (`results/BL_score.md`) covered 3.9, 3.11, 3.12, 3.13 and 3.14 in one dump. The real-application
false-positive runs (`RW_realworld.md`, `AI_agents.md`, `AG_autogen.md`) used 3.8–3.14 in virtual environments.

¹ Free-threaded builds: the thread state's script path is read as on the default build (3.15t: 3/3 injected paths).
The freed path copy and freed source are not searched, because these builds allocate with mimalloc. 3.14t was not
tested with an injection; 3.13t has no PEP 768.

### Version-specific features

| Feature | Versions |
|---|---|
| `sys.monitoring` tools and callbacks (hooks) | 3.12+ |
| `co_qualname` used by the code-provenance check (nesting test) | 3.11+; ≤3.10 uses line-range crossings only |
| Bytecode de-specialisation for `--dump` `.pyc` | 3.11+ (adaptive interpreter); ≤3.10 bytecode is dumped as is |
| Line tables | `co_lnotab` (≤3.9), `co_linetable` 3.10 format, 3.11+ location table |
| Instance attribute storage | `__dict__`, `__slots__`, and the pre-header / managed-dict / inline-values layouts of 3.11+ (each read through the version's table) |
| Thread ↔ Linux TID | `native_thread_id` (3.11+), cross-checked with the kernel's `fsbase`; ≤3.10 from `fsbase` == `pthread_t` |
| Freed code objects in glibc chunks / NT heap blocks (`python.code`) | 3.11+ (bytecode is stored inside the code object, so code over 512 B is a malloc chunk) |
| PEP 768 remote-debug residue | 3.14+ |
| Code held by lazy-import placeholders (PEP 810, `reach=lazy-import`) | 3.15+ |
| `frozendict` values and marshal `TYPE_FROZENDICT` | 3.15+ |

## Windows

`windows.python.<plugin>` takes the same options as `linux.python.<plugin>`. Only the OS adapter differs
(`plugins/windows/python/runtime.py`).

The adapter:
- lists processes with `pslist` and reads mappings from the VAD tree;
- finds `pythonXY.dll` / `python.exe` by file name, and otherwise by content (section, export or structure of `_PyRuntime`);
- reads exports from the in-memory PE image;
- maps thread ids to the `_ETHREAD` list.

Validated with python.org 3.8.10, 3.9.13, 3.10.11, 3.11.9, 3.12.10, 3.13.17, 3.14.10 and 3.15.2, plus 3.13t, 3.14t and
3.15t. The tests ran first on a preview build (16184, `results/W10_windows.md`) and were repeated with unchanged plugins on
Windows 10 Pro 22H2 (`results/W22H2_windows.md`). Blind test 5 ran on 22H2 as well (`results/BL5_score.md`).

| Plugin | Windows result (all 8 versions unless noted) |
|---|---|
| `python.runtime` | 73/73 processes: version, build, interpreter TIDs in the `_ETHREAD` list; baseline TIDs exact 11/11 |
| `python.code` | C1 stages A–F 8/8; dumped `.pyc` loaded in the real interpreters in the guest, 0 problems |
| `python.structural` | T1 7/7, controls 0 (Windows; the published forms, `T2`, were run on Linux only) |
| `python.hooks` | every planted hook (14 on ≤3.11, 15 on 3.12+), controls 0. The two C-level PoCs (H14/H15) need a native library and were not run on Windows |
| `python.freed` | E2 same pattern as Linux; large `str`/`bytes` in the NT heap: each process's own freed truth JSON 32/32 (`W10_ntheap.md`) |
| `python.stack` / `modules` / `objects` | inspect 100 % on every item |
| `python.remotedebug` | 3.14 / 3.15: script path 6/6 with the right TID; freed path copy and byte-exact freed script source in the idle targets |

Windows-specific points:
- **Tables.** ≤3.12 layouts come from the bundled tables in `offsets/windows/`.
  - They are built with MinGW-w64 gcc and `-DMS_WIN64` (`tools/gen_offsets/gen_win.sh`).
  - `unsigned long` is 4 bytes on Windows (LLP64), so `PyThreadState.thread_id` and the fields after it differ from Linux.
- **Patch releases.** The python.org patch releases are matched to the same-minor table (e.g. 3.8.10 → 3.8.20), as on Linux.
- **3.13+.** `_Py_DebugOffsets` is read from memory exactly as on Linux. It agreed with the tables on every layout field; on 3.15 only the total sizes `runtime_state.size` and `interpreter_state.size` differ, which no plugin uses (the in-memory values win).
- **Heap.** Objects over 512 B are in the NT heap (`HeapAlloc` through the UCRT `malloc`), not in glibc chunks.
  `pyforensics/winheap.py` walks it with the `_HEAP` / `_HEAP_ENTRY` layouts of the kernel symbol table: back-end headers
  are decoded with the heap's key and checked by their checksum; LFH blocks are found by type pointer and their clear
  `UnusedBytes` byte (`results/W10_ntheap.md`).
- **DLL exports.** In each process only some pages of a shared DLL are resident.
  - Exports are therefore read page by page.
  - Exports are combined across all processes that map the same DLL at the same base.
  - When one process alone uses the DLL, more than half of the export pages can be missing. Then `_PyRuntime` is found by its
    section (3.10+) or by its structure, and the built-in types through living objects (`plugins/pyforensics/statictypes.py`,
    since 2026-12-26). Before that, most plugins failed in this case (`results/RNW_renamed_windows.md`).
- **Paths.** VAD file names have no drive letter (`\pyf\py313\python313.dll`), while `co_filename` and `sys.path` do.
  - Windows paths are compared case-insensitively without the drive (`pyforensics/paths.py`).
  - The standard library is `<install>\Lib\` and `<install>\DLLs\`.
- **Kernel base.** On Windows 10 22H2 Volatility finds the kernel by itself. On the preview build 16184 Volatility's own kernel scan chose `hal.dll` as the kernel in some dumps
  (`w10_all`, `ir_win`) and the right image in another (a later boot).
  - A saved config with the right `kernel.offset` (`vol -c config.json`) fixes this for every plugin, Volatility's own
    included.

## Interpreter builds

| Build | Where libpython lives | Validated |
|---|---|---|
| Ubuntu `python3.12` | in the executable | ✅ |
| deadsnakes 3.8–3.15 (incl. 3.13t / 3.14t / 3.15t) | in the executable | ✅ |
| uv / python-build-standalone 3.10, 3.12, 3.13, 3.14 | in the executable (PIE) | ✅ (runtime matrix) |
| uv / python-build-standalone 3.15 | in the executable | ✅ every plugin (`M315_py315.md`) |
| Program embedding `libpython3.x.so` (gdb with Python 3.12) | shared library | ✅ (runtime); the other plugins use the same `.dynsym` path |
| Virtual environments | the base interpreter | ✅ (all real-application runs) |

Every interpreter in this matrix carries libpython inside the executable, even when `sysconfig` reports
`Py_ENABLE_SHARED=1`. The shared-library case is covered by an embedder.

## Not supported

- **Free-threaded builds (3.13t / 3.14t / 3.15t):** the object header is different (thread id, local and shared
  reference counts; `ob_type` at another offset) and objects are allocated with mimalloc. `python.runtime` detects and
  reports these builds, `python.remotedebug` reads the script path, and the other plugins skip them with a warning that names the plugins that do support them.
- **Renamed interpreter files.** Linux: when no mapped file named `python*` or `libpython*` gives a consistent runtime, every
  mapped ELF file is checked for the `_PyRuntime` symbol (since 2026-12-26). `python.runtime` then notes
  "found by content". Tested with 11 renamed interpreters, 3.8–3.15, one deleted and one run from a memfd
  (`results/RN_renamed.md`). Still missed: a renamed interpreter without exported symbols (`python.runtime --scan-all` finds it for
  3.13+ only). Windows: a renamed `pythonXY.dll` is found in the same way, tested with 8 DLLs, 3.8–3.15
  (`results/RNW_renamed_windows.md`). Still missed: an image whose PE header was wiped. A DLL without a file was only simulated.
- **Python 2, PyPy, MicroPython, Cython-compiled modules' native code:** not CPython object memory. Cython functions are
  recognised as holders of code objects only.
- **macOS memory images, 32-bit Windows / Linux, ARM64:** not implemented. The plugins require an `Intel64` Linux or
  Windows x64 kernel layer.
- **32-bit (WoW64) Python on 64-bit Windows:** `python.runtime` lists the process with the note
  "32-bit (WoW64) process: not supported"; the other plugins skip it (the bundled tables and walkers are 64-bit).
- **Windows segment heap:** large objects are recovered from the NT heap (back end and LFH). Heaps that use the segment
  heap (UWP apps, processes that opt in) are skipped; python.exe uses the NT heap.
- **Non-glibc C libraries (musl / Alpine):** pymalloc analysis does not depend on the C library. The large-object
  recovery in `python.freed`, and freed code in glibc chunks, parse glibc chunk headers, and the ≤3.10 TID mapping
  assumes glibc's `pthread_t`.
- **CPython 3.16+:** not tested. 3.16 would need a new offset table and, if the structure
  changes again, a new `_Py_DebugOffsets` layout in `debug_offsets.SPECS`.
- **Builds with pymalloc disabled (`--without-pymalloc`) or `PYTHONMALLOC=malloc`:** `python.freed` finds no pools.
  Large objects in glibc chunks are still recovered. The other plugins do not depend on the allocator.

## Limits of `python.modules --verify`

- It compares only what the image holds. The files must still be in the OS file cache, and module-level code is
  usually freed after the import, so it is rarely compared.
- The `.pyc` comparison is exact. The `.py` comparison looks at names, constants and lines, without compiling
  anything: a changed operator (`<` to `>=`) or two swapped lines are visible only if the `.pyc` is cached.
- Sources are parsed with the Python that runs Volatility. A file that uses newer syntax is `not parsed`
  (Python 3.13 cannot read 3.15's `annotationlib.py`, for example); its `.pyc` is still compared.
- Linux: files on overlayfs (most containers) show as `not cached`. Modules inside a zip archive are `not found`. Times come from the inode.
- Windows: files are found through a pool scan of file objects. There are no file times, and the length is not
  always known.
- Values are compared only where the source states an immutable literal: default arguments, and module names that the
  file binds exactly once (also `re.compile(<literal>)`, 3.10+). Computed values, `None` placeholders and mutable
  objects (dicts, lists) are not compared, so a changed entry of a table is not reported.
- An attacker who changes the file on disk to match the running code leaves no difference.

## Limits of `python.structural`

- A function without a module is rated `info` when a library class holds it or its `__module__` names a library module. Malware can
  arrange both, and one such function lowers the others that share its globals. The row still shows the file of the code
  (`results/BL5_notes.md`).

## Limits of `python.hooks`

- Severity follows where the code comes from. A hook that the application's own script installs is `suspicious`,
  because a malicious script does the same; the reader decides.
- A code object swapped for one of the **same** file, or an attribute replaced by a callable object that is neither a
  function, a method nor a `functools.partial`, is not reported by the code-swap and instance-method checks.
- An application-level wrapper counts as a decorator (`info`) if the wrapped module holds a reference to the function
  that made it. Malicious code that a module itself imports as a decorator therefore looks the same.
- The same goes for a wrapper put in place from outside (`tracing.instrument(policy, ["scan"])`): it is `info` if a
  function of a registered module made it, it still holds the function it replaced, and another package's module
  imports it. The row stays in the output with these reasons. They say where the wrapper comes from, not what it does:
  a malicious package that the application imports gets `info` too, so read the wrapper's code (`python.code`).
- An object that an installed package puts into `sys.modules` under a name of its own package is `info`
  (`results/FP2_apps.md`). In the place of another package's module it is `suspicious`.
- Code of an installed package is `suspicious` when its module was imported and then removed from `sys.modules`. A
  malicious package that stays registered is `info` ("installed third-party package"), its audit hooks included.
- `logger-off` lists switched-off loggers and never judges them, because libraries switch loggers off as well. The level
  that a logger had before is not known, nor who changed it.
- Signal handlers: only those set through Python's `signal` module. Handlers installed by C code are not in that table.
- A method of a library class replaced by a function with the same name is not reported, nor is an object whose `__class__`
  was swapped (`results/BL5_notes.md`).
- Windows: `code-swap`, `instance-method`, `signal-handler` and `log-filter` gave no false finding on the Windows dumps,
  but no Windows dump has a planted case, so their detection is shown on Linux only. The same holds for `values:` and
  `other-file` of `python.modules --verify`.

## Recovery limits (all versions)

These limits come from how the allocators reuse memory, not from the Python version:
- **pymalloc** (≤ 512 B): a freed block keeps everything after its first word until it is reused.
- **glibc** (> 512 B): a freed chunk loses its first 16 bytes. A chunk sorted into a large bin loses 32 bytes. The
  chunk's last 8 bytes are lost to the next chunk's `prev_size`. A chunk that is merged keeps its own header inside the
  larger free chunk.
  - `python.freed` recovers `str` / `bytes` in all of these cases. The Heap column shows `malloc/largebin`, and a
    lost tail is marked `[tail lost: glibc prev_size]`.
- **Windows NT heap** (> 512 B): a freed back-end block loses its first 16 bytes (the free-list links), as with glibc.
  A merged block keeps its old header, which ntdll leaves decoded. A freed LFH block keeps everything, type pointer
  included. Blocks above about 1 MiB are `VirtualAlloc` regions and are released when freed. Heap column: `ntheap`,
  `ntheap/coalesced`, `ntheap/lfh`, `ntheap/virtual` (`results/W10_ntheap.md`).
- **Buffers without an object header** (a freed `bytearray` body, a `StringIO` buffer, a string whose header was
  overwritten) are reported only as printable text of 128 characters or more, in glibc chunks and NT heap back-end
  blocks that are certainly free (`malloc/raw`, `ntheap/raw`, Type `text`). The row does not say which object owned the
  text. Binary buffers, buffers of 512 bytes or less (pymalloc) and freed LFH blocks are not covered. Expect noise: C
  libraries' tables and stale file contents are text too.
- **Reused memory** cannot be recovered. In internal test 1, the freed stage `<module>` code objects of three processes
  were absent from the whole dump: they were not in any heap or arena, in any form. Code objects of other functions
  from the same stages were still present.

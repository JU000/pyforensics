# pyforensics and the DFRWS 2025 Python runtime plugins: comparison

**Reference:** H. Ali, A. Case, I. Ahmed, "Memory Analysis of the Python Runtime Environment".
- DFRWS USA 2025; Forensic Science International: Digital Investigation 53 (2025) 301920, doi:10.1016/j.fsidi.2025.301920.
- Open access, CC BY-NC-ND.
- **Code:** github.com/HalaAli198/Volatility-3-Plugins-for-Python-Runtime-Analysis (AGPL-3.0; created 2025-04, last push 2026-06; the paper itself gives no link, and we found the repository only later). §2b describes what the code shows about layouts and versions. The rest of this document compares documented design and evaluation. A side-by-side run of the published plugins on our 3.8 PoC dump is in `results/DF_dfrws2025_run.md`.

**In one sentence:** the DFRWS 2025 suite shows what a Python program *is and is doing*:
- its classes, instance values, modules, functions, code and call stacks;
- on Linux and Windows, including PyInstaller.

pyforensics asks a different question: what in the interpreter is *hidden, forged, injected or already freed*. The two are complementary. pyforensics extends the directions the paper itself names in its limitations and future work:
- "anti-forensics techniques that corrupt Python objects or manipulate memory structures";
- forced garbage collection;
- "advanced countermeasures against sophisticated Python-based malware".

## 1. What each tool does

| | DFRWS 2025 (Ali, Case, Ahmed) | pyforensics |
|---|---|---|
| Plugins | `Py_Class`, `Py_Module`, `Py_Function`, `Py_Code`, `Py_Stack_Call`, `Py_Stack_Var` | Detection: `python.runtime`, `python.code`, `python.structural`, `python.hooks`, `python.freed`, `python.remotedebug`. Inspection: `python.stack`, `python.modules`, `python.objects` |
| Goal | Visibility: recover application objects and values (wallet addresses, keys) and execution paths | Detection: objects that are unreachable, forged or freed, and hooks installed in the interpreter |
| Output style | Inventory (every object in scope) | Findings with severity (`suspicious` / `info`) and a reason; `--all` for the inventory where it applies |
| Platforms | Linux (Ubuntu 20.04) and Windows 10 | Linux x86-64 (Ubuntu 24.04 guest) and Windows 10 x64 (`windows.python.*`, same options) |
| Packaging | Source and PyInstaller (§4.5) | Source, venvs, static (deadsnakes 3.8/3.9) and shared-libpython builds; Windows embeddable distribution and PyInstaller onefile (`results/IR_windows.md`, cases E / E2) |

## 2. How objects are found

| Step | DFRWS 2025 | pyforensics |
|---|---|---|
| `_PyRuntime` | Linux `.dynsym` / Windows export table (§3) | Same `.dynsym` idea for ≤3.12; 3.13+ `_Py_DebugOffsets` cookie scan, no symbols |
| Structure layouts | Python-specific ISF from **debug symbols** with dwarf2json (§4) | `_Py_DebugOffsets` (3.13+) plus offset tables generated from CPython sources (`tools/gen_offsets`, 3.8–3.12), bundled; no debug symbols needed |
| Versions evaluated | Python **3.8.10** (§4); the text notes 3.8 vs 3.11 differences in GC location and frames | Real dumps. Linux: 3.8.20, 3.9.25, 3.10.22, 3.11.18, 3.12.3/16, 3.13.18, 3.14.10, 3.15.2. Windows 10: python.org 3.8.10, 3.9.13, 3.10.11, 3.11.9, 3.12.10, 3.13.17, 3.14.10, 3.15.2. Free-threaded 3.13t–3.15t: `runtime` and `remotedebug` only |
| Object discovery | GC generation lists, starting from `sys` → `sys.modules` → `__main__`, then the classes, modules and functions in its scope (§3.1). Frame chains per thread (§3.2) | All GC lists (structural/hooks), **plus** a type-pointer scan of writable memory for code and bytes objects (code), **plus** freed pymalloc blocks and free lists (freed) |
| Identification | `ob_type` → `PyTypeObject`, `tp_name`, `tp_dict`; dict keys (§3.1, §3.1.1) | Layout invariants (a module *is* a dict + name pair, a function *is* code + globals + name) compared with the claimed `ob_type` / `tp_name` |
| Scope | Objects reachable from the entry-point module and its classes. Unused classes are out of scope by design (§3.1.1) | Every object of the kind, reachable or not; reachability itself is reported (`unattached`, `held-by`) |

## 2b. Where layouts and version-specific values come from (code, read 2026-12-04)

Both tools read objects through typed layouts rather than offsets scattered in plugin code. They differ in where a layout comes from and how many versions it covers.

| | DFRWS 2025 repository | pyforensics |
|---|---|---|
| Layout source | One Volatility ISF, `python_data_structures.json`.<br>- 71 user types, `producer: Hala Ali`.<br>- 3.8 layouts: `PyASCIIObject` has `wstr`; `PyFrameObject` has `f_valuestack`.<br>- The README describes generating such an ISF with dwarf2json from a `libpython3.Xd` debug build. | 3.13+: `_Py_DebugOffsets` read from the dump.<br>3.8–3.12: tables generated with `offsetof()` from CPython headers (`tools/gen_offsets`), one per version, bundled. |
| `_PyRuntime` | `.dynsym` (`elf_symbols` plugin), Windows `pe_symbols` | `.dynsym` (≤3.12), `_Py_DebugOffsets` cookie (3.13+) |
| Version-specific constants in plugin code | - `PYGC_HEAD_OFFSET = 0x170` (GC generations inside `_PyRuntime`) and a 24-byte generation stride (py_class/code/function/module)<br>- `interpreters_head_offset = 0x20` (py_stack_call/var)<br>- non-ASCII `str` data at `+72` (core)<br>- process filter `python_modules = ["python3.8"]`<br>- The docstrings say "Python 3.8 (support for other versions can be added by extending the python_modules list)". | No CPython structure offsets in plugin code. The `str` state bits, `bytes.ob_shash` and the pymalloc pool header and pool size, which were constants when this section was first written, now come from the offset tables too.<br>Constants that remain describe other formats: glibc x86-64 chunks (`mallocobj`), the 16-byte `.pyc` header and 8-byte pointers. |
| Type identification | `ob_type` → `tp_name` string | built-in type addresses from `.dynsym` + layout invariants; `tp_name` is not trusted |
| Versions covered by the shipped files | 3.8 | 3.8–3.15 |

**Consequence:** another Python version needs three things in the DFRWS code: a new ISF, new values for the constants above, and a new process-name entry. In pyforensics, 3.13+ needs nothing, and ≤3.12 needs one generated table per minor version.

This is a statement about the scope of the published artefact (the paper evaluates 3.8.10), not a criticism of the method.

## 3. Capabilities side by side

| Capability | DFRWS 2025 | pyforensics |
|---|---|---|
| Classes and instance attribute **values** (e.g. Fernet keys in an instance) | ✅ `Py_Class` | ✅ `objects` (3.8–3.15: instance dict, 3.11 managed dict, 3.12 dict-or-values, 3.13+ inline values, `__slots__`; `--instances` from the GC lists) |
| Modules with name, package, file, init state | ✅ `Py_Module` | ✅ `modules` (kind, stdlib/site/app tier, loader; `--hidden` module objects absent from `sys.modules`) |
| Functions with module and file | ✅ `Py_Function` (file from `func_globals['__file__']`) | ✅ inside findings; the file comes from `co_filename`, so exec'd code shows as `<string>` and not as the hosting script |
| Bytecode disassembly | ✅ `Py_Code`, for functions in scope | `--dump` writes a loadable target-version `.pyc` (3.11+ de-specialised) for any code object; no built-in disassembler |
| Call stacks with **local variable values** | ✅ `Py_Stack_Call`, `Py_Stack_Var` | ✅ `stack` (3.8–3.15 frames, lines from the version's line table, `--locals`; `--generators` adds suspended generator / coroutine frames) |
| Code objects not owned by any function (exec / compile / marshal.loads) | – (code is reached through functions) | ✅ `code`: `unattached`, with `held-by` |
| Marshalled code in bytes / `.pyc` images / raw or freed memory | – | ✅ `code` (version-aware pure-Python marshal reader) |
| Freed objects (after `del` + `gc.collect()`, the counter-measure in §4.4) | – (named as a limitation, §4.5) | ✅ `freed` (E2: 94–100 % recovery for most kinds) |
| Forged `ob_type` / `tp_name`, module mimics, `sys.modules` substitution | – (`ob_type`/`tp_name` are the identification) | ✅ `structural` (taxonomy 2.1–2.4) |
| Code run with non-module globals (dict-only exec), resurrected objects | – | ✅ `structural` (1.12, 1.15) |
| Interpreter hooks: trace/profile, `sys.monitoring`, audit hooks, PEP 523, import hooks, builtins, codecs, monkeypatches | – | ✅ `hooks` (17 PoC hooks) |
| PEP 768 `sys.remote_exec` residue (3.14+) | – (pre-3.14 work) | ✅ `remotedebug` |
| Windows | ✅ | ✅ x64 (32-bit WoW64 processes are reported but not analysed) |
| PyInstaller | ✅ | ✅ onefile, Windows 3.12 (`ir_win` case E2) |

## 4. Evaluation

| | DFRWS 2025 | pyforensics |
|---|---|---|
| Subjects | Open-source malware run in VMs: BTC-Clipper, Python-Ransomware, GonnaCry, PythonRAT; PythonRAT also as a PyInstaller build (§4) | Benign re-creations only (project rule: no real malware): 7 variants of taxonomy techniques (T1), 17 hooks (H1), code tricks (C1), PEP 768 (E1), freed residue (E2), and published loading chains (W4SP, cookiezlog, fshec2, dbgpkg, `.pth`) (RW). Also 8 real applications for false positives |
| Ground truth | Python AST of the source → objects to extract (§4.1) | `id()` of each planted object printed by the target, scored by **exact address** |
| Metrics | Extraction accuracy (100 % on 4 samples), plugin run time (~3–19 s), artifacts recovered | Detection per technique and version, false positives on controls and real applications, recovery rate (freed) |
| Versions × builds | 3.8.10 | 3.8–3.15 on Linux (several builds) and Windows 10 (python.org builds) |

The paper's introduction cites fshec2 as a bytecode-compilation threat but does not evaluate it. In RW, the module of the re-created fshec2 loading chain is listed on 3.11 and 3.13 (`structural`, `modules --hidden`: module object not in `sys.modules`), but only as `info`, not flagged. Its functions are recovered with `code --all --dump` after the `.pyc` was deleted from disk.

## 5. Where the approaches meet, case by case (our expectation from the documented design)

This column is reasoning from the paper's description. **It was not run.**

| Case | DFRWS 2025 (expected from §3) | pyforensics (measured) |
|---|---|---|
| W4SP stage 2: `exec` into the temp script's `__main__` | The functions are visible in `Py_Function`/`Py_Code`, attributed to the temp script's `__file__`. Nothing marks them as exec'd | `string-defined-function` ×4 (`co_filename='<string>'` in a non-library module) |
| cookiezlog: `exec(marshal.loads(...), {})` | The functions live in a throw-away dict, not in `__main__` or a class, so they are outside `Py_Class`/`Py_Function` scope. The beacon thread's frame is visible in `Py_Stack_Call` | `dict-only-execution` + unattached `main.py` code |
| fshec2: `.pyc` loaded by importlib, then deleted | The module is reachable through its package attribute. Its functions and polling frame are visible; the sourceless origin is not flagged | unattached `full.py` code |
| dbgpkg: `sys.modules['requests']` → `Proxy` | No integrity check of `sys.modules` is described | `namespace-substitution` ×2 |
| `.pth` in site-packages | Runs inside `site`; its functions live in a function's locals. The thread frame is visible in `Py_Stack_Call` | `string-defined-function` ("with the globals of stdlib module 'site'") |
| Taxonomy 2.1/2.2 (forged `ob_type` / `tp_name`) | Identification relies on these fields | `type-pointer-swap`, `type-name-spoof` |
| GonnaCry-style `del` + `gc.collect()` | Named as a limitation (§4.4–4.5) | `freed` recovers str/bytes/dict/code from freed blocks (E2) |

### 5b. The controlled experiments (T1, H1, E1, E2), same method: expectation from §3, not run

**Visible** below means the object would appear somewhere in the DFRWS output. **Recognised** means its anomaly would be pointed out. The DFRWS plugins are inventories, so no row is ever "flagged"; recognition is up to the analyst.

| Test | What is planted | DFRWS 2025: visible? / recognised? | pyforensics |
|---|---|---|---|
| T1 1.12 Dict-Only Execution | function whose `__globals__` is a private dict | Only if a module or class dict references it. Its globals have no `__file__`, so the file column is empty / no | `dict-only-execution` |
| T1 1.15 Finalizer Resurrection | object revived in `__del__` | Yes, as an instance if referenced from `__main__` or a class. The FINALIZED GC bit is not examined / no | `finalizer-resurrection` |
| T1 2.1 Type Pointer Swap | module with `ob_type` set to a class | Shown as an instance of the claimed class: identification is by `ob_type`, and `Py_Module` only takes modules / no | `type-pointer-swap` |
| T1 2.2 Type Name Spoofing | heap type named `function`, `__module__='builtins'` | Listed under the forged `tp_name` / no | `type-name-spoof` |
| T1 2.3 Custom Type Mimicry | `ModuleType` subclass instance outside `sys.modules` | Not reached through `sys.modules`. If a variable references it, it shows as an instance of the subclass / no | `module-mimic` |
| T1 2.4 Namespace Substitution | `sys.modules['base64']` is a `SimpleNamespace`; a module with a fake `__builtins__` | No integrity check of `sys.modules` or `__builtins__` is described / no | `namespace-substitution` |
| T1 3.4 Marshal Serialization | code shipped as `marshal` bytes and loaded | Bytes held in a variable show as a value, not decoded as code. The loaded function shows like any other / no | marshal stream decoded + function linked |
| H1 Python-level hooks (H02, H07–H12) | wrapper functions installed in `sys`, `builtins`, `threading`, `codecs`, `sys.meta_path`, `os` | The wrapper is listed by `Py_Function` if it is defined in `__main__` or an imported module. Where it is installed is not examined / no | `hooks`, by comparing with the default state |
| H1 C-level state (H01, H03–H06, H13–H15) | `c_traceobj`/`c_profileobj`, `sys.monitoring` callables, audit hook chain/list, `eval_frame`, C-module function replaced, native `.so` hooks | These fields are not read (the plugins read `PyThreadState` only to reach frames) / no | `hooks` |
| E1 PEP 768 (3.14) | `sys.remote_exec` script path and source left in thread state and freed memory | Out of scope: 3.8.10 predates PEP 768 / no | `remotedebug` |
| E2 freed objects | str/bytes/dict/code after `del` + `gc.collect()` | Freed objects are off the GC lists. §4.4 names this as the GonnaCry counter-measure / no | `freed` |

The Hala Ali dissertation (VCU 2026, chapter 4) reports that 7 of its 68 techniques evade all three plugins tested there (`py_interpreter`, `py_gc`, `py_heap`). Those plugins list module objects; they are not the DFRWS 2025 plugins compared here. The T1 rows above are our own variants, which differ from the dissertation's text; the published forms are tested in `results/T2_taxonomy_text.md`. The DFRWS 2025 paper itself names corrupting or manipulating Python objects as future work. pyforensics' structural checks are our implementation of that direction.

## 6. What pyforensics does not do that DFRWS 2025 does
Stated plainly so the write-up does not overclaim:
- Frames, locals, classes, instances and modules are covered since 2026-12-04 by
  `stack`, `objects` and `modules` (3.8–3.15, scored against ground truth in
  `results/IN_inspect.md`, `results/M315_py315.md` and `results/W10_windows.md`). These follow the same idea as `Py_Stack_Call` /
  `Py_Stack_Var` / `Py_Class` / `Py_Module`; what differs is the version range and
  where the layouts come from (§2b), not the concept.
- PyInstaller was tested on Windows only (onefile, 3.12). Windows is supported for x64 processes only (no 32-bit WoW64).
- No disassembler (we write `.pyc` files for external tools).

A combined workflow would use the DFRWS plugins to see the application, and pyforensics to find what tries not to be seen.

## 7. What is new here, as far as we know, and what is not

**New as far as we know.** We searched published papers and public code, not everything. We read chapter 4 of the
dissertation on 2026-12-26:
- code-centric enumeration with unattached, marshal and freed code (the dissertation proposes this, §4.6.4);
- layout-based checks, tested on our own variants of the taxonomy's object-forgery techniques;
- hook-state analysis;
- PEP 768 residue;
- freed-object recovery.

**Not new:**
- Python runtime memory analysis as such (DFRWS 2025 was first).
- Stack, local-variable, class, instance and module inspection (DFRWS 2025 did these
  first; ours is a multi-version reimplementation from the offsets provider).
- Multi-version symbol-less object walking. That is infrastructure: G DATA's 2026 work covers 2.7–3.14 without symbols, and we cite it (G DATA Advanced Analytics, cyber.wtf blog, May 2026: py-spy's `objects` walker with a Volatility 3 ElfCoreDump layer).
- Module inventory and hidden-module discovery (MEM-SBOM, §8, does this, with a wider
  search than ours).

## 8. MEM-SBOM (same authors, 2026)

**Reference:** H. Ali, A. Case, I. Ahmed, "What You See Is Not What You Execute: Memory-Based Runtime SBOM
Generation for Supply Chain Security", arXiv:2606.22827 (under review, Computers &
Security). **Code:** github.com/HalaAli198/MEM-SBOM (Apache-2.0; created 2026-02, last
push 2026-07). We read the code on 2026-12-04 and did not run it.

**What it does:** it reconstructs a runtime SBOM, the set of modules a Python process
actually loaded, and writes it as CycloneDX:
- modules from four sources, merged: `sys.modules`, thread stacks (the module whose
  code is running, from `f_globals['__name__']`), the GC lists, and a linear heap scan
  for module objects that the GC does not track;
- package versions from module attributes (`__version__`, ...), with installed
  metadata as fallback;
- a dependency graph from bytecode (`IMPORT_NAME`, `IMPORT_FROM`, call targets) and
  module dicts;
- child processes of the application merged into one SBOM;
- CPython 3.6–3.15, Linux and Windows.

**Layouts:** per-version handler classes over an ISF made with dwarf2json from the
distribution's debug build (`python3.x-dbg`), plus a kernel ISF. On 3.13+ the plugins
read `_Py_DebugOffsets` to find the interpreter list; struct layouts still come from
the ISF.

### 8a. Where the two overlap

| Area | MEM-SBOM | pyforensics |
|---|---|---|
| Module inventory with stdlib / third-party / application classes | ✅ core goal | `modules` (supporting plugin) |
| Modules missing from `sys.modules` | ✅ GC walk **and** a heap scan (also finds GC-untracked module objects) | `modules --hidden` (GC lists only) |
| Module whose `ob_type` was swapped | the heap scan accepts objects typed `dict` whose layout is a module with `__name__`, and module subclasses | `structural`: layout invariants for any claimed type (2.1 with an unrelated class) |
| Thread stacks | module, function, file, line per frame | `stack`: the same plus local variable values, and suspended generator / coroutine frames |

So module inventory is not a contribution we claim (§7). In the write-up, `modules` is
supporting tooling and MEM-SBOM is cited for runtime module enumeration.

### 8b. What MEM-SBOM does not cover (read in its code)

- **Freed objects.** The heap scan accepts a header only when
  `1 <= ob_refcnt <= bound`. In a freed pymalloc block the first word, `ob_refcnt`, is
  overwritten with the freelist pointer, so freed objects fall outside the scan.
  The repository has no freed-memory logic. (`freed`, `code`)
- **Code without a module.** Attribution is per module. Code run through `exec` /
  `compile` / `marshal.loads` without a module object, marshal blobs, and `.pyc` images
  in memory are outside its question. (`code`)
- **Object forgery in general.** Types are named from `tp_name`, with the two
  module-specific exceptions above. Arbitrary type swaps, spoofed type names, module
  mimics and namespace substitution are outside its scope. (`structural`)
- **Interpreter hooks** (trace/profile, `sys.monitoring`, audit hooks, PEP 523, import
  hooks, builtins, codecs) and **PEP 768** residue: no code for either. (`hooks`,
  `remotedebug`)
- **Values:** no local variables, instance attributes or suspended coroutine frames.
  (`stack`, `objects`)

### 8c. What pyforensics does not do that MEM-SBOM does

- SBOM output (CycloneDX), package versions, dependency graphs, merging a process tree.
  We do not plan to: supply chain and SBOM are out of scope.
- CPython 3.6 and 3.7.
- A heap scan for GC-untracked module objects.

### 8d. Practical difference

MEM-SBOM needs a matching debug build per Python version to produce its ISF.
pyforensics needs no Python symbols: 3.13+ layouts come from `_Py_DebugOffsets` in
memory, and ≤3.12 from bundled `offsetof()` tables. That matters for interpreters
without a distribution debug package: uv / python-build-standalone static builds and
interpreters embedded in other programs.

**In one sentence:** MEM-SBOM answers "what software did this process load?" (supply
chain). pyforensics answers "what ran, and what tried not to be seen?" (evasion and
execution evidence). This is a difference of scope, not of quality.

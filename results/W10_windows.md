# W10 — Windows 10 x64: every plugin on one dump, CPython 3.8–3.15

**This is a preview build.** The same tests on a released Windows 10, with the same results: [W22H2_windows.md](W22H2_windows.md).

Dump: `E:\pyf-dumps\w10_all\w10_all.vmem` (+ `.vmss`), 2026-12-08.

- **Guest:** Windows 10 Pro Insider Preview build 16184, x64, 4 GB RAM (VMware Workstation).
- **Interpreters:** python.org installers, per user, under `C:\pyf\py3XX`:
  - 3.8.10, 3.9.13, 3.10.11, 3.11.9, 3.12.10, 3.13.17, 3.14.10 and 3.15.2;
  - 3.13t, 3.14t and 3.15t (the free-threaded builds from the same installers).
- **Processes:** `run_all.ps1` (in the lab share) started the same scenario scripts as on Linux, 73 Python processes in total.
  - Scenarios: baseline, E2, C1, T1 PoC and control, H1 PoC and control, inspect, and the three E1 targets on 3.14 and 3.15.
  - Paths come from `PYF_RUN` (`C:\pyf\run`). The truth files are `results/W10_*truth*`.

How the dump was analysed:
```
vol -c E:/pyf-dumps/w10_all/w10_all.volcfg.json -p plugins -f w10_all.vmem windows.python.<plugin> ...
```

- **Kernel base.** On build 16184, Volatility's kernel scan picked `hal.dll`'s base as the kernel base.
  - The saved config pins `kernel.offset` to the real `ntoskrnl` base (`0xfffff80088891000`).
  - The kernel PDB is `ntkrnlmp.pdb` (GUID `B8C6E5BBE2374153A72691F1F07324B2`, age 1). Volatility downloaded it as usual.
  - This is a Volatility layer issue on this preview build, not specific to pyforensics. `windows.pslist` needs the same config.
- **Python symbols:** none were used.

## Scores

| Check | Result | Scorer |
|---|---|---|
| runtime: Python processes found / version / build / interpreter TIDs ⊆ `_ETHREAD` list | **73/73** each | `tools/w10_runtime_score.py` |
| runtime: baseline thread ids exact (incl. native ids from `GetCurrentThreadId`) | **11/11** | same |
| T1 taxonomy (our variants of 7 techniques, see `T1_taxonomy.md`) | **7/7 on all 8 versions**, controls 0 | `tools/t1_score.py` |
| H1 hooks (17 PoC hooks) | every planted hook detected; controls 0 suspicious | `tools/h1_score.py` |
| C1 code stages A–E | **8/8** versions, exactly 1 unattached object per C1 process | `tools/c1_score.py` |
| C1 stage F: dumped `.pyc` loaded in the real target interpreter (in the guest) | all loaded; every one with a stage source verified field by field, **0 problems** | `scenarios/code_pyc_verify.py`, `results/W10_c1_pyc_verify.txt` |
| E1 PEP 768 (`sys.remote_exec`) | script path **6/6** with the right TID; in both idle targets also the freed path copy and the freed script source (242 B, the truth's length with CRLF line ends; the CSV keeps a preview, the dumped file was not kept); churn targets path only, as on Linux; no rows for non-injected processes | `results/W10_remotedebug_sources.csv` (`--sources`) |
| E2 freed residue | same pattern as Linux (below) | `tools/e2_score.py` |
| inspect (stack / modules / objects) | **100 %** on every item (stack 16/16, locals 32/32, values 196/196, ...) | `tools/inspect_score.py` |

Details:
- **H1:** H04 (`sys.monitoring`) exists only on 3.12+.
  - H14 and H15 (C-level audit hook / profile function) need a small native library the PoC builds with `cc` on Linux, so they were skipped on Windows.
- **C1 stage F:** each process dumped 10–14 `.pyc` files; 9–13 of them had a stage source to verify against.
  - The rest have no stage source to compare against: one `<lambda>` per process that `collections.namedtuple` `eval`s under `<string>` (`NO-REF`), and dumped code whose file is not a stage file. The check is field by field, not a byte comparison with a fresh `.pyc`.
  - On 3.11+ the hot function's bytecode was specialised and de-specialised back to exactly what `compile()` produces.
- **E2:** str, ustr, int and code give 100/100 everywhere. float gives 94–100.
  - list, tuple (≤3.13) and func (≤3.10) score 0 for the reasons in `E2_freed_residue.md`, and their marker strings are still recovered.
- **code:** 200 unattached code objects per E2 process (its 200 exec'd snippets) and 1 per C1 process (stage A), the same as `M315_code.csv` on Linux.

E2 per type (recovered / 100):

| Version | str | ustr | bytes | dict | list | tuple | float | int | code | func | instance |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 3.8.10 | 100 | 100 | 100 | 100 | 0 | 0 | 94 | 100 | 100 | 0 | 100 |
| 3.9.13 | 100 | 100 | 90 | 100 | 0 | 0 | 99 | 100 | 100 | 0 | 100 |
| 3.10.11 | 100 | 100 | 100 | 93 | 0 | 0 | 94 | 100 | 100 | 0 | 100 |
| 3.11.9 | 100 | 100 | 100 | 100 | 0 | 0 | 95 | 100 | 100 | 100 | 100 |
| 3.12.10 | 100 | 100 | 100 | 100 | 0 | 0 | 98 | 100 | 100 | 99 | 99 |
| 3.13.17 | 100 | 100 | 100 | 100 | 0 | 0 | 99 | 100 | 100 | 98 | 100 |
| 3.14.10 | 100 | 100 | 100 | 100 | 0 | 100 | 100 | 100 | 100 | 100 | 100 |
| 3.15.2 | 100 | 100 | 100 | 100 | 0 | 100 | 100 | 100 | 100 | 100 | 100 |

## What is different on Windows (and how the plugins handle it)

| Topic | Linux | Windows |
|---|---|---|
| Process list / mappings | `pslist`, VMAs | `pslist`, VAD tree; an image VAD covers the whole DLL (EXECUTE_WRITECOPY), so "writable" means a write protection |
| `_PyRuntime` ≤3.12 | `.dynsym` of the interpreter / libpython | export table of `pythonXY.dll` (`pesym.PeImage`) |
| 3.13+ | `_Py_DebugOffsets` cookie | same, no change |
| Struct layouts ≤3.12 | tables built with gcc (LP64) | tables built with MinGW-w64 gcc `-DMS_WIN64` (LLP64; `offsets/windows/`) |
| Thread ids | `unsigned long` = 8 bytes; `thread_id` = `pthread_t` | `unsigned long` = 4 bytes, so later fields move; `thread_id` = `GetCurrentThreadId()`, cross-checked with `_ETHREAD.Cid.UniqueThread` |
| Paths | POSIX, case-sensitive | VAD names have no drive (`\pyf\py313\python313.dll`), `co_filename` does (`C:\pyf\...`); compared case-insensitively (`paths.py`) |
| Standard library location | `/usr/lib/python3.X/` | `<install>\Lib\`, `<install>\DLLs\`; site = `<install>\Lib\site-packages\` |

Findings:
- **DLL export pages are only partly resident per process.**
  - A shared DLL's pages are backed by prototype PTEs, and in a given process only the pages it touched are in its page tables. Volatility does not resolve prototype PTEs.
  - At first `_PyRuntime` was unresolved in some ≤3.12 processes, and type resolution was incomplete: code rows were 1,057 instead of 6,278.
  - The fix has two parts:
    - The export table is read page by page, keeping every readable entry.
    - The readers of every process that maps the same DLL at the same base are combined, since Windows maps a DLL at the same base in every process.
- **MinGW must be told the target is 64-bit Windows.** Without `-DMS_WIN64`, `SIZEOF_VOID_P` is 4 and 3.8–3.10 get 15-bit digits. The python.org builds use 30-bit digits, which was checked with `sys.int_info` in the guest.
- **3.13+ tables vs memory:** 0 conflicts. On 3.15 only `runtime_state.size` and `interpreter_state.size` differ, and sizes are not used for layout.
- **Large objects (> 512 B)** live in the Windows NT heap, not glibc chunks. At first `python.freed` parsed only glibc chunk headers and found nothing on Windows. It now walks the NT heap (`pyforensics/winheap.py`): each process's own freed truth JSON is recovered 32/32. Details: `W10_ntheap.md`.
- **The freed-source scan of `python.remotedebug` needed two fixes.** Both were found on this dump and apply to Linux too.
  - **Partly resident pools.** The scan read each 16 KiB pymalloc pool in one piece, so a pool with any non-resident page was skipped. On Windows that dropped the injected script's freed `bytes` object even though it was intact.
    - Pools are now read page by page, and missing pages are zero-filled (`Mem.read_padded`).
  - **Data literals.** The truth JSON lines that two non-injected processes had written and freed parse as Python dict literals, so they were reported as `freed-source`.
    - Text made only of literals (dict / list / constants / `true`, `false`, `null`) is now treated as data.
  - Linux re-check after both fixes: `m315`, `m315t` and `m315uv` are unchanged, `e1_t0` is unchanged, and the no-injection control `embedded_gdb` with `--sources` still has 0 rows.
- **Main thread:** On Linux the main thread's TID equals the PID; on Windows it does not. `tools/inspect_score.py` now picks the non-worker thread.

# RNW: interpreters whose DLL is not called pythonXY.dll (Windows)

Date 2026-12-26. The Windows counterpart of [RN_renamed.md](RN_renamed.md). Until now a renamed `python.exe` was found
through its `pythonXY.dll`, and a process whose DLL had another name was missed. The test also uncovered a larger
problem, which has nothing to do with names (section 2).

`scenarios/renamed_win.py` (harmless; run by `lab/guest/renamed_run_win.ps1`) copies `python.exe` and `pythonXY.dll` of eight
python.org versions, gives both files other names, and writes the new DLL name into the import table of the copied
`python.exe`. Each copy runs the ground-truth program of the inspection test (`scenarios/inspect_target.py`), and each
normal interpreter runs it once as a control. Every DLL, also in the controls, is used by one process only. The
expectations are written in that script.

## 1. How a renamed DLL is found

When no image named like Python gives a consistent runtime, `runtime.runtime_by_content` examines every PE image of 1 MiB or more:

1. It counts as an interpreter when it has a section `PyRuntim` (3.10+; `_PyRuntime` is at its start) or exports `_PyRuntime`.
   The export pages may come from another process that maps the same file.
2. If those pages are in no process, the writable sections are searched for the runtime itself: a pointer to an
   interpreter whose first thread points back to it. This is needed for 3.8 and 3.9.
3. The version comes from the image and not from its name, and the result counts only when every thread points back to
   its interpreter.

An image that a program placed in private memory, without a file, is examined in the same way.
A related fix, on both systems: a 3.9 image called `python38.dll` was read with the 3.8 table and looked right. Now a
version that the image itself contains goes before the version in its name.

## 2. The larger problem: a DLL that only one process uses

**First dump, plugins fixed before it.** `runtime` listed all 16 processes with the right version, but the other plugins failed
on 15 of them, renamed or not. Object values: 54 of 196 in the renamed processes, 38 of 196 in the controls
([RNW_score_first.txt](RNW_score_first.txt)).

- **Cause.** The plugins looked up `PyCode_Type` and the other built-in types by their exported names. Windows had only
  6 of the 13 to 16 pages of the export directory in memory for a DLL that one process uses. Earlier tests did not show this: in
  `w10_all` eight or more processes share each DLL, and together they hold the pages. In `ir_win` the pages happened to be there.
- **With the plugins as they were before 26 December**, `runtime` itself could not analyse 5 of the 8 controls (3.8–3.12, normal names).
- **Fix** (`plugins/pyforensics/statictypes.py`). When a name cannot be looked up, the type is found through living objects: the
  type of the `builtins` dictionary leads to `type`, and every static type in the image's data has `type` as its type,
  itself first in its `tp_mro`, and its name in `tp_name`. Exported symbols are still preferred, because a name can be forged.
- **Check against real symbols.** In `w10_all`, where the export pages are present, all 45 to 47 addresses found this way
  equal the exported symbols in all 70 processes with a default build, 3.8–3.15.
- `hooks` no longer lists CPython's own frame evaluation function as a replaced one when its symbol is not in memory (≤3.10).

## 3. Second dump, taken after the fix

The scenario was run again and a new memory image was taken. The plugins were not changed between this dump and the score. The
image was analysed where the VM keeps it (4 GB; not kept as a separate file, not in the sample package).

| Files | Real version | Plugins before 26 December | Now |
|---|---|---|---|
| `svchost.exe` + `msvcore8.dll` | 3.8.10 | missed | found |
| `RuntimeBroker.exe` + `python38.dll` (states the wrong version) | 3.9.13 | listed as 3.8, not analysed | found as 3.9.13 |
| `OneDriveUpd.exe` + `wlansvc10.dll` | 3.10.11 | missed | found |
| `dllhost.exe` + `python312.dll` (states the wrong version) | 3.11.9 | listed as 3.12, not analysed | found as 3.11.9 |
| `taskhostw.exe` + `netprof12.dll` | 3.12.10 | missed | found |
| `conhostsvc.exe` + `mfcore413.dll` | 3.13.17 | missed | found |
| `SearchIdx.exe` + `d3dcomp14.dll` | 3.14.10 | missed | found |
| `ctfmonsvc.exe` + `winhttp15.dll` | 3.15.2 | missed | found |
| Controls, 3.8–3.12, normal names | five versions | listed, not analysed | analysed |
| Controls, 3.13–3.15, normal names | three versions | `runtime` complete | the same |

- `runtime` ran on all processes of the image and listed no other process.
- **`stack`, `modules`, `objects`:** every item correct in all 16 processes (2 × 196 values, 2 × 32 modules, 2 × 32 locals;
  [RNW_score.txt](RNW_score.txt)).
- **`structural`, `hooks`:** the same findings for a renamed process and its control, no `suspicious` row. **`code`:** the
  same live code; up to three rows differ per pair, all of them leftovers in freed or raw memory. **`freed`:** 283–710 rows, renamed and
  control within 7 % of each other. **`remotedebug`:** no rows, as expected.
- Being renamed is not rated `suspicious`. The note in `runtime` is the only sign.

Files: `RNW_*.csv`, `RNW_truth.jsonl`, `RNW_ctl_truth.jsonl`, `RNW_ps.txt`; `RNW_runtime_before.csv` is this image with the earlier plugins.

## 4. Simulation on older dumps

The DLL and `.exe` names were hidden from the plugins on `w10_all` (73 Python processes) and `ir_win` (7). `runtime` found all 80 with the
same version, address and threads in each of three variants: other names; other names and no help from other processes; no
file name at all, as for a DLL that a program loads from memory. With the normal names, the output of `runtime` on `w10_all`, `ir_win`
and `blind4` is the same as before.
So is the output of `structural`, `code`, `objects`, `freed`, `stack`, `modules` and `hooks` on `ir_win`, and of `stack`, `modules`,
`remotedebug` and `hooks` on `w10_all`. `structural`, `code`, `objects` and `freed` were not run again on `w10_all`.

## 5. Still open

- A DLL that exists only in private memory was simulated, not tested on a real case. An image whose PE header was wiped is missed.
- An interpreter linked statically into another program was not tested.
- 32-bit interpreters are listed by name only.
- `_PySet_Dummy` and `_PyEval_EvalFrameDefault` have no replacement when their export page is not in memory.

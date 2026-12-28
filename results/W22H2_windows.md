# W22H2 — Windows 10 22H2: the Windows tests again on a released build

2026-12-28. Until now the Windows tests ran on a preview build (Windows 10 Pro Insider Preview 16184, [W10_windows.md](W10_windows.md)).
Here the same tests ran on a released Windows. **The plugins were not changed**, neither before nor after.

- **Guest:** Windows 10 Pro 22H2, x64, build 19045.2965, 4 GB RAM (VMware Workstation). Installed from Microsoft's ISO
  `Win10_22H2_English_x64v1.iso` (SHA-256 `a6f470ca6d331eb353b815c043e327a347f594f37ff525f17764738fe812852e`, the value Microsoft
  publishes). No network card, so no update changed the build. `lab/winvm.py` creates the machine.
- **Interpreters:** the same as before: python.org 3.8.10, 3.9.13, 3.10.11, 3.11.9, 3.12.10, 3.13.17, 3.14.10, 3.15.2, and the
  free-threaded 3.13t, 3.14t, 3.15t. Guest script: `lab/guest/setup_win.ps1`.
- **Kernel:** Volatility finds the kernel by itself. No saved config is needed, unlike on build 16184.
- The guest clock was nine hours ahead of UTC (it took the host's local time for UTC). Times in the image are off by that much.

## 1. All plugins on 73 processes

Guest script `lab/guest/run_all.ps1`; analysis and scores `tools/run_win_matrix.sh`; output in `w22h2_all/`.

| Check | Build 19045 | Build 16184 |
|---|---|---|
| `runtime`: found / version / build / thread ids | 73/73 each | the same |
| T1, seven hiding techniques, 3.8–3.15 | 7/7 on all 8 versions, no `suspicious` row in the controls | the same |
| H1, planted hooks (14 on 3.8–3.11, 15 on 3.12+) | all found, no `suspicious` row in the controls | the same |
| C1, code stages A–E | 8/8 versions | the same |
| E1, `sys.remote_exec` | script path 6/6; freed source in the two idle targets | the same |
| `stack`, `modules`, `objects` | every item correct (values 196/196, locals 32/32, modules 32/32) | the same |
| NT heap: each process's own freed JSON text | 32/32 | the same |
| E2, deleted objects | see below | see below |

**E2** differs by a few objects, because freed memory is reused at random. Of 100 deleted objects each: `str` 95 on 3.8 and 99 on
3.9 (before: 100 and 100), `dict` 91 on 3.10 (before: 93). Every other cell is the same, including the zeros for `list`, `tuple` (up to 3.13)
and `func` (up to 3.10).

**C1 stage F.** 187 `.pyc` files were loaded in the guest's real interpreters (`w22h2_all/c1_pyc_verify.txt`). All loaded. Every file from live
code and marshalled data that has a source to compare with equals what the interpreter compiles from it. Seven files do not: one per version except 3.11, always the freed
body of the same class, already partly overwritten. The plugin marks them `freed` and `partial`. (The check on build
16184 was made with an earlier plugin version that wrote no such files.)

## 2. Renamed interpreters

The test of [RNW_renamed_windows.md](RNW_renamed_windows.md): eight copies of `python.exe` and its DLL under other names, eight controls, each DLL
used by one process only. Output in `rnw_win22h2/`.

- `runtime`: 16 of 16 found with the right version, two of the DLLs named after another version. No other process listed.
- `stack`, `modules`, `objects`: every item correct in all 16 processes (2 × 196 values).
- `structural`, `hooks`: the same findings for a renamed process and its control, no `suspicious` row. `remotedebug`: no rows.

## 3. Sample image

`final_win` was made again on this build: [FINAL_windows.md](FINAL_windows.md).

## Not repeated on this build

- Blind test 4 (`BL4_*`) and the incident image `ir_win` stay as they are, on build 16184. A blind test cannot be repeated blind.
- Windows 11 was not tested.

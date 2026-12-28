# RN: interpreters whose file is not called python (Linux)

Date 2026-12-26. Before this change every plugin skipped a Linux process unless a mapped file was named `python*` or
`libpython*`. A copied and renamed interpreter was missed. So was an interpreter whose file was deleted while it ran,
whatever its name: Volatility prints such a path with a space in front, and the name test did not expect that.

## What changed

When no image named like Python gives a consistent runtime, `runtime.runtime_by_content` checks every mapped ELF file:

1. The file counts as an interpreter when it defines the dynamic symbol `_PyRuntime`. Extension modules need that symbol, so
   `strip` does not remove it. If the symbol table is not in memory, the 3.13+ cookie in the file's writable data decides.
2. The version comes from the image and not from its name: from `_Py_DebugOffsets` (3.13+), from `Py_Version` (3.11+), or
   from the version strings in the image (3.8–3.10).
3. The runtime counts only when every thread points back to the interpreter that lists it.

`python.runtime` adds the note "found by content: the file name does not tell". A file that is known not to be an
interpreter is examined once per memory image.

## Dump with renamed interpreters

Dump `E:\pyf-dumps\rn_renamed` (Ubuntu 24.04 guest, 2026-12-26). `lab/guest/renamed_run.sh` runs the ground-truth program of
the inspection test (`scenarios/inspect_target.py`, harmless) under 11 renamed interpreters and under 8 normal ones as
controls. The expectations are written in that script; the plugins were not changed between dump and score.

| File | Real version | Before the change | Now |
|---|---|---|---|
| `kworker` | 3.8.20 | missed | found |
| `python3.12` (a name with the wrong version) | 3.9.25 | listed as 3.12, with a wrong interpreter ID and no threads | found as 3.9.25 |
| `sshd` | 3.10.22 | missed | found |
| `atd`, deleted while it runs | 3.10.22 | missed | found |
| `rsyslogd` | 3.11.18 | missed | found |
| `cron` | 3.12.3 | missed | found |
| `memfd:udevd`, never a file on disk | 3.12.3 | missed | found |
| `node`, uv build | 3.12.16 | missed | found |
| `dbus-daemon` | 3.13.18 | missed | found |
| `agetty` | 3.14.10 | missed | found |
| `chronyd` | 3.15.2 | missed | found |

"Before" is the current code with the search by content switched off. `runtime` ran on all processes of the image. It
listed no process that is not Python.

- **`stack`, `modules`, `objects` against the truth:** every item correct in all 11 processes (271 of 271 values, 44 of 44
  worker locals, 44 of 44 modules; `RN_score.txt`).
- **`structural`, `hooks`, `code` against the control of the same build** (10 processes; there is no control for the uv build):
  the same findings with the same severity, and no `suspicious` row. One exception: the 3.13 control has one more row, a
  freed `<module>` code object.
- **`freed`** on four renamed processes (3.9, 3.10, 3.12, 3.14) and their controls: 638 / 638, 640 / 641, 207 / 206 and
  386 / 381 rows. **`remotedebug`:** no rows, as expected, because nothing was injected.
- Being renamed is not rated `suspicious` by any plugin. The note in `runtime` is the only sign.

Files: `RN_*.csv`, `RN_truth.jsonl`, `RN_ctl_truth.jsonl`, `RN_ps.txt`.

## Simulation on eight older dumps

In a copy of the plugins the two functions
that read file names were switched off, so no image was recognised by its name, and `python.runtime` was run on all
processes.

| Dump | Python processes | Versions | Same version, build, address and image as by name |
|---|---|---|---|
| `inspect` | 7 | 3.8–3.14 | all |
| `m3839` | 14 | 3.8, 3.9 | all |
| `ir_linux2` | 10 | 3.10, 3.12–3.14 | all |
| `rw_real` | 17 | see `RW_realworld.md` | all |
| `m315uv` | 11 | 3.15, uv build | all |
| `m315t` | 4 | 3.15 free-threaded | all |
| `embedded_gdb` | 11 | 3.10–3.14, uv builds, free-threaded, and the Python inside `gdb` | all |
| `fp2_apps` | 21 | see `FP2_apps.md` | all |

- No other process was reported on any of these dumps.
- `structural`, `code`, `hooks`, `stack`, `modules`, `remotedebug` and `freed` on two processes of `ir_linux2` (3.10 and 3.14)
  gave the same output with and without the file names.
- With the normal plugins, `runtime` gives the same output as before the change on `ir_linux2`, `m315t`, `m315uv`,
  `embedded_gdb`, `fp2_apps` and `ir_win`, and it does not take longer.
- Unit tests with synthetic images: renamed, deleted and `memfd` files, a name with the wrong version, a runtime that is not
  consistent, unreadable symbol tables (`tests/test_elfsym.py`).

## Still missed

- A renamed interpreter that was built without exported symbols. `python.runtime --scan-all` finds it for 3.13+ only.
- Windows is covered in [RNW_renamed_windows.md](RNW_renamed_windows.md).
- Fixed later the same day: a file named after a neighbouring version up to 3.10 (a 3.9 binary called `python3.8`) could be read
  with the wrong table. The version in the image now goes first. On this dump the output of `runtime` stayed the same, except
  that the 3.9 process called `python3.12` is now recognised at once and no longer carries the note.

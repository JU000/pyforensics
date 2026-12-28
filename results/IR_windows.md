# IR case dump, Windows (2026-12-22)

The Windows "workstation" half of the incident cases in `docs/IR_SCENARIOS.md`: a poisoned dependency (A), a layered
loader (B) and a stealer that ships its own CPython (E, two packagings), each next to a clean control where one
exists, in one memory image. Everything is a harmless simulation: fake credentials tagged `PYFIR…`, "C2" names under
`.invalid`, loopback only, no subprocess in any payload.

- Guest: pyf-win10 (Windows 10 Pro Insider Preview build 16184, 4 GB), python.org CPython 3.11.9 / 3.12.10 /
  3.14.10 (per-user installs under `C:\pyf`), the 3.13.17 *embeddable* zip, PyInstaller 6.22.3 (onefile) on 3.12.10.
- Dump: `E:/pyf-dumps/ir_win/ir_win.vmem` (4 GB, + `.vmss`), taken right after the run (suspend → copy → resume).
  Volatility's automatic kernel base lands on `hal.dll` on this build (as for `w10_all`), so every command uses
  `-c E:/pyf-dumps/ir_win/ir_win.volcfg.json`: the saved config with `kernel.offset` moved 0x7D000 forward to the
  `ntkrnlmp` image (checked: `windows.pslist` then lists every process).
- Scripts: `scenarios/ir/ir_setup_win.py` (builds every case and writes the truth, then exits), `ir_launch_win.py`,
  `ir_stealer_e.py` (case E payload), the Linux case scripts it reuses, `lab/guest/ir_run_win.ps1` (run in the guest
  through `winshare\agent.ps1`).
- Ground truth: `results/ir_win/truth.json`, `pids.txt`, `launch.json`, `guest_run.log`, `os.txt`.
- Outputs: `results/ir_win/*.csv`, `pyc/` (from `code --dump`, plus the launcher from `code --all --dump`),
  `cmdline.csv` (`windows.cmdline`, OS cross-check), `score.txt` (`tools/ir_score.py results/ir_win`).

| PID | Label | Python | Role |
|---|---|---|---|
| 6280 | svc_a | 3.14 venv | Case A: API service whose venv has a poisoned `.pth` |
| 8044 | svc_a_ctl | 3.14 venv | control: same service, clean venv, same profile |
| 7812 | loader_b | 3.11 `pythonw.exe` | Case B: layered loader, launcher deleted, final stage only in memory |
| 484 | loader_b_ctl | 3.11 | control: a plain 3.11 service |
| 6600 | stealer_e | 3.13.17 embeddable | Case E: `…\AppData\Local\Temp\cab_c6e34c06\svchost.exe winupd.pyc` (renamed `python.exe`, `.pyc` only) |
| 2524 | stealer_e_ctl | 3.13.17 embeddable | control: the same runtime, not renamed, running the plain service |
| 8708 | stealer_e2 | 3.12.10 PyInstaller | Case E2: the same stealer packed as `MicrosoftEdgeUpdateCore.exe` (onefile, windowed) |

7956 / 7804 (venv `python.exe` redirectors) and 8236 (PyInstaller bootloader) are the launchers of 6280 / 8044 /
8708: on Windows a venv's `Scripts\python.exe` and a onefile exe both start the real interpreter as a child process.
They hold no interpreter (`runtime` lists none for them).

Common command prefix below: `vol -s $PYF_DATA/symbols -p plugins -f ir_win.vmem -c ir_win.volcfg.json`.

## Triage: which processes run Python, and which are compromised?

`windows.python.runtime` finds the interpreter in every case process, whatever the process is called and wherever
the runtime came from:

| PID | Process | Version | Method | Image (Python DLL) |
|---|---|---|---|---|
| 6600 | **svchost.exe** | 3.13.17 | debug_offsets | `\Users\jj\AppData\Local\Temp\cab_c6e34c06\python313.dll` |
| 8708 | **MicrosoftEdgeU** | 3.12.10 | exports+table | `\Users\jj\AppData\Local\Temp\_MEI0000202c2\python312.dll` |
| 7812 | pythonw.exe | 3.11.9 | exports+table | `\pyf\py311\python311.dll` |
| 6280 | python.exe | 3.14.10 | debug_offsets | `\pyf\py314\python314.dll` |

A `svchost.exe` with `python313.dll` from a `Temp` folder, and an "Edge update" process with `python312.dll` from a
`_MEI…` folder (PyInstaller's extraction directory), are findings in themselves. The process name is
`EPROCESS.ImageFileName`, cut to 15 characters; `windows.cmdline` gives the full path
(`C:\pyf\ir\drop\MicrosoftEdgeUpdateCore.exe`) and, for E, the payload file (`…\cab_c6e34c06\winupd.pyc`).

`structural` reports Severity `suspicious` only in compromised processes (none in the controls):

| PID | Check | Name | Detail (abridged) |
|---|---|---|---|
| 6280 | string-defined-function | harvest, upload, telemetry | compiled from a string with the globals of stdlib module `site` |
| 7812 | string-defined-function | `<module>` | defined at module level of `__main__` (`__file__='C:\pyf\ir\app_b\update_helper.py'`) by code compiled from a string |
| 7812 | code-provenance | fingerprint, seal, beacon | file name `C:\pyf\py311\Lib\_sysconfigdata_cache.py`, but the globals belong to no module and have no `ModuleSpec` (rule added 12-23; the same rows appear on Linux) |

The stealer processes (E, E2) have no `suspicious` structural row: their payload is ordinary code loaded from a
`.pyc` / the PyInstaller archive. They are found by `runtime` (above), `stack` and `objects` (below).

## Case A — poisoned dependency (`.pth`) in a 3.14 venv

Same payload as on Linux (`scenarios/ir/ir_pth_payload.py`; host name from `COMPUTERNAME`): a `.pth` line in the
venv's `site-packages` that decodes and runs a thread which reads `~\.aws\credentials`, `~\.kube\config` and the
service's `.env`, builds an upload to `collect.pyfir.invalid` and deletes the `.pth` file.

- `structural` / `code`: `harvest`, `upload`, `telemetry` (`<string>`, `site` globals).
- `stack --locals`: thread `pkg-telemetry` sleeping in `telemetry`; local `upload` shows
  `defaults=('http://collect.pyfir.invalid/u/pyfirad9de0a',)` (the C2 URL).
- `freed`: every fake secret: the four access keys and secret keys, the kube token, `DATABASE_URL`,
  `STRIPE_SECRET_KEY`, `JWT_SIGNING_KEY` (from the freed file buffers).
- `code --dump`: the `.pth` file name inside the payload's `.pyc`.
- Not found: the `.pth` line itself (also missed on Linux): it is executed once by `site` and freed early.

Score 16/17; the control shows none of the indicators.

## Case B — layered loader under `pythonw.exe` 3.11

Same construction as on Linux (base85 → bz2 → zlib → marshal → stage 2 → stage 3 marshalled in stage 2), built in
the guest with 3.11, the stage-3 file name `C:\pyf\py311\Lib\_sysconfigdata_cache.py` (looks like stdlib, does
not exist), started with `pythonw.exe` (no console), launcher deleted.

- `code`: `fingerprint` / `seal` / `beacon` / `<genexpr>` tagged `marshal-origin`; a `marshal/bytes-object` row
  for the stage-3 stream (the bytes literal held by stage 2); the running `<module>` frame from `<string>`.
- `stack --locals`: `beacon` (`_sysconfigdata_cache.py:44`) ← `<module>` `<string>`:10 ← `<module>`
  `C:\pyf\ir\app_b\update_helper.py`:8; locals `seq`, `info` (host, user, pid, cwd), `body`, `req` with the C2 URL.
- `modules --hidden`: `_sysconfigdata_cache` "module object not in sys.modules; no `__spec__` and no `__file__`
  (created at run time)".
- `code --all --dump` of the launcher's `<module>` (attached to the bottom frame, so not in the default output) holds
  the base85 blob and the decoder chain (`b85decode`).

Score 8/8; control none.

## Case E — stealer on a bundled runtime renamed `svchost.exe`

Modelled on PXA Stealer / Braodo. The 3.13.17 embeddable zip unpacked under `%LOCALAPPDATA%\Temp\cab_xxxxxxxx`,
`python.exe` renamed `svchost.exe`, the payload compiled by that runtime to `winupd.pyc` (source deleted) with the
builder's path `C:\Users\dev\Desktop\pxa_build\main.py` as file name. It copies and reads fake Chrome / Edge
`Login Data` and `Cookies` SQLite files, a Discord token and an Exodus seed, zips them in memory and builds a
Telegram `sendDocument` request (never sent), then sleeps.

- `runtime`: CPython 3.13.17 in `svchost.exe`, DLL in a `Temp\cab_…` folder.
- `stack --locals`: `main` and `<module>` of `C:\Users\dev\Desktop\pxa_build\main.py` (the builder's path survives
  in `co_filename`), line 100 = the `time.sleep` loop.
- `objects --module __main__ --depth 3`: `CAMPAIGN`, `BOT` (bot token), `CHAT`, the `API` URL, the `BROWSERS`
  table and `LOOT`: every stolen password line, cookie value, the Discord token and the wallet seed.
- `freed`: the bot token, the Discord token and part of the passwords / cookies (SQLite rows, zip input).
- `code --dump`: the `.pyc` files hold the bot token and campaign tag.
- A freed `zipfile` code object (`ZipFile._open_to_write`) had its bytecode overwritten by the stealer's own zip
  archive (`Passwords.txt`, `Cookies.txt` visible in the bytes).

Score 27/27; the control (same runtime, not renamed) shows none.

## Case E2 — the same stealer packed with PyInstaller

- `runtime`: CPython 3.12.10 in `MicrosoftEdgeU…`, DLL in `Temp\_MEI0000202c2\` (PyInstaller onefile).
- `code`: 20 `unattached` code objects of PyInstaller's bootstrap (`pyiboot01_bootstrap.py`, `pyimod01_archive.py`,
  `pyimod02_importers.py`, `pyi_rth_inspect.py`), a fingerprint of a PyInstaller program.
- `hooks`: `sys.path_hooks[1]` = `PyiFrozenFinder.path_hook` and `inspect.getsourcefile` replaced by
  `pyi_rth_inspect._pyi_getsourcefile` (PyInstaller's import hook and runtime hook).
- `stack`: `main` / `<module>` of `main.py` (PyInstaller strips the build directory).
- `objects`: the same `LOOT` / `BOT` / `API` as case E; `freed`: the stolen values too.

Score 25/26: the exe name is only in `windows.cmdline` (the 15-character `ImageFileName` cuts it).

## Summary

| Case | Indicators | Main sources | Control |
|---|---|---|---|
| A `.pth` stealer (3.14 venv) | 16/17 | structural, stack (C2 via `defaults`), freed (all secrets) | none |
| B layered loader (3.11 `pythonw`) | 8/8 | code (`marshal-origin`), stack, modules `--hidden`, `code --all --dump` | none |
| E bundled runtime as `svchost.exe` (3.13 embeddable) | 27/27 | runtime, stack (builder path), objects (`LOOT`), freed | none |
| E2 PyInstaller onefile (3.12) | 25/26 | runtime (`_MEI`), code (PyInstaller bootstrap), hooks, objects, freed | — |

- `.pyc` from `code --dump` on the four case processes: 232 code objects + 4 marshal streams, 0 failures,
  132 partial (freed), 2 with the bytecode lost (before the bundled-stdlib fix below: 248 + 7, the difference
  being stdlib code of case E). Plus the launcher from `code --all --dump`.
- Plugin run time on this 4 GB dump: about 11 minutes for all nine plugins over the ten processes.
- Check of the `.pyc` files in the guest with each process's own interpreter (`marshal.loads` + `dis`), 237 files:
  all load and disassemble (3.14.10 37/37, 3.11.9 56/56, 3.13.17 37/37, 3.12.10 107/107). Before the 12-22 padding
  fix (below) 8 partial ones stopped in `dis` with `IndexError`.

## Gaps found by this run

Fixed (2026-12-22, also applied to the Linux results):
- **Empty string read as unreadable.** A zero-length read returns `None` from the Volatility reader, so the static
  empty string `''` (in the Python DLL) failed to decode: 8 `dump-failed` `.pyc` (code objects with `''` among
  their names or constants) and `name=<0x…>` instead of `name=''` in `freed`. Fixed in the string decoder;
  `ir_win` 8 → 0 failures; `ir_linux2`: same failures 0, fewer lost items in partial `.pyc`, same score.
- **A dumped `.pyc` crashed CPython.** The overwritten `ZipFile._open_to_write` bytecode ended in an instruction
  whose inline caches ran past the end; CPython writes cache counters without a bounds check when it loads code,
  so `marshal.loads` segfaulted (host 3.13.12). Partial rebuilds now drop such bytecode (`bytecode lost`, constants
  and names kept), live code with it fails the dump, and marshal streams with it are listed but not written.
- **`.pyc` bytes changed between runs.** `frozenset` constants were written in the analysis host's hash order;
  they are now written sorted (two runs: identical output).
- **Stdlib of bundled runtimes not recognised.** The embeddable distribution and PyInstaller ship the stdlib as
  an archive (`python313.zip`, `base_library.zip`) and compile it with relative file names
  (`encodings\cp1252.py`). `code` tagged 18 stdlib code objects of E `marshal-origin` and kept 3 stdlib `.pyc`
  images as findings; `hooks` marked the stdlib codec search function and stdlib aliases `suspicious` (5 rows in E
  and in its control, 8 in E2); `modules` put the bundled stdlib in tier `app` with "standard-library name
  loaded from app path" (E2: almost every module). Now, when `sys.path` holds such an archive, a relative file
  name or a file in the archive's directory counts as stdlib if its top-level name is in the process's
  `sys.stdlib_module_names` (3.10+); `main.py` and PyInstaller's `pyimod*` / `pyi_rth*` stay outside, and a
  library function must still live in its module's namespace. After: `code` no longer lists those 16 live ones or the 3
  images (2 freed ones stay, tagged `freed` only), `hooks` keeps 2 `suspicious` rows in E2 (`PyiFrozenFinder.path_hook`, the `inspect` runtime hook) and
  none in E or its control, `modules` lists only `__main__` and PyInstaller's `pyimod*` as `app`. The other seven
  processes and `ir_linux2` are unchanged; scores unchanged.
- **8 partial `.pyc` did not disassemble** (6 in E, 1 in B, 1 in E2; `IndexError` in `dis`). In 6 the freed code
  object's local-name tuple had been cut short (2 of 5 slots); in 2 its `co_consts` was lost or cut. Now the local
  slots are filled up to the code object's own `co_nlocalsplus`, and `co_consts` / `co_names` up to the largest index
  the bytecode uses (`'<pyf-lost>'`). 11 `.pyc` changed (3 more in A got padding too); 237/237 disassemble.

Known, not changed:
- The `.pth` line (A) is not recovered (same as Linux).

# Final sample image, Windows (2026-12-28)

One 4 GB memory image that gives each of the nine plugins something to show. Eight cases in 14 Python interpreters. Everything
is a harmless simulation that we wrote: fake secrets tagged `PYFIR…`, "C2" names under `.invalid`, nothing leaves the machine.
The Linux counterpart is [FINAL_linux.md](FINAL_linux.md).

- Guest: Windows 10 Pro 22H2 (x64, build 19045.2965), newly installed from Microsoft's ISO without a network card, booted for this image. Python 3.10.11, 3.11.9, 3.12.10, 3.13.17, 3.14.10, 3.15.2.
- Scripts: `lab/guest/final_run_win.ps1`, which runs `ir_run_win.ps1` (cases A, B, E and E2 as in [IR_windows.md](IR_windows.md))
  and then F, G, H and I (`scenarios/ir/final_setup_win.py`, `final_traffic.py`, `ir_inject.py`, `ir_login.py`,
  `ir_hook_payload.py`, `ir_collector.py`, `ir_syncjob.py`, `scenarios/ai_agent_target.py`).
- Results: `final_win/` (plugin output, `.pyc` files, `truth.json`, `score.txt`). `freed_agent_h.csv` there holds only the rows
  with the agent's marker.
- The results were made with `tools/run_ir.sh final-win`; the packed image unpacks to the same checksum. Volatility finds the kernel of this image by itself; no saved config is needed.
- This is a demonstration. We chose the cases to show what the plugins do, so the scores say nothing about
  detection rates. The plugins were not changed for this image. An earlier image of the same cases,
  on the preview build 16184, gave the same scores.

| PID | Label | Python | Role |
|---|---|---|---|
| 4688 / 6800 | svc_a / control | 3.14 | A: service with a poisoned `.pth` |
| 6700 / 6676 | loader_b / control | 3.11 | B: layered `marshal` loader, final stage only in memory |
| 6896 / 6784 | stealer_e / control | 3.13 | E: stealer on a bundled interpreter renamed to `svchost.exe` |
| 356 | stealer_e2 | 3.12 | E2: the same stealer packed with PyInstaller |
| 2728 / 1688 | svc_f / control | 3.14 | F: script injected with `sys.remote_exec` |
| 2340 / 6844 | login_g / control | 3.10 | G: login service whose package installs hooks and deletes itself |
| 7116 | agent_h | 3.13 | H: AI agent that ran six pieces of generated code in its own process |
| 7016 / 7020 | sync_i / control | 3.15 | I: collector under an interpreter renamed to `ctfmonsvc.exe`, its DLL renamed to `winhttp15.dll` |

`pids.txt` also lists three launcher processes (`…_launcher`): the `venv` starters of case A and its control, and the outer
PyInstaller process of E2. They hold no Python interpreter.

## A first look at each plugin

`V` stands for `vol -s $SAMPLES/symbols -p plugins -f $SAMPLES/final_win/final_win.vmem`.

| Command | What to see |
|---|---|
| `V windows.python.runtime` | 14 interpreters, six versions. 6896 is called `svchost.exe`; 7016 is `ctfmonsvc.exe` with `winhttp15.dll`, and the note says "found by content" |
| `V windows.python.structural --pid 4688 6800 6700 2728 2340 7116` | 12 `suspicious` rows, in A, B, F, G and H; none in 6800 |
| `V windows.python.hooks --pid 2340 6844` | The replaced `builtins.open`, an audit hook and an import hook in 2340; no `suspicious` row in 6844 |
| `V windows.python.objects --pid 2340 --module reqmetrics` | The three captured passwords in `_vault`, and the C2 URL |
| `V windows.python.stack --pid 4688 --locals` | Thread 4216 in `telemetry`; the C2 URL is a default argument of `upload` |
| `V windows.python.freed --pid 4688 --type str bytes` | The credentials that the payload read |
| `V windows.python.modules --pid 6700 7016 --hidden` | `_sysconfigdata_cache` and `_syncjob`, alive but not in `sys.modules` |
| `V -o out windows.python.code --pid 6700 --dump` | The functions of the in-memory stage, written as `.pyc` |
| `V windows.python.remotedebug --pid 2728 1688` | The path of the deleted injected script, in 2728 only |
| `V windows.python.freed --pid 7116 --include-live --type str --max-text 0` | The full source of each piece of code the agent ran (search the output for `PYFAI`) |

## Scores

An indicator counts when any plugin prints it for the process. It does not have to be flagged.

| Case | Indicators | `suspicious` rows | In the control |
|---|---|---|---|
| A | 16/17 | 3 (`structural`) | none |
| B | 8/8 | 4 (`structural`) | none |
| E | 27/27 | none; see `runtime` | none |
| E2 | 25/26 | 2 (`hooks`), both from PyInstaller itself | no control |
| F | 6/6 | 1 (`structural`) | none |
| G | 6/6 | 3 (`structural`), 3 (`hooks`) | none |
| H | 1/1, source of 6 of 6 pieces | 1 (`structural`) | no control |
| I | 5/5 | none; see `runtime` and `modules --hidden` | none |

- Cases A, B, E and E2 score the same as in `ir_win`, with new secrets and new processes. The two misses are the same: the `.pth`
  line, and the full program name `MicrosoftEdgeUpdateCore.exe`, which the process list cuts to 15 characters. The standard
  `windows.cmdline` shows it.
- **E2: the two rows are not evidence of the stealer.** They are PyInstaller's own import hook and its replaced
  `inspect.getsourcefile`; any program packed with it can show them.
- **G: `hooks` reports 3 of the 4 planted hooks.** As on Linux, it misses the replaced `hashlib.pbkdf2_hmac`, because the wrapper
  keeps the function's name. `structural` flags the function.
- **H is ordinary agent use.** The row is a function defined by code that the agent ran with `exec` in a dictionary of its own.
  That is unusual for a program and normal for an agent.
- The secrets that F and G handled were also sent to their controls, so some of them are in the controls' freed memory. Only
  2728 and 2340 keep them in a list.
- `code --dump` wrote 299 `.pyc` files for the eight case processes without a failure; 175 of them are partial (freed code).

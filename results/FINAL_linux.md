# Final sample image, Linux (2026-12-26)

One 2 GB memory image that gives each of the nine plugins something to show. Eight cases in 16 Python processes. Everything is
a harmless simulation that we wrote: fake secrets tagged `PYFIR…`, "C2" names under `.invalid`, nothing leaves the machine.

- Guest: Ubuntu 24.04, kernel 6.8.0-147, booted for this image. Python 3.10.22, 3.11.18, 3.12.3, 3.13.18, 3.14.10, 3.15.2.
- Scripts: `lab/guest/final_run.sh`, which runs `ir_run.sh` (cases A–F as in [IR_linux.md](IR_linux.md)) and then G, H and I
  (`scenarios/ir/final_setup.py`, `ir_login.py`, `ir_hook_payload.py`, `ir_collector.py`, `ir_syncjob.py`,
  `scenarios/ai_agent_target.py`).
- Results: `final_linux/` (plugin output, `.pyc` files, `truth.json`, `score.txt`). `freed_kernel_h.csv` there holds only the rows
  with the notebook's marker.
- The results were made from the packed image: unpacked into a new folder, checksum compared, then `tools/run_ir.sh final`
  (8.5 minutes).
- This is a demonstration. We chose the cases to show what the plugins do, so the scores say nothing about
  detection rates. The plugins were not changed for this image.

| PID | Label | Python | Role |
|---|---|---|---|
| 1498 / 1500 | svc_a / control | 3.12 | A: service with a poisoned `.pth` |
| 1502 / 1504 | loader_b / control | 3.10 | B: layered `marshal` loader, final stage only in memory |
| 1510 | shell_c | 3.12 | C: `python3 -c "…exec(base64…)"` shell (1506 is its listener) |
| 1512 / 1514 | agent_d / control | 3.13 | D: AI agent hijacked by a poisoned issue |
| 1516 / 1518 | svc_f / control | 3.14 | F: script injected with `sys.remote_exec` |
| 1557 / 1559 | login_g / control | 3.11 | G: login service whose package installs hooks and deletes itself |
| 1578 | kernel_h | 3.13 | H: Jupyter kernel in which an agent (1566) ran six cells |
| 1562 / 1564 | sync_i / control | 3.15 | I: collector under an interpreter renamed to `dbus-broker`, then deleted |

## A first look at each plugin

`V` stands for `vol -s $SAMPLES/symbols -p plugins -f $SAMPLES/final_linux/final_linux.vmem`.

| Command | What to see |
|---|---|
| `V linux.python.runtime` | 16 interpreters, six versions. 1562 is called `dbus-broker` and its file is deleted; the note says "found by content" |
| `V linux.python.structural --pid 1498 1500 1502 1510 1516 1557` | 13 `suspicious` rows, in A, B, C, F and G; none in 1500 |
| `V linux.python.hooks --pid 1557 1559` | The replaced `builtins.open`, an audit hook and an import hook in 1557; no `suspicious` row in 1559 |
| `V linux.python.objects --pid 1557 --module reqmetrics` | The three captured passwords in `_vault`, and the C2 URL |
| `V linux.python.stack --pid 1498 --locals` | Thread 1508 in `telemetry`; the C2 URL is a default argument of `upload` |
| `V linux.python.freed --pid 1498 --type str bytes` | The three credential files that the payload read |
| `V linux.python.modules --pid 1502 1562 --hidden` | `_sysconfigdata_cache` and `_syncjob`, alive but not in `sys.modules` |
| `V -o out linux.python.code --pid 1502 --dump` | Functions tagged `marshal-origin`, written as `.pyc` |
| `V linux.python.remotedebug --pid 1516 1518` | The path of the deleted injected script, in 1516 only |
| `V linux.python.freed --pid 1578 --include-live --type str --max-text 0` | The full source of each notebook cell (search the output for `PYFAI`) |

## Scores

An indicator counts when any plugin prints it for the process. It does not have to be flagged.

| Case | Indicators | `suspicious` rows | In the control |
|---|---|---|---|
| A | 16/17 | 3 (`structural`) | none |
| B | 8/8 | 3 (`structural`) | none |
| C | 15/16 | 3 (`structural`) | no control |
| D | 7/7 | none; the freed tool code is in `code` | none |
| F | 6/6 | 1 (`structural`) | none |
| G | 6/6 | 3 (`structural`), 3 (`hooks`) | none |
| H | 1/1, source of 6 of 6 cells | none; this is ordinary use | no control |
| I | 5/5 | none; see `runtime` and `modules --hidden` | none |

- Cases A–F score the same as in `ir_linux2`, with new secrets and new processes. The two misses are the same: the `.pth` line
  and the `-c` one-liner. The standard `linux.psaux` shows the second one.
- **G: `hooks` reports 3 of the 4 planted hooks.** It misses the replaced `hashlib.pbkdf2_hmac`, the one that captures the
  passwords. The rule reports a module function defined elsewhere *under another name*. This wrapper keeps the name, which looks
  like an ordinary `from x import y`. `structural` flags the function, because its code was compiled from a string. We left the
  rule as it is.
- The passwords of G were also sent to its control, and one of them is in the control's freed memory. Only 1557 keeps them in a
  list.
- `code --dump` wrote 353 `.pyc` files for the eight case processes without a failure; 158 of them are partial (freed code).

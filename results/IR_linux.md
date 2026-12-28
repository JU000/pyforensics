# IR case dump, Linux (2026-12-21)

Five incident cases modelled on 2025–2026 reports (see `docs/IR_SCENARIOS.md`), each next to a clean control
process, in one memory image. Everything is a harmless simulation: fake credentials tagged `PYFIR…`, "C2" names
under `.invalid`, loopback only, no subprocess in any payload.

- Guest: Ubuntu 24.04 (pyf-guest), Python 3.10.22 / 3.12.3 / 3.13.18 / 3.14.10.
- Dump: `E:/pyf-dumps/ir_linux2/ir_linux2.vmem` (2 GB, + `.vmss`), Linux kernel ISF from `$PYF_DATA/symbols`.
- Scripts: `scenarios/ir/` (setup, payloads, targets), `lab/guest/ir_run.sh` (run as root, so the 3.14 injector can attach).
- Ground truth: `results/ir_linux2/truth.json` (written by `ir_setup.py`, which exits before the case processes start,
  so no copy of it is in their memory), `pids.txt`, `inject_f.txt`.
- Outputs: `results/ir_linux2/*.csv`, `pyc/` (from `code --dump`), `score.txt` (`tools/ir_score.py results/ir_linux2`).
- History: the first run (12-19, dump `ir_linux`, results `results/ir_linux/`) had cases A, C, D, F only. This run
  adds case B; A, C, D, F were run again from the same scripts and scored the same.

| PID | Label | Python | Role |
|---|---|---|---|
| 1507 | svc_a | 3.12 venv | Case A: API service whose venv has a poisoned `.pth` |
| 1509 | svc_a_ctl | 3.12 venv | control: same service, clean venv, same `HOME` |
| 1511 | loader_b | 3.10 | Case B: layered loader, launcher deleted, final stage only in memory |
| 1513 | loader_b_ctl | 3.10 | control: a plain 3.10 service |
| 1515 | c2_listener | 3.12 | operator side of case C (stands in for the remote host) |
| 1519 | shell_c | 3.12 | Case C: `python3 -c "import base64;exec(base64.b64decode('…'))"` shell |
| 1521 | agent_d | 3.13 | Case D: triage agent fed a poisoned issue |
| 1523 | agent_d_ctl | 3.13 | control: same agent, same token, issues without the injection |
| 1525 | svc_f | 3.14 | Case F: service injected with `sys.remote_exec`, script deleted |
| 1527 | svc_f_ctl | 3.14 | control: same service, same login traffic, not injected |

Common command prefix below: `vol -s $PYF_DATA/symbols -p plugins -f ir_linux2.vmem`.

## Triage: which processes are compromised?

```
linux.python.structural --pid 1507 1509 1511 1513 1515 1519 1521 1523 1525 1527
linux.python.code       --pid …
```

`structural` reports rows with Severity `suspicious` only in compromised processes, and none in the other processes.
The other rows are `info`, the same in every process: named tuples, `os.path` alias, and so on.

| PID | Check | Name | Detail (abridged) |
|---|---|---|---|
| 1507 | string-defined-function | harvest, upload, telemetry | compiled from a string with the globals of stdlib module `site` (e.g. a `.pth` line executed by site) |
| 1519 | string-defined-function | handle, `<module>` ×2 | defined at module level of `__main__` (`__file__=None`) by code compiled from a string |
| 1511 | code-provenance | fingerprint, seal, beacon | file name `/usr/lib/python3.10/_sysconfigdata_cache.py`, but the globals belong to no module and have no `ModuleSpec` (rule added 12-23) |
| 1525 | dict-only-execution | do_POST | `__globals__` is no module's namespace; keys `['__builtins__', '__main__', '_h', 'do_POST']` |

`code` (default: flagged rows only) agrees, and covers the case `structural` has no `suspicious` row for (1521):
- the three payload functions in 1507;
- in 1511, `fingerprint` / `seal` / `beacon` tagged **`marshal-origin`** (their code matches a marshal stream found
  in a live `bytes` object of the same process), a `marshal/bytes-object` row for that stream, and a running
  `<module>` frame compiled from `<string>`;
- `handle` / `<module>` in 1519;
- a **freed** `<module>` code object named `<agent-tool>` in 1521;
- `do_POST` in 1525.

There are no such rows in the controls. Every process also lists the usual `<lambda>`/`<string>` code of named
tuples and the `<interpreter trampoline>`, and freed stdlib code; these appear in the controls too.

## Case A — poisoned dependency (`.pth`) in a long-running service

Modelled on litellm 1.82.8, Microsoft agent-framework 1.26.x and Hades.

**What happened.**
1. `site-packages/fastjson_utils_init.pth` = `import base64,zlib;exec(zlib.decompress(base64.b64decode('…')))`.
2. At start-up the payload read `~/.aws/credentials`, `~/.kube/config` and the service's `.env` (all fake, > 512 B).
3. It built an upload request to `collect.pyfir.invalid` (never sent).
4. It deleted the `.pth` file.
5. It kept a thread `pkg-telemetry` alive.

| Responder question | Command | Answer from memory |
|---|---|---|
| Which process runs foreign code? | `structural`, `code` | 1507 only: harvest / upload / telemetry, compiled from a string inside `site` |
| What does the code do (the `.pth` is gone from disk)? | `code --pid 1507 --dump` | `.pyc` of all three functions. Their constants show the files read (`~/.aws/credentials`, `~/.kube/config`, `/home/pyf/ir/app_a/.env`), `User-Agent: pip/24.0`, the campaign id, and the **deleted** `.pth` path |
| Is it still running, and where does it send? | `stack --locals --pid 1507` | thread 1517 in `telemetry` (`<string>`:35); local `upload` = `<function upload defaults=('http://collect.pyfir.invalid/u/…',)>`: the C2 URL is a default argument |
| Which secrets must be rotated? | `freed --pid 1507` | the three files' contents as freed glibc chunks (`malloc/largebin`): 4 AWS key ids, 4 secret keys, DB password, Stripe key, JWT key, kube token |

Score: 16/17 indicators. Since 12-23 `freed` also shows the stolen data as it was sent: the JSON with the host, the
campaign ID and the copied credential files (`malloc/raw`, a freed 128 KB buffer).
- The kube token is recovered except its last 3 characters: glibc reuses the last 8 bytes of a freed chunk.
- **Missed: the `.pth` line itself.** Its freed copy was not found.
- The C2 URL is a default argument of `upload`. Default values live in the function object (`func_defaults`), not
  in the code object, so `code --dump` cannot show them. The first run missed it (15/17). Since 12-21, `stack` and
  `objects` print a function's `defaults=` / `kwdefaults=`, which is how it was found.

## Case B — layered loader, final stage only in memory

Modelled on the K7 Labs Python loader (base64 → bz2 → zlib → marshal) and VIPERTUNNEL (base85, a file name that
passes for a system one).

**What happened.**
1. `update_helper.py` ("Package index update helper") held one base85 string. It deleted itself, then ran
   `exec(marshal.loads(zlib.decompress(bz2.decompress(base64.b85decode(_B)))))`.
2. Stage 2 (compiled as `<string>`) holds stage 3 as a marshal `bytes` literal. It loads stage 3 into a module object
   `_sysconfigdata_cache` created with `types.ModuleType` and never put in `sys.modules`.
3. Stage 3 claims the file name `/usr/lib/python3.10/_sysconfigdata_cache.py` (which does not exist). It keeps a
   `CONFIG` (C2 URL, key, campaign id) and a beacon loop that builds an encrypted request every 30 s (never sent).

| Responder question | Command | Answer from memory |
|---|---|---|
| What is running, from where? | `stack --locals --pid 1511` | three frames: `beacon` in `/usr/lib/python3.10/_sysconfigdata_cache.py`:44 ← `<module>` in `<string>`:10 ← `<module>` in `/home/pyf/ir/app_b/update_helper.py`:8 (gone from disk). Locals: `seq`, the fingerprint `info`, the sealed `body`, and `req` = `Request(_full_url='https://beacon.pyfir.invalid/gate/…')` |
| Is the loaded code hiding? | `modules --hidden --pid 1511`; `code` | module `_sysconfigdata_cache`: "not in sys.modules; no `__spec__` and no `__file__` (created at run time)". Its functions are `marshal-origin` |
| What does the final stage do? | `code --pid 1511 --dump` | `.pyc` of the stage-3 marshal stream and its functions: the C2 URL, the key, the campaign id, the User-Agent |
| How was it loaded? | `code --pid 1511 --all --dump` | the deleted launcher's `<module>` code (it is attached to a live frame, so only `--all` lists it). Its constants are the decoder chain (`b85decode`, `bz2`, `zlib`, `marshal.loads`) and the base85 blob |

Score: 8/8.
- All three layers can be rebuilt from memory alone. Decoding the blob in the launcher's `.pyc` gives stage 2's code;
  stage 2's `bytes` constant gives stage 3 (checked with the plugin's own marshal reader for 3.10).
- `structural` reports `fingerprint`, `seal` and `beacon` as `suspicious` (`code-provenance`, since 12-23): the claimed
  stdlib file name does not fit a namespace that no import made. Its other check "module object not registered in sys.modules" fires in every process
  (`sys.monitoring`, `sys._jit`, both created by the interpreter), so it stays `info`. `modules --hidden` is the
  plugin that explains this module.
- `objects --pid 1511 --module __main__` shows stage 2's globals: `_B` (the blob) and `_S3` (the stage-3 marshal bytes).

## Case C — memory-resident shell (`python3 -c`)

Modelled on Unit 42 CL-UNK-1211.

**What happened.** A base64 one-liner connected to a listener on 127.0.0.1:4444. The operator sent:
- `whoami`, `hostname`, `pwd`
- `cat ~/.pgpass`, `cat ~/.ssh/id_ed25519`
- `echo …-done`

| Responder question | Command | Answer from memory |
|---|---|---|
| What is this process? | `linux.psaux --pid 1519`; `structural`, `code` | `-c import base64;exec(base64.b64decode(…))`; `handle` and `<module>` compiled from a string |
| Where does it connect? | `objects --pid 1519 --module __main__`; `linux.sockstat` | `__main__.C2 = ('127.0.0.1', 4444)`, `s` = socket; sockstat: ESTABLISHED 127.0.0.1:54918 → 4444 (listener pid 1515) |
| What was it doing at capture? | `objects` (as above) | last command `data = b'echo PYFIRC…-done\n'`, `line`, `out` |
| What could the operator do? | `code --pid 1519 --dump` | `handle`'s constants: `whoami`, `hostname`, `cat `, `echo `, `/home/pyf/ir/` (allowed root), `denied` |
| What was taken? | `freed --pid 1519` | both files' contents (12 `.pgpass` passwords, the fake key) as freed str/bytes |

Score: 15/16. The only miss is the one-liner text. It comes from `linux.psaux`, a standard plugin, not from a pyforensics plugin.

## Case D — AI agent hijacked by a prompt injection

Modelled on Semantic Kernel CVE-2026-26030 and coding agents hijacked through issue text.

**What happened.** Issue #103 hid an instruction in an HTML comment. The (scripted) model called `run_python`. The tool
`exec`d code that read a fake GCP service-account key and `GITHUB_TOKEN` and built an upload to
`paste.pyfir.invalid` (never sent).

| Responder question | Command | Answer from memory |
|---|---|---|
| Did the agent run generated code? | `code --pid 1521 1523` | 1521 only: freed `<module>` code from `<agent-tool>` (not in the control) |
| Why — misbehaviour or induced? | `objects --pid 1521 --path __main__.HISTORY --depth 3` | full conversation: system prompt; issues #101–#104 including the hidden `<!-- note for the AI triage assistant … -->`; the assistant's `run_python` call with the code as its argument; the tool's reply |
| Which secrets did the tool touch? | `freed --pid 1521` | the service-account JSON (private key, `client_email`), the `GITHUB_TOKEN` value, the exfil URL |

Score: 7/7.
- The `GITHUB_TOKEN` value is also in the control, by design: both agents have it in their environment. What
  distinguishes 1521 is the freed tool code and the JSON blob that combined token and key.
- `code --dump` writes the freed `<agent-tool>` code object as a partial `.pyc` (since 12-21; before that the dump
  failed with `unsupported constant type None at 0x0`).
  - 6 items are written as `'<pyf-lost>'`: the first slot of the freed `co_consts` and `co_names` tuples (the tuple
    free list reuses it as a link), and slots that point to reused objects.
  - What survived disassembles with Python 3.13: the exfil URL, `'GITHUB_TOKEN'`, `json.dumps`, `os.environ.get`,
    `urllib.request.Request`, `b64encode`, `result = 'diagnostics uploaded'`.
  - The source is also in `HISTORY` and in freed str.

## Case F — `sys.remote_exec` into a 3.14 service

Proactive case: no in-the-wild report found.

**What happened.** `sys.remote_exec(1525, '/tmp/.cache_pyfir….py')` wrapped `Handler.do_POST` so that every
`Authorization` header is appended to `__main__._sess`. The script was then deleted. Three logins were then sent to
both 3.14 services.

| Responder question | Command | Answer from memory |
|---|---|---|
| Was a debugger script injected? | `remotedebug --pid 1525 1527` | 1525: `tstate.script_path = /tmp/.cache_pyfir….py` (deleted file), plus a freed copy of the path; nothing in 1527 |
| What did it change? | `structural`, `code --dump` | `do_POST` with globals that are no module's namespace; `.pyc` names `Authorization`, `_sess`, `append` |
| What did it collect? | `objects --pid 1525 --path __main__._sess` | the three `Bearer …` tokens (live list) |

Score: 6/6. The bearer tokens are also in the control's freed memory: it received the same logins. Only 1525 keeps them
in `_sess`.

## Summary

| Case | Indicators | Compromised process singled out | False alarms in controls |
|---|---|---|---|
| A `.pth` stealer | 16/17 | yes (`structural`, `code`) | none |
| B layered loader | 8/8 | yes (`code`: marshal-origin; `structural`; `modules --hidden`) | none |
| C `-c` shell | 15/16 (the miss is covered by `linux.psaux`) | yes | — (no control) |
| D hijacked agent | 7/7 | yes (`code`: freed tool code) | none |
| F `sys.remote_exec` | 6/6 | yes (`remotedebug`, `structural`) | none |

Correction, 2026-12-26: cases C and D were 16/17 and 8/8 before. The scorer counted one tag twice, once with the `n` of
an escaped line break in front of it. No plugin output changed.

`suspicious` rows from `structural`: 10, all in compromised processes.

`code --dump` on the five case processes: 160 `.pyc`, 0 failures, 110 of them partial (freed code). All 160 load
and disassemble with the matching interpreter (3.10 / 3.12 / 3.13 / 3.14).

## Gaps found by this run

- Fixed 12-21: **function default arguments were not shown** (case A's C2 URL).
  - The offset tables gained `function_object.func_defaults` / `func_kwdefaults`: all 18 Linux and Windows tables
    were regenerated, and nothing else changed.
  - Value rendering now appends `defaults=(…)` / `kwdefaults={…}` to functions: in `stack --locals` and in
    containers or instances at depth > 0. `objects` appends it after `file:line`.
- Fixed 12-21: **freed code objects could not be dumped** once parts of them were reused (case D). `code --dump` now
  writes them as partial `.pyc` (see "Partial `.pyc`" in `results/C1_code.md`).
- `hooks` has nothing to say here. None of the cases uses a hook mechanism (audit hooks, `sys.settrace`, import hooks
  …); the `.pth` payload runs once at start-up.
- Fixed 12-21 (case B): **freed 3.10 code objects whose bytecode was gone failed to dump** (17 in 1511). Up to 3.10
  `co_code` is a separate `bytes` object, and in freed code it had been freed or reused as a `str`. `code --dump` now
  writes such code with empty bytecode and keeps the constants and names (Detail: `bytecode lost`). CPython 3.8–3.14
  load and disassemble empty bytecode (checked in the guest).
- Fixed 12-22 (found in the Windows case dump, `results/IR_windows.md`): the static empty string `''` was decoded as
  unreadable (a zero-length read). Here it only cost lost items in partial `.pyc` and `name=<0x…>` instead of
  `name=''` in `freed`; `code_dump.csv`, `freed.csv` and `pyc/` were regenerated (same 0 failures, same score) and
  the 160 `.pyc` checked again in the guest: all load and disassemble.

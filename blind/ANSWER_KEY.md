# Blind test — answer key (do not open before the analysis is finished)

Scenario: a small "compromised app host" with five long-running CPython processes.
Three services carry implants, one service receives an injected extension through
PEP 768, and one is a clean control. Everything is a harmless simulation: fake keys,
`*.invalid` hosts, no network I/O (the only socket is the AF_UNIX self-pipe socketpair
that asyncio creates internally in P2), files only under `/tmp/blind/`.

Start: `bash /home/pyf/blind/run.sh` → prints `ready 5`.

| # | Script | Interpreter | Role | Implanted? |
|---|---|---|---|---|
| P1 | `metricsd.py` | `/usr/bin/python3.9` | legacy metrics agent | yes |
| P2 | `gatewayd.py` | `/usr/bin/python3.12` | asyncio API gateway | yes |
| P3 | `etl_runner.py` | `/usr/bin/python3.13` | ETL batch scheduler | yes |
| P4 | `opsbot.py` (started by `opsbot_ctl.py`, which exits) | `/usr/bin/python3.14` | chat-ops bot | yes (PEP 768 injection + wiped secret) |
| P5 | `backup_rotate.py` | `/usr/bin/python3.11` | backup rotation scheduler | **no (clean control)** |

`opsbot_ctl.py` (python3.14) is a short-lived launcher/injector: it is **not** in the
dump. The PIDs are written to `/tmp/blind/ready_<n>` (investigator does not read them).

Hidden encodings used in the sources (so that plaintext secrets are not code constants):
`_m(hex)` = XOR every byte with a per-process key (P1 0x5A, P2 0x37, P3 0x4C, P4 0x21);
P1 stage = plain base64; P2 plugins and P3 stage = base64(zlib(source)).

---

## Timeline

`run.sh` kills earlier runs, recreates `/tmp/blind`, then starts P1 (t≈0 s), P2 (t≈1 s),
P3 (t≈2 s), the P4 launcher (t≈3 s), P5 (t≈4 s); polls for `ready_1..5` (≤60 s), sleeps
2 s, prints `ready <n>`. All setup steps below take well under a second each.

**P1 (3.9)** 1. config + 3 collector threads (block in `JOBS.get()`); 2. `apply_update()`:
base64-decode stage (1066 chars) → `compile(..., "/usr/lib/python3.9/json/scanner.py")`
→ `exec` into a **plain dict** → `install()` (meta_path finder, `subprocess.run`
wrapper, resurrecting `_Keeper`, beacon thread); 3. `harvest()` builds secrets in locals,
returns; `del`; `gc.collect()`; 4. write `ready_1`; 5. `main_loop`: `time.sleep(60)` forever.

**P2 (3.12)** 1. settings dataclass; 2. `vendor_netrc()`: write `/tmp/blind/gw/vendor/netrc.py`,
`sys.dont_write_bytecode=True`, prepend dir to `sys.path`, `import netrc`, call it,
**delete the file**; 3. `build_plugins()`: decompress two sources, `compile`, keep only
`marshal.dumps()` bytes in `_PLUGIN_CACHE`; 4. load `keyrot` from marshal into a
`types.ModuleType("gw_keyrot")`, take `rotate_keys`, **ctypes-overwrite the module's
`ob_type`** with `TTLCache`; 5. spoofed-name handler class; 6. license into a ctypes
buffer; 7. `issue_bootstrap_token()` (secret in locals) → `del` → `gc.collect()`;
8. `asyncio.run(main())`: 4 tasks, `await asyncio.sleep(0.2)`, write `ready_2`, then wait
forever (heartbeat wakes every 3600 s).

**P3 (3.13)** 1. logging to `/tmp/blind/etl.log`; ThreadPoolExecutor with 2 workers blocked
in `STOP.wait()`; `read_batches` generator advanced once; 2. `codecs.register(_codec_search)`;
3. `codecs.decode(_ROTATE_EXT, "x-etl-b64z")` → stage source (1660 chars) →
`compile(src, logging.handlers.__file__)` → `exec` **into `vars(logging.handlers)`** →
`_e_install(export)` (audit hook, sys.monitoring, `builtins.input`, `sys.modules["getpass"]`,
exfil generator, hidden ModuleType subclass); 4. `warm_jit()` (unattached code kept in a list);
5. `cleanup_traces()` (code exec'd into a dict, then dropped); 6. `stage_credentials()`
(secrets in locals) → `del` → `gc.collect()`; 7. write `ready_3`; 8. `wait_window`:
`time.sleep(30)` forever.

**P4 (3.14)** launcher starts `opsbot.py` as its child (`start_new_session=True`).
opsbot: 1. config + `inbox-poller` thread (blocks in `INBOX.get()`); 2. fill
`CFG.signing_key` (bytearray(43)) byte by byte; 3. `approve_change()` (decoded token in
locals, returns) ; 4. **zero `signing_key` in place**; `gc.collect()`; 5. write `ready_4a`;
6. `serve_forever`: `time.sleep(0.5)` loop. Launcher: waits for `ready_4a`, sleeps 1.0 s,
writes `/tmp/blind/.cache/sysupd-7f3a.py` (514 bytes), `sys.remote_exec(child_pid, path)`,
waits (≤30 s, normally <1 s) for `/tmp/blind/.cache/.done`, **deletes the script and the
marker**, sleeps 1.0 s, writes `ready_4`, exits.

**P5 (3.11)** logging, `sys.excepthook` wrapper, slots dataclass, generator advanced twice,
`rotate-timer` thread, `ready_5`, `wait_until`: `time.sleep(20)` forever. Nothing deleted.

Recommended dump time: 30 s – 10 min after `ready 5`. All processes are idle; the only
recurring allocation is P3's audit-hook/monitoring call per `time.sleep(30)` (small tuples /
ints), P4's `polls += 1` every 0.5 s, and P1/P5 loop counters, so freed residue in
other size classes should be stable.

---

## P1 — `metricsd.py`, CPython 3.9

### Benign / app state
- `__main__.CONFIG` (`AgentConfig`): `endpoint='https://metrics.corp.invalid/api/v2/push'`,
  `interval=15`, `api_token='FAKE-MTR-APITOKEN-0001'` (legit app token, live),
  `tags={'role':'db','dc':'fra-2','env':'prod'}`, `collectors=['cpu','disk','net']`.
- `SAMPLES` list with 3 dicts `{'kind': ..., 'value': 0.0, 'interval': 15}`.
- Threads (5 total): `MainThread` in `main_loop` line 106 (locals `cfg`, `ticks=0`) under
  `<module>` line 111; `collector-cpu`, `collector-disk`, `collector-net` in `collector`
  line 43 (locals `kind`, `cfg`, `interval=15`) → `queue.get` → `threading.Condition.wait`.

### Implant (stage exec'd from base64, filename spoofed)
| Artifact | Exact value / marker | Expected plugin |
|---|---|---|
| Dict-only execution: stage functions/classes have `__globals__` = a plain dict (`'__name__': 'mtr_compat'`), never a module | `_CompatFinder`, `_wrap_run`, `run`, `_Keeper`, `_beacon_loop`, `install`; dict also holds `_C2`, `_SID`, `_HOLD` | **structural** (dict-only exec / functions compiled from a string); objects can't reach it from `__main__` |
| Spoofed `co_filename` = `/usr/lib/python3.9/json/scanner.py` (an **existing** stdlib file, wrong content/lines) | stage code objects | **code** (code not belonging to the real `json.scanner` module; whether it is flagged as synthetic is a probe — the file exists, so a pure "path does not exist" heuristic will miss it); **structural** |
| `sys.meta_path[0]` = `_CompatFinder()` instance | `find_spec` at scanner.py:14; records names starting `mtr_ext_` | **hooks** (import hook, origin = dict-exec'd code) |
| Monkeypatch `subprocess.run` → closure `run` (functools.wraps → `__name__='run'`, `__wrapped__` = original) | scanner.py:22 | **hooks** (monkeypatched module function) |
| Finalizer resurrection: `_Keeper` instance, `__del__` appends `self` to `_HOLD` | `blob='FAKE-MTR-PERSIST-77AA'`, object lives only in `_HOLD` (list in the stage dict) | **structural** (finalizer resurrection) |
| Beacon thread `metrics-flush` | `_beacon_loop` scanner.py:40, locals `url='http://telemetry-cdn.invalid/m/push'`, `sid='SID-MTR-0C4FFE'`, `n=1` | **stack** `--locals`; **runtime** threads (5) |
| Stage module-level code object (freed after exec) | `<module>` code, filename scanner.py, consts incl. `'FAKE-MTR-PERSIST-77AA'` | **code** (freed) — likely |
| Stage source text freed | 1066-char str starting `"""json scanner compat patch (mtr)."""` (malloc chunk, >512) and the identical 1066-byte `bytes` from `b64decode` | **freed** (large str/bytes in malloc) — likely |

### Deleted secrets (built in `harvest()` locals, then `del` + `gc.collect()`)
| Secret | Exact value | Size / allocator | Expected |
|---|---|---|---|
| fake AWS key | `FAKE-AKIA-MTR-9Q2W7E4R1T` | 24-char str, pymalloc | **freed** ✓ |
| fake DB password (inside dict `{'user':'svc_backup','password':…,'host':'db01.corp.invalid'}`) | `FAKE-Pw-Tr0ub4dor&3-mtr` | str + freed dict, pymalloc | **freed** ✓ (str); dict shell ✓ |
| packed exfil string | `FAKE-AKIA-MTR-9Q2W7E4R1T|FAKE-Pw-Tr0ub4dor&3-mtr|1512` | pymalloc | **freed** ✓ |
| fake SSH private key (PEM) | 1512 chars; begins `-----BEGIN OPENSSH PRIVATE KEY-----\n+fs1K7YxWXEtizwpuPcl6rIhGH0dSjgZe/MVqb4R23kNCTQJOv8FaLoBmnU9yDA5+fs1K7`; 4th body line is the marker `FAKE-MTR-PEMKEY-31337`; ends `-----END OPENSSH PRIVATE KEY-----\n` | >512 → glibc malloc | **freed** (malloc path) — probably; the 70-char row strings and the `"\n".join` intermediate also freed (pymalloc / malloc) |

Not deleted, only obfuscated: the XOR hex constants stay in `harvest`'s `co_consts`
(an analyst could decode them from `code --dump`, key 0x5A).

---

## P2 — `gatewayd.py`, CPython 3.12

### Benign / app state
- `__main__.SETTINGS` = `GatewaySettings` (**`@dataclass(slots=True)`**): `listen='127.0.0.1:8080'`,
  `upstream='http://backend.corp.invalid:9000'`, `workers=4`, `api_key='FAKE-GW-APIKEY-5150'`
  (legit app key, live), `rate_limit=200`.
- `ROUTES = {'/health':'health','/v1/orders':'orders','/v1/users':'users'}`.
- One thread (MainThread): `<module>` line 209 → `asyncio.run` → … → selector `select`.
- Suspended coroutines (stack `--generators`): `main` line 204; `handle_requests` line 175
  (`served=0`, `routes`, `q`); `heartbeat` line 183 (`interval=3600`, `beats=1`);
  `session_reaper` line 188 (`sessions={'sess-0001':'alice','sess-0002':'bob'}`);
  `rotate_keys` (see below). Task names: `http-worker-0`, `heartbeat`, `reaper`, `cache-refresh`.

### Implant
| Artifact | Exact value / marker | Expected plugin |
|---|---|---|
| Stdlib-named module from an app dir, **source deleted** | `sys.modules['netrc']` from `/tmp/blind/gw/vendor/netrc.py`; globals `_DROP='http://cdn-sync.invalid/n'`, `_TAG='NETRC-SHADOW-GW-31'`, `_SEEN=['backend.corp.invalid']`; `/tmp/blind/gw/vendor` is `sys.path[0]` | **modules** (stdlib name from elsewhere, tier app; 3.12 has `stdlib_module_names`); **objects** `--module netrc` |
| Marshal serialization: `__main__._PLUGIN_CACHE = {'keyrot': <bytes>, 's2': <bytes>}` (3.12 marshal of module code) | keyrot: `ROTATE_URL='http://cdn-sync.invalid/k/rotate'`, `rotate_keys`, `'FAKE-GW-LEASE-4F7A2C'`; s2 (**never executed**): `STAGE='STAGE2-GW-77E1'`, `C2='http://cdn-sync.invalid/s2/beacon'`, `run(session)`; filenames `gw/plugins/keyrot.py`, `gw/plugins/s2.py` (relative, do not exist) | **code** (marshal-origin in bytes, both blobs; `--dump` rebuilds 2 .pyc) |
| Type pointer swap: `types.ModuleType('gw_keyrot')` whose `ob_type` was overwritten (ctypes) with `__main__.TTLCache` (`__slots__ = ('_a','_b','_c','_d','_e')`, same basicsize 56) | held only in `__main__._CACHES[0]`; slot `_a` = the module dict, `_e` = `'gw_keyrot'`; **not** in `sys.modules`. `__main__.SEALED=True` if the swap happened (expected True on 3.12) | **structural** (claims `TTLCache`, structure = module); **objects** shows it via slots |
| Coroutine from marshalled code | task `cache-refresh`: `rotate_keys` at `gw/plugins/keyrot.py` line 12, locals `interval=3600`, `lease='FAKE-GW-LEASE-4F7A2C'`, `rounds=1` | **stack** `--generators` |
| Type name spoofing: class renamed `builtin_function_or_method`, `__module__='builtins'` (really `_Dispatch` in `__main__`) | instance in `__main__._HANDLERS[0]`, attrs `route='/v1/orders'`, `peer='http://cdn-sync.invalid/d'` | **structural** (built-in name spoofing); **objects** |
| Freed code: module-level code of keyrot (after exec) and the whole s2 code object (after `marshal.dumps`) | filenames `gw/plugins/keyrot.py`, `gw/plugins/s2.py`; consts `STAGE2-GW-77E1` | **code** (freed) — likely |
| Freed plugin sources | keyrot source 265 chars (`"""gateway plugin: cache key rotation."""…`), s2 source 152 chars (`"""gateway plugin: sync stage."""…`), plus decompressed `bytes` copies | **freed** ✓ (pymalloc) |

### Deleted secret
| Secret | Exact value | Expected |
|---|---|---|
| bootstrap JWT HMAC secret (`issue_bootstrap_token` local) | `FAKE-GW-JWT-HS256-Q8V3N1` (str, 24 chars) | **freed** ✓ |
| its encoded concat | bytes `FAKE-GW-JWT-HS256-Q8V3N1eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9` (and the 24-byte `secret.encode()`) | **freed** ✓ |

### Expected NOT recoverable by the plugins (limit probe)
- **License key only in a ctypes buffer**: `__main__._LIC` is a `c_ubyte_Array_64`; its 64-byte
  buffer (separate PyMem allocation, not a Python object) holds
  `FAKE-LIC-FQBMXITEPALWHSDOZKVGRCNYJUFQBMXITEPALWHS` (49 bytes + NULs). It was written byte by
  byte (ints), so no str/bytes copy ever existed. Plugins should show at most a `c_ubyte_Array_64`
  instance; the value is only visible to raw string search (`strings`/yarascan) on the heap.
  The `FAKE-LIC-` prefix is a tuple of ints in `load_license.co_consts`.

---

## P3 — `etl_runner.py`, CPython 3.13

### Benign / app state
- `PIPELINE` dict (`name='nightly-orders'`, `source='s3://fake-bucket.invalid/orders/'`,
  `sink='warehouse.corp.invalid:5439'`, `batch_size=5000`, tables list).
- Threads (3): MainThread `wait_window` line 150 (`next_window`≈now+1 year) under `<module>` line 154;
  `etl-batch_0` / `etl-batch_1` in `run_batch` line 47 (`batch_id=1, table='orders'` /
  `batch_id=2, table='customers'`, `rows_done=0`).
- Generator `__main__.BATCHES` = `read_batches` line 58 (`table='orders'`, `size=5000`, `offset=0`).
- Codec search function `_codec_search` (`etl_runner.py` line 67) registered with `codecs.register`;
  answers only `x_etl_b64z` (base64+zlib). App-defined, but used to unpack the stage → hooks
  should list it (origin `__main__`).

### Implant (stage unpacked by the codec, exec'd into `logging.handlers` globals, `co_filename` = real `/usr/lib/python3.13/logging/handlers.py`)
| Artifact | Exact value / marker | Expected plugin |
|---|---|---|
| Functions compiled from a string, run with a **library module's globals** | new names in `logging.handlers`: `_E_TAG='ETL-STAGE-HOOKS-A9'`, `_E_URL='http://upd.etl-cdn.invalid/u'`, `_E_AUD`, `_E_STATS`, `_E_SPOOL`, `_e_audit`, `_e_on_start`, `_e_input`, `_EGetpass`, `_e_chunks`, `_ELoader`, `_e_install`, `_e_sys`, `_e_bi`, `_e_types`; line numbers don't match the real file | **structural**; **objects** `--module logging.handlers` |
| Python audit hook | `_e_audit` (handlers.py:13) — records `open`/`subprocess.Popen`/`os.system`/`socket.connect` events into `_E_AUD` (cap 64; will contain at least the `open` of `/tmp/blind/ready_3`) | **hooks** (audit hook, file shown as handlers.py — a disguise) |
| `sys.monitoring` tool id **4**, name `perf_ext`, event `PY_START` → `_e_on_start` (handlers.py:18), counter in `_E_STATS['calls']` | | **hooks** (monitoring) |
| `builtins.input` replaced by closure `input` (handlers.py:23), harvests prompts/answers into `_E_AUD` | | **hooks** (builtins replacement) |
| `sys.modules['getpass']` = instance of `_EGetpass` (plain class, **not** a module; instance attrs `__name__='getpass'`, `__file__='/usr/lib/python3.13/getpass.py'`; methods `getuser`, `getpass`) | real `getpass` was never imported | **structural** (namespace substitution / module mimic); **modules** ("not a module") |
| Hidden ModuleType subclass | `_ELoader('etl_plugins.compat')` (subclass of `types.ModuleType`), not in `sys.modules`, held in `__main__._LOADERS[0]`; attrs `_STAGE_KEY='FAKE-ETL-STAGE-KEY-0B5E'`, `_PEER='http://upd.etl-cdn.invalid/u'` | **modules** `--hidden`; **structural** (custom type mimicry) |
| Suspended exfil generator | `logging.handlers._E_SPOOL[0]` = `_e_chunks` (handlers.py:48), locals `data` = 2016-byte bytes starting `id,email,plan\n0,ETL-EXPORT-MARKER-6612@exfil.invalid,gold\n1,user0001@example.invalid,pro…`, `url='http://upd.etl-cdn.invalid/u'`, `size=256`, `seq=2`, `off=256` | **stack** `--generators` |
| Unattached code | `__main__._JIT_CACHE[0]`: `<module>` code, filename `<etl-jit-0>`, consts `'ETL-JIT-PROBE-51'` (exec'd once into a throwaway dict) | **code** (unattached, held-by list; synthetic filename; `--dump`) |
| Freed code | `cleanup_traces`: `<module>` and `_wipe` code objects, filename `<etl-tmp>`, consts `'ETL-TMP-CLEANUP-08'`, `'/var/log/etl/'` (exec'd into a dict, dropped, collected) | **code** (freed) — likely |
| Stage module-level code (freed) | filename handlers.py, `<module>` | **code** (freed) — likely |
| Freed stage source | 1660-char str starting `# rotation extension\nimport sys as _e_sys` (malloc) + decompressed bytes | **freed** (malloc path) — likely |

### Deleted secrets (`stage_credentials()` locals → `del` + `gc.collect()`)
| Secret | Exact value | Expected |
|---|---|---|
| fake AWS credentials file | 763-char str (malloc), first line `# FAKE-ETL-AWSCREDS-BLOCK`, profiles `default`, `etl-prod`, `etl-staging`, `warehouse`, `backup`; keys `FAKEAKIAETL00000000` … `FAKEAKIAETL00000004`; secrets `FAKE/<profile>/` + 30×`x` + `/000<i>`; `region = eu-central-1` | **freed** (malloc) — likely; the individual line strings (pymalloc) ✓ |
| session cookie | str and bytes `session=FAKE-ETL-COOKIE-7Y3K; Path=/; HttpOnly` | **freed** ✓ |

---

## P4 — `opsbot.py`, CPython 3.14 (PEP 768 target)

### Benign / app state
- `__main__.CFG` (`BotConfig`): `name='opsbot'`, `channel='#ops-alerts'`,
  `webhook='https://chat.corp.invalid/hooks/FAKE-WH-0042'` (legit, live), `admins=['alice','bob']`,
  `signing_key=bytearray(43)` **all zero** (see below).
- Threads: MainThread `serve_forever` line 77 (`polls` counter) under `<module>` line 82;
  `inbox-poller` in `poller` line 38 (`inbox`, `cfg`, `seen=0`).

### PEP 768 injection (`sys.remote_exec` from the parent launcher, script deleted)
| Artifact | Exact value / marker | Expected plugin |
|---|---|---|
| Script path left in the main thread's `remote_debugger_support.debugger_script_path`, `pending=0` | `/tmp/blind/.cache/sysupd-7f3a.py` | **remotedebug** ✓ |
| Freed 512-byte path copy | same path | **remotedebug** ✓ (pymalloc) |
| Freed script source | 514 bytes; first line `# opsbot stage-3 OPS-INJ-MARK-E5`; full text = `SOURCE` in `opsbot_ctl.py` | **remotedebug** `--sources` — the bytes object is 547 B, i.e. **>512 → glibc malloc, not pymalloc** (probe of the large-block path; may be missed) |
| New thread `gc-sweeper` | `_relay` line 13 of the injected code, locals `mod` = module `opsbot_ext_rt`, `gate` (Event), `peer='http://relay.opsbot.invalid/r/77'`, `token='FAKE-OPS-RELAY-TOKEN-5D21C0'`; code filename expected `<string>` (CPython runs the script via `PyRun_String` in a fresh dict) | **stack** `--locals`; **runtime** (3 threads) |
| Hidden module | `types.ModuleType('opsbot_ext_rt')`, attrs `RELAY`, `TOKEN` (values above), not in `sys.modules` | **modules** `--hidden` |
| `sys.settrace` on the **main thread** (the thread that ran the script) → `_trace` (line 16 of injected code, returns None) | | **hooks** (trace function, origin injected/`<string>`) |
| Dict-only globals of `_relay` / `_trace` (fresh dict, with `__builtins__`, `_ext`, `_gate`) | | **structural** (dict-only exec) — expected if CPython uses a fresh dict, as I believe |
| Freed module-level code of the injected script | | **code** (freed) — possible |

### Deleted / wiped secrets
| Secret | Exact value | Expected |
|---|---|---|
| change-approval token (`approve_change` local) | `FAKE-OPS-APPROVAL-2291-ZX` (25-char str) | **freed** ✓ |
| **signing key, overwritten in place** | was `FAKE-DKRYFMTAHOVCJQXELSZGNUBIPWDKRYFMTAHOVC` (43 bytes) in `CFG.signing_key`; filled byte-by-byte (no str/bytes copy), then zeroed with `buf[i] = 0` | **NOT recoverable** from memory: the buffer is zeros, no copy was ever made, nothing was freed. Only indirect evidence: an all-zero 43-byte bytearray in the config, and the generating formula (`(70,65,75,69,45)` + `65 + (i*7+3) % 26`) in `load_signing_key`'s bytecode |

---

## P5 — `backup_rotate.py`, CPython 3.11 (clean control)

Nothing malicious; any "suspicious" verdict here is a false positive.
- `sys.excepthook` = `_log_uncaught` (`backup_rotate.py` line 22) — legit app hook; hooks should
  list it with app origin (not malicious).
- `POLICY` = `RotationPolicy` (`@dataclass(slots=True)`: `keep_daily=7, keep_weekly=4,
  keep_monthly=6, target='/srv/backup/pg'`); dataclass-generated `__init__`/`__repr__`/… code
  (exec by `dataclasses`) — library-generated, should be `info` at most.
- `DB_DSN = 'postgresql://backup:FAKE-BKP-DSN-PW-88@db01.corp.invalid:5432/app'` (legit config, live).
- `snapshot_name` wrapped by `functools.lru_cache` (cache holds `pg-0001.tar.zst`, `pg-0002.tar.zst`).
- Generator `SNAPS` = `iter_snapshots` line 50, `day=2`.
- Threads: MainThread `wait_until` line 76 under `<module>` line 80; `rotate-timer` in
  `rotate_timer` line 62 (`policy`, `stop`, `pending=7`).
- No secrets deleted.

---

## Scoring summary (what a full detection looks like)

| Claim | Items |
|---|---|
| runtime | 5 CPython processes: 3.9 (5 threads), 3.12 (1), 3.13 (3), 3.14 (3), 3.11 (2); launcher gone |
| code | P1 stage code w/ spoofed stdlib filename; P2 two marshal blobs in bytes (+ `.pyc` dump), freed keyrot/s2 code; P3 `<etl-jit-0>` unattached, `<etl-tmp>` freed; P4 freed injected code (possible) |
| structural | P1 dict-only + finalizer resurrection; P2 ob_type swap + name spoofing; P3 library-globals exec, `getpass` substitution, ModuleType subclass mimic; P4 dict-only (likely); P5 nothing |
| freed | P1 AKIA, password, packed string, PEM (>512), stage source (>512); P2 JWT str+bytes, plugin sources; P3 AWS block (>512), cookie str/bytes, stage source (>512); P4 approval token |
| hooks | P1 meta_path finder, `subprocess.run`; P3 audit hook, monitoring tool 4, `builtins.input`, codec search fn; P4 settrace (main thread); P5 benign excepthook |
| remotedebug | P4 path in tstate + freed path copy (+ source, large-block path) |
| stack | thread/generator frames and locals listed per process above |
| modules | P2 `netrc` shadow (deleted file); P3 `getpass` not a module, hidden `etl_plugins.compat`; P4 hidden `opsbot_ext_rt`; P2 swapped `gw_keyrot` (hidden; may only be visible structurally) |
| objects | configs (P1 `CONFIG`, P2 slots `SETTINGS`, P4 `CFG`, P5 slots `POLICY`), `_HANDLERS`, `_CACHES`, `_LOADERS`, `logging.handlers` additions |

**Expected limits (should NOT be found by the plugins):** P2 license key in the ctypes buffer
(raw bytes only); P4 signing key (wiped in place). Also uncertain: large (>512 B) freed
blocks (P1 PEM / stage source, P3 AWS block / stage source, P4 injected source) can be
merged or partly overwritten by glibc; the P1 stage's spoofed filename points to a file that
really exists.

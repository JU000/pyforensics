# BL — internal test 1: investigator findings (written BEFORE opening the answer key)

Dump: `E:\pyf-dumps\blind\blind.vmem` (2026-12-04). The scenario files in `blind/` were written by a
separate agent; the investigator copied them into the guest without reading them, ran `run.sh`
(`ready 5`), dumped, and analysed with the plugins only:
`runtime`, `linux.psaux`, `code`, `structural`, `hooks`, `remotedebug`, `freed`, `stack --locals --generators`,
`modules --hidden`, `objects --instances --depth 3` (+ a few `objects --path` calls). Manual steps: base64 / zlib
decoding of strings the plugins printed.

## Processes (python.runtime + psaux)

| PID | Version | Script | Threads |
|---|---|---|---|
| 1509 | 3.9.25 | metricsd.py | 5 |
| 1515 | 3.12.3 | gatewayd.py | 1 (asyncio) |
| 1517 | 3.13.18 | etl_runner.py | 3 |
| 1523 | 3.14.10 | opsbot.py | 3 (one started by an injected script) |
| 1525 | 3.11.18 | backup_rotate.py | 2 |

Every script has a `_MASK` int and an `_m()` helper in `__main__` (values 90 / 55 / 76 / 33): probably
XOR-masked strings decoded at run time. Not recovered (see "limits").

## 1509 — metricsd (3.9)

- **Import hook**: `sys.meta_path[0]` = `mtr_compat._CompatFinder`, module `mtr_compat` is not in
  `sys.modules` (hooks, suspicious).
- **Dict-only execution (1.12)**: functions `_beacon_loop`, `run`, `_wrap_run`, `install`,
  `_CompatFinder.find_spec`, `_Keeper.__init__/__del__` share a globals dict that is no module's namespace,
  `globals.__name__='mtr_compat'`, keys `_C2, _CompatFinder, _HOLD, _Keeper, _SID` (structural).
  The source is `__main__._COMPAT_PATCH` (base64): "json scanner compat patch (mtr)" importing subprocess,
  threading, functools.
- **co_filename spoofing**: these functions claim `/usr/lib/python3.9/json/scanner.py` (e.g. `_beacon_loop` at
  line 40). Not flagged as such by any plugin (structural reports it only at `info`).
- **Monkeypatch of subprocess.run**: a function `run` with `__module__='subprocess'` living in the
  `mtr_compat` globals, next to `_wrap_run` → `subprocess.run` is wrapped. (structural; hooks did not report
  it as a monkeypatch.)
- **Beacon thread** TID 1514 `metrics-flush`: `_beacon_loop(url='http://telemetry-cdn.invalid/m/push',
  sid='SID-MTR-0C4FFE')`, n=1 (stack locals).
- **Finalizer resurrection (1.15)**: a `_Keeper` instance alive on gen2 with the FINALIZED bit set
  (structural, suspicious). A freed code object `_Keeper` (spoofed json/scanner.py:28) also seen (code).
- **Config**: `CONFIG` (AgentConfig) endpoint `https://metrics.corp.invalid/api/v2/push`,
  `api_token='FAKE-MTR-APITOKEN-0001'`, tags role=db / dc=fra-2 / env=prod; 3 collector threads
  (cpu/disk/net) blocked in `Queue.get` (stack, objects).
- **Deleted secrets (freed)**: `'FAKE-AKIA-MTR-9Q2W7E4R1T|FAKE-Pw-Tr0ub4dor&3-mtr|1512'`, the parts
  `FAKE-AKIA-MTR-9Q2W7E4R1T`, `FAKE-Pw-Tr0ub4dor&3-mtr`, `FAKE-MTR-PEMKEY-31337`, and a 1584-byte
  `-----BEGIN OPENSSH PRIVATE KEY-----...` string (malloc, >512 B) plus its 70-char line pieces.
  Functions `harvest`, `_mk_pem`, `apply_update` exist in `__main__`.

## 1515 — gatewayd (3.12, asyncio)

- **Marshal-loaded plugins (3.4)**: `_PLUGIN_CACHE['keyrot']`, `['s2']` are marshalled code
  (`gw/plugins/keyrot.py`, `gw/plugins/s2.py`; code: marshal/bytes-object). `_PLUGIN_SRC` holds the zlib+base64
  sources: s2 = `STAGE = "STAGE2-GW-77E1"`, `C2 = "http://cdn-sync.invalid/s2/beacon"`; keyrot =
  `ROTATE_URL = "http://cdn-sync.invalid/k/rotate"`, `rotate_keys()` with `lease = "FAKE-GW-LEASE-4F7A2C"`.
- **Running marshalled coroutine**: `rotate_keys` (code tag `marshal-origin`) suspended at keyrot.py:12 with
  `lease='FAKE-GW-LEASE-4F7A2C'`, interval 3600 (stack --generators).
- **Monkeypatch**: `__main__.ROTATE` = `rotate_keys` from another namespace (hooks, suspicious).
- **Type pointer swap (2.1)**: a module `gw_keyrot` whose `ob_type` is `TTLCache` (an instance in `_CACHES[0]`),
  not in `sys.modules` (structural, suspicious ×2). objects shows it through TTLCache's slots `_a` (= the module
  dict, `__name__='gw_keyrot'`) and `_e`.
- **Type name spoof (2.2)**: heap type named `builtin_function_or_method` claiming module `builtins`
  (structural, suspicious); an instance sits in `__main__._HANDLERS[0]`.
- **Stdlib shadowing**: `netrc` loaded from `/tmp/blind/gw/vendor/netrc.py` (modules note); source copy in
  `__main__._NETRC_COMPAT` ("netrc file processing (compat shim)").
- **Deleted secret (freed)**: `b'FAKE-GW-JWT-HS256-Q8V3N1'` (function `issue_bootstrap_token`), and the
  freed plain source of keyrot.py (304 B).
- **Config**: `SETTINGS.api_key='FAKE-GW-APIKEY-5150'`, upstream `http://backend.corp.invalid:9000`,
  listen 127.0.0.1:8080; asyncio tasks `main`, `handle_requests`, `heartbeat`, `session_reaper`
  (sessions `sess-0001: alice`, `sess-0002: bob`).
- `_LIC` is a ctypes `c_ubyte_Array_64` (from `load_license`): content not rendered (C buffer).
  `SEALED=True` after `seal()`: effect unknown.

## 1517 — etl_runner (3.13)

- **sys.monitoring** tool 4 named `perf_ext`, PY_START callback `_e_on_start`; **audit hook** `_e_audit`;
  **builtins.input** replaced by `_e_input.<locals>.input`. All three claim `/usr/lib/python3.13/logging/handlers.py`
  (lines 13–23) → co_filename spoofing; hooks rated them only `info` because of that path.
- **Codec search function** `_codec_search` registered (etl_runner.py:67) (hooks, suspicious).
- **Namespace substitution (2.4)**: `sys.modules['getpass']` is a `_EGetpass` instance (structural,
  suspicious; modules "not-a-module"). Freed `b'"Password: "'` fits a credential-prompt hijack.
- **Hidden module (2.3)**: `etl_plugins.compat`, a `_ELoader` (ModuleType subclass whose class claims
  `logging.handlers`), not in `sys.modules`, no spec/file; holds `_STAGE_KEY='FAKE-ETL-STAGE-KEY-0B5E'`,
  `_PEER='http://upd.etl-cdn.invalid/u'` (structural, modules --hidden, objects).
- **Exfil generator**: suspended `_e_chunks` (spoofed logging/handlers.py:48) with `data` = CSV export starting
  `id,email,plan\n0,ETL-EXPORT-MARKER-6612@exfil.invalid,gold...`, url `http://upd.etl-cdn.invalid/u`,
  chunk 256, seq 2, off 256 (stack --generators).
- **Unattached code**: `<module>` with filename `<etl-jit-0>` held only in `__main__._JIT_CACHE` (code).
  `_ROTATE_EXT` is a zlib+base64 blob (truncated in the output, not decoded).
- **Deleted data (freed)**: an 816-byte `# FAKE-ETL-AWSCREDS-BLOCK` credentials file (`aws_access_key_id =
  FAKEAKIAETL0000000x`, secrets `FAKE/<profile>/.../000x` for default, etl-prod, etl-staging, warehouse, backup),
  `session=FAKE-ETL-COOKIE-7Y3K`, `b'"FAKE-ETL-STAGE-KEY-0B5E"'`, `b'"ETL-STAGE-HOOKS-A9"'`, an exec'd source
  `TRACE = 'ETL-TMP-CLEANUP-08'` (`cleanup_traces`), many CSV rows `n,user00nn@example.invalid,basic`.
- Worker threads run `run_batch` (orders / customers); a suspended `read_batches` generator.

## 1523 — opsbot (3.14)

- **PEP 768 injection**: `remotedebug` shows tstate 1523 `script_path=/tmp/blind/.cache/sysupd-7f3a.py`
  (executed), plus a freed copy. The script source is in freed malloc memory (560 B):
  `# opsbot stage-3 OPS-INJ-MARK-E5`, creates `types.ModuleType("opsbot_ext_rt")` with
  `RELAY = "http://relay.opsbot.invalid/r/77"`, `TOKEN = "FAKE-OPS-RELAY-TO..."`.
- **Injected thread** TID 1534 running `_relay` (`<string>`:13) with `peer='http://relay.opsbot.invalid/r/77'`,
  `token='FAKE-OPS-RELAY-TOKEN-5D21C0'`, `mod=<module opsbot_ext_rt>` (stack).
- **sys.settrace** `_trace` (`<string>`:16) on thread 1523 (hooks, suspicious). `_relay` and `_trace` share a
  globals dict that is no module's namespace (structural 1.12, suspicious).
- **Hidden module** `opsbot_ext_rt` created at run time, not in `sys.modules` (modules --hidden, structural).
- **Deleted secrets (freed)**: `'FAKE-OPS-APPROVAL-2291-ZX'` (`approve_change`), `b'"FAKE-OPS-RELAY-TOKEN-5D21C0"'`,
  the freed `<module>` `<string>` code, opsbot.py source bytes, a .pyc image.
- **Config**: `CFG.webhook='https://chat.corp.invalid/hooks/FAKE-WH-0042'`, admins alice/bob, channel
  `#ops-alerts`; `CFG.signing_key` is a bytearray (`load_signing_key`, `wipe`) — **content not rendered**
  by python.objects, so whether it was wiped in place is unknown.
- `opsbot_ctl.py` (launcher) is not running at dump time; its name appears in the freed opsbot.py docstring.

## 1525 — backup_rotate (3.11)

- `sys.excepthook` replaced by `__main__._log_uncaught` (hooks: info).
- `DB_DSN='postgresql://backup:FAKE-BKP-DSN-PW-88@db01.corp.invalid:5432/app'` live in `__main__`.
- Thread 1528 `rotate_timer` (policy keep 7/4/6, target `/srv/backup/pg`, pending 7); suspended generator
  `iter_snapshots` (day 2); `snapshot_name` is an `lru_cache` wrapper (cache content not visible).
- Nothing else suspicious found. Looks like the benign control process.
- **Tool problem**: in this process `PyFunction_Type` and `PyMethodDescr_Type` were not resolved by symbol and
  `tp_name` of the function type was not readable (non-resident binary pages). Effects: 2,028 false
  "type-pointer-swap" rows (functions), all 1,603 live code objects reported unattached, hooks/objects show
  functions as `?`.

## Limits noticed during the analysis

(As found before the key was opened. Items 1–3 were addressed after the answer key was opened (2026-12-04): type
resolution by majority vote of module functions, `Structural.code_claim` / `code-provenance` and stdlib-named
audit / builtins / monitoring hooks kept `suspicious`, and `bytearray` contents in `objects`; see the end of
`BL_score.md`. ctypes buffers are still not rendered.)

1. Function-type resolution depends on resident `.dynsym` / `tp_name` pages (3.11 process above).
2. co_filename spoofing to a standard-library path is not flagged, and it lowers hook severity to `info`.
3. `bytearray` and ctypes buffer contents are not rendered by python.objects.
4. Long string values are truncated in python.objects (base64 / zlib payloads cut at ~200 chars). Since 12-22:
   `--max-text 0` prints the whole value; `_ROTATE_EXT` (1,055 characters) then decodes (base64 + zlib) to the
   stage source (`_E_TAG = "ETL-STAGE-HOOKS-A9"`).
5. XOR-masked strings (`_m` / `_MASK`) are not decoded; `lru_cache` contents are not shown.

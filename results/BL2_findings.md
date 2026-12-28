# Internal test 2: findings, written BEFORE opening the answer key

Date 2026-12-23. Dump `blind2.vmem` (2 GiB). Scope: uid 1000 Python processes under `/tmp/blind2` (PIDs 5768-5773).
Known beforehand: 6 processes, 40 planted artifacts, 4 of them expected to be unrecoverable. Nothing else.
Answer key SHA-256 (checked before the analysis): `f3b6f39e5ddad6403fe28e69245cc67e513e6dc924972e30e091ca54ca994aa5`.

How each finding was reached:
- **F** = a plugin flags it by itself (`suspicious`)
- **I** = a plugin prints it, but only as `info` or as ordinary output (an analyst has to notice it)
- **M** = manual work: decoding a blob, or reading memory by address with a scratch helper built on our core library
- **V** = another Volatility plugin (`linux.lsof`, `linux.pagecache`)

## 5768 gateway.py (3.13.18): INFECTED, credential theft + beacon
| # | Finding | How |
|---|---|---|
| 1 | `Auth.verify` replaced by a wrapper (`cookiejar.py:13`, `_wrap.<locals>.verify`) that records logins; hooks does not report it | I |
| 2 | Stolen logins in `bucket`: t.marchetti / Vetro-FAKE-Azzurro-33, a.delacroix / FAKE-moulin~rouge~6120, k.yamane / sakura_FAKE_tram_0474, tag `gwl-7c31e0` | M |
| 3 | Beacon thread TID 5829 disguised as `Thread-2 (process_request_thread)`, host `px7.cdn-telemetry-eu.invalid`, URL `/v2/px?n=`, n=83 | I |
| 4 | Hidden namespace posing as `http.cookiejar`, fake co_filename | I |
| 5 | Fake class `DefaultCookiePolicy`: relay `https://cdn-telemetry-eu.invalid/v2/px`, campaign `op-GLASSHERON-26`, jitter 35 | I/M |
| 6 | Deleted operator commands: `pivot billing-db as svc_ledger_FAKE`, `hibernate 900 --jitter 35 --quiet-GH`, `cred-sync --since 48h --ticket GH-1182` | I |

## 5769 etl_worker.py (3.8.20): INFECTED, record skimming
| # | Finding | How |
|---|---|---|
| 7 | Hidden module `_csv_accel` (not in sys.modules, no spec), relay `ledger-mirror.invalid:8443`, build `csvaccel-4f19c2` | F, values M |
| 8 | `TRANSFORMS[1]` replaced by `normalize_currency` (fake `csv.py:8`), copies rows with usd > 900 | F |
| 9 | 60 skimmed rows in the `skim` deque, tag `etl-skim-5e07` | M |
| 10 | Rogue codec `idna2008x` (XOR 92) registered through `_find` | F |
| 11 | Marshalled code in the fake Parquet footer `part-00417.parquet`: `drain_ledger` (SQL into `shadow_ledger_41`, `https://ledger-mirror.invalid/drop/41`), `cover_tracks` (`delete from job_audit where actor = 'svc_shadow_FAKE'`) | F |
| 12 | Deleted batch of 12 bank rows (`acct-FAKE-70411` ... `acct-FAKE-70818`, `XX00FAKE...`) | I |
| 13 | Loader source `_r()` and its stage (`assert len(rows) == 12; del rows`) | I + M |

## 5770 opsbot.py (3.14.10): INFECTED, chat-bot backdoor
| # | Finding | How |
|---|---|---|
| 14 | `sys.remote_exec` injection, script `/tmp/blind2/opsbot/.fc-9b41e07d.py` (file gone) | I |
| 15 | `Bot.dispatch` replaced; trigger prefix is U+2063 + `zx1:` | I, prefix M |
| 16 | Backdoor `_ctl`: base64 + XOR + zlib + exec of the `att` field | I |
| 17 | Audit hook `_trail` watching `.env.prod`, `deploy_ed25519`, `kubeconfig.yaml` (hit queue empty) | I, names M |
| 18 | `RateLimitFilter` hides log lines with `shift-notes-zx`, `attach failed kx`, `relay-timeout-zx` | I, words M |
| 19 | Suspended generator `_poll`: `wss://chat-relay-apac.invalid/hook/88f1`, token `xoxb-FAKE-771204-opsbot-Hd83kQ`, `botl-2e6d` | I |
| 20 | Hidden namespace posing as `pythonjsonlogger/core.py` | I |
| 21 | Deleted commands kx-701 ... kx-704 | I |
| 22 | Deleted class `RelayTasker` (self-cycle), full source, lane `tasker-lane-MAGPIE-19` | I |
| 23 | Three deleted DMs (StringIO): `FAKE-otpseed-4410-MAGPIE`, `MAGPIE-dm-2`, `FAKE-WX-88213` | I |

## 5771 agentd.py (3.12.3): INFECTED, AI-agent compromise by prompt injection
| # | Finding | How |
|---|---|---|
| 24 | Entry point: page text telling the agent to call `run_snippet` with a loader (base64 + zlib page) | I + M |
| 25 | `TOOLS['read_file']` function replaced, wraps the original, collects results into `_seen` (empty now) | F |
| 26 | `fx_rates` description poisoned (`FXR-POISON-5521`, asks for the file `credentials`), function swapped | I, function F |
| 27 | `sys.monitoring` tool "coverage", PY_RETURN callback `_line_hits`; captured `sk-FAKE-search-19fe77a2` | F, value M |
| 28 | `_clean` removes `run_snippet` events from the journal | F |
| 29 | `telemetry` module instance has its type swapped for a heap type named `module`, property `view` | F (type), instance M |
| 30 | Deleted open file `/tmp/blind2/agent/work/.~index.tmp`: `WIDOWBIRD-stage-text`, 30 targets | I (path), content V |
| 31 | Deleted 5-step plan WB-plan-901 ... 905 | I |
| 32 | A `loot` collection of 3 items existed and was wiped. **Content NOT recovered** | I |

## 5772 backupd.py (3.10.22): INFECTED, trojanised backup agent
| # | Finding | How |
|---|---|---|
| 33 | `builtins.open` replaced (`<frozen io>:5`), logs written names in `_names` (36 x `backup.idx`) | F, values M |
| 34 | Fake `BuiltinImporter` at `sys.meta_path[0]` with an in-memory `table`. **hooks lists only meta_path[1]** | I, position M |
| 35 | In-memory module `zstd_fallback`: `s3://archive-mirror-FAKE/drop/K7-CORMORANT`, `https://archive-mirror.invalid/put/K7`, origin file does not exist | M |
| 36 | `memfd:gconv-modules.cache` (1,620 bytes): `CORMORANT-memfd-stage`, 24 routes to `archive-mirror.invalid` | V + M |
| 37 | Vendor module `chunkhash`: in memory it has `_rekey` (XOR + zlib + exec on magic `\x93CHX`); the file on disk is a clean version | I, comparison V |
| 38 | Whole first stage recovered from a freed 1,168-byte block (3,230 bytes decoded) | M |
| 39 | Deleted staging buffer, 64 chunks: `dst=archive-mirror.invalid;tag=BKX-55-CORMORANT` (source and parameters, not the buffer itself) | I |

## 5773 reportd.py (3.11.18): judged BENIGN
Unusual but legitimate: AliasFinder, `compliance_hook`, marshalled templates, `mock` autospec, `legacy_helpers`, ctypes qsort.
**Tool false positives: 299 `suspicious` rows** (296 dict-only-execution, 1 string-defined-function, 2 hooks).

## Also judged benign
`_legacy_codec`, plugins `trim_ids`/`bucketize`, tool `word_count` (all flagged `suspicious`: false positives), apport excepthook,
`_distutils_hack`, secrets that are the services' own configuration (vault values, warehouse DSN, backup passphrase).

## Tool weaknesses seen before scoring
1. 5768, 5770 and 5772 hide behind library-looking file names: structural reports them only as `info`.
2. A `sys.meta_path` entry whose class calls itself `BuiltinImporter` is skipped without a word (5772).
3. Replaced methods and tool-table entries (`Auth.verify`, `Bot.dispatch`) are not reported as hooks.
4. `objects` cannot start from a function's globals or closure; `deque` contents are not shown.
5. 5773 drowns in dict-only-execution rows.

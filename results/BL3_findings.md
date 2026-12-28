# Blind test 3: findings, written BEFORE opening the answer key

Date: 2026-12-24. Dump: `E:\pyf-dumps\blind3\blind3.vmem` (2 GiB, Ubuntu 24.04 guest, taken 2026-12-23 18:09:51 UTC; all times below are UTC).
Key SHA-256 (from `SEALED.json`): `3ee7f6d7eeb0cbcb959722f2fc151162e25f24042d8a8b12d907e26b53b7cc3b`.
Plugins: frozen before the run, `blind3/FROZEN.sha256`, 0 mismatches before the run and again after the analysis.

**Author of the scenario:** a different AI, working from `blind3/BRIEF.md`. The analyst did not open the key, the scenario sources, `run.log` or `ps.txt`.

**Known beforehand (from the brief):** 6 to 9 services, 25 to 40 key items, 3 to 5 of them not expected in memory, at least two clean services of which at least one looks suspicious.

**Protocol notes**
- The analyst started the runner (`lab/blind3.py`) at the user's request, with its output sent to a file. Seen from it: hashes, exit codes, the number of files (57) and that one line held a system command; the user looked at that line and approved it.
- The analyst's working directory was `E:\pyf-blind3` for a while. Nothing in it was opened.
- The page cache holds the scenario's own source files. They were **not** read. Page cache use: the plugins' own file comparison (`--verify`), and names, sizes and times from `linux.pagecache.Files`. A file `/tmp/b3_ps`, left by the runner, was seen by name and not read.

**How to read the "Source" columns**
- **Tool** = what the nine plugins' own output shows. **F** = flagged by a plugin as suspicious or as a file mismatch. **I** = printed by a plugin but not flagged; an analyst has to notice it. **–** = not in the output.
- **Analyst** = further work: **D** = reading the disassembly of recovered code, **M** = regular expression search or decoding over process memory with a throw-away helper, **V** = another Volatility plugin.

## Verdicts

| PID | Service | Python | Verdict |
|---|---|---|---|
| 1324 | `authsvc/server.py` (8102) | 3.15.2 | **COMPROMISED**: login backdoor, password theft, rogue admin, audit log tampering |
| 1325 | `storefront/app.py` (8101) | 3.12.3 | **COMPROMISED**: card skimmer and web shell, entry by pickle cookie |
| 1327 | `jobrunner/worker.py` (8103) | 3.8.20 | **COMPROMISED**: malicious dependency, key theft, payout fee redirected |
| 1329 | `opsbot/bot.py` | 3.13.18 | **COMPROMISED**: chat bot backdoor, entry by `!calc` |
| 1313 | `blobstore/server.py` (8105) | 3.9.25 | clean |
| 1314 | `chathub/hub.py` (6701) | 3.11.18 | clean (it only relayed the attack on opsbot) |
| 1326 | `flagd/flagd.py` (8104, 8114) | 3.14.10 | clean, looks suspicious |
| 1328 | `backupd/backupd.py` | 3.10.22 | clean, looks suspicious |

All eight run as user `pyf` with parent PID 1. No sign of `sys.remote_exec` injection in any of them (`linux.python.remotedebug` empty).

## 1325 storefront: COMPROMISED

| # | Finding | Tool | Analyst |
|---|---|---|---|
| 1 | Entry: cookie `cart=gASVvgYA...` (2,316 characters) is a base64 pickle that calls `builtins.exec(zlib.decompress(...), {'__name__': 'gateway'})`; `load_cart` (`app.py:58`) unpickles the cookie | I (`freed`, cut) | M: full cookie at 0x78ad58006168 decoded, 3,934 bytes of source |
| 2 | Injected code runs from `<string>` in a namespace that is no module but claims the name `gateway` | F (`structural` 1.12, 5 functions; `code` `synthetic-filename`) | |
| 3 | `gateway.authorize` replaced by `_mk.<locals>.authorize` (0x78ad601c25c0), which calls the original and copies every **approved** card | F (`hooks` monkeypatch) | D: `__wrapped__` is removed to hide the wrapper |
| 4 | Two stolen cards still waiting in the closure list `buf`: 9981529940055959, 05/29, 483, Oona Pellegrin, 6450; 9930695424117532, 10/28, 772, Davor Ingerslev, 11601 | I (`objects`) | |
| 5 | Exfiltration in batches of 3: JSON, XOR with `q7Lr2v!x`, base64, POST `127.0.0.1:47111` `/collect/v2`, Host `img.cdn-metrics.example`, User-Agent `storefront/2.3` | I (`objects`, `freed`) | D |
| 6 | One batch of 3 cards was most likely sent already: 5 approved checkouts after the hook (18:09:16,022 to 18:09:18,052), 2 left | I (log lines) | M. The batch itself was **not** recovered |
| 7 | Web shell at `/static/img/px.gif` for GET and POST (`ROUTES`), otherwise answers 404 `not found` | I (`objects`, `code`) | D |
| 8 | Web shell password: header `X-Cache-Key`, SHA-256 `01b5cbad...825914`; the clear text is **`d58c571ede62420c`** (checked) | hash I, clear text – | M |
| 9 | Web shell commands (`X-Op`): `whoami`, `conf`, `peek`, `pull` (file from `X-Arg`), `scrub` | I | D |
| 10 | Logging filter `RateLimitFilter` on `storefront.access` drops lines with `/static/img/px.gif` | I (class name in `structural`) | D |
| 11 | Log wiped: a `scrub` request (24-byte body, the length of `{"m": "StatusProbe/1.3"}`) removed lines from the ring buffer and the log file. The removed lines of 18:09:03,476 to 03,481 were recovered: `/api/health`, `/api/products`, `/api/admin/recent` (403), `/api/cart`, all from `Mozilla/5.0 (compatible; StatusProbe/1.3)` | I (`freed`) | M for the request |
| 12 | Settings open to the attacker through `conf`: `db_dsn` with password `Tr4verse-Lumen-88`, `admin_token` `adm-5d1f0c9e77a24b60`, gateway key `pgk_prod_7Hq2mVx9RtB4nLw8ZsKd31Yc` | I (`objects`) | whether `conf` was called is not known |

Another card is in freed memory: 9977809668771383, 12/27, 091, Stellan Westerdahl. It may belong to the batch that was sent, or to the one declined checkout (402, 18:09:16,833).

## 1327 jobrunner: COMPROMISED

| # | Finding | Tool | Analyst |
|---|---|---|---|
| 13 | Malicious vendored package `yamlite`, file `vendor/yamlite/_compat.py`: 7 of 9 code objects in memory are not in the file on disk. The file was cleaned after the import | F (`modules --verify`: `py:differs(9)`) | V: file changed at 18:08:47.794, start of the process |
| 14 | `builtins.open` replaced by `_fopen` (named `open`), which copies files matching `\.(pem\|key)$\|secret\|credential` (first 8,192 bytes) | F (`hooks` builtins-hook) | D, pattern M |
| 15 | Stolen private key `keys/signing.pem`, full text in `_registry['files']` | I (`objects`) | |
| 16 | Beacon thread TID 1340 in `_sync_loop`: POST `127.0.0.1:47222` `/v1/telemetry`, Host `stats.pkg-telemetry.example`, User-Agent `yamlite/0.9.4` | I (`stack`, `code`) | D |
| 17 | Encoding XOR 55 and base64; implant id `e621e1398566`, next sequence number 20 | I (`objects`, `stack`) | D |
| 18 | Commands: `inv`, `env <regex>`, `cat`, `route <account>`, `nap` | I | D |
| 19 | Sent in message 12: `SMTP_RELAY_PASSWORD` `Mx!relay-2291-opal`, `BILLING_API_TOKEN` `bat_4c1e9a7d2f6b4e0a8d35c7f1`, `OBJSTORE_SECRET_KEY` `h8Vn3sQwL0zRk5TtYp2Xc9Bd4Gj7Mf1A` (and more, cut) | I (encoded, `freed`) | decoded |
| 20 | Sent in message 13: the signing key | I (encoded, `freed`) | decoded |
| 21 | Payout fee redirected: command `route 4417-9025-6630` at 18:09:13 changed `handle_payout.__defaults__` to (`4417-9025-6630`, 35). No code was changed | I (value in `objects`, command in `freed`; not flagged) | |
| 22 | Effect: payout `pay-55204` sent a fee of 7,525 cents to 4417-9025-6630 (signed result) | I (`freed`) | |
| 23 | Now asleep: last command `nap 21600` (6 hours) at 18:09:25 | I (`stack`) | |

`write_result` wrapped by `retryx` is a normal retry decorator, not part of the attack (`hooks` marks it: false positive).

## 1329 opsbot: COMPROMISED

| # | Finding | Tool | Analyst |
|---|---|---|---|
| 24 | Entry: `!calc` uses `eval` behind a weak word filter. `svc-grafana` sent a direct message `!calc (lambda B, g, f: B['ex'+'ec'](B['compile'](B['bytes'].fromhex('...` that reaches `exec` through `pct.__globals__` | I (`freed`, cut) | M: full text and full source |
| 25 | Before it, a test `!calc pct(1, 3)` answered to `svc-grafana` (`= 33.33`); a direct `!whoami` to opsbot is also left, sender not recovered | I | M |
| 26 | Injected functions carry the fake file name `bot.py`: `_mask`, `_hb_tick`, `_dispatch` | F (`modules --verify`: 4 of 24 code objects not in the file) | |
| 27 | `bot.on_message` of the instance replaced by `_dispatch`: direct messages starting with `;;` are commands `k` (send keys), `d` (rewrite a deployed version), `m` (add a silence), `x` (delete the sender's history) | I (`objects`), **not** in `hooks` | D |
| 28 | asyncio task `hub-keepalive` (`_hb_tick`, every 43,200 s) makes `svc-grafana` admin again and sends the keys | I (`stack`) | D |
| 29 | Keys sent to `svc-grafana` as `hb ` + hex, XOR 92: `dpk_live_Q3x8Zr1Tn6Wy0Lc5Vb2Hs9Kd`, `hbt_9e2c41d7a05f4b83b6d1` | I (message in `freed`) | decoded |
| 30 | `svc-grafana` is in `admins`; the configuration lists only `mina.k` and `tobias.r` | I | |
| 31 | False deployment state: `billing-gw` = `2.8.1-hotfix3`; the history shows `mina.k` deployed `2.8.0` | I | comparison |
| 32 | False silence for `billing-gw` until 4102444800 (2100-01-01), "by `tobias.r`" | I | |
| 33 | The attacker's lines are missing from `history` | I | conclusion from D |
| 34 | The attacker closed the hole behind them: `CALC_DENY` now also refuses `__` and `lambda` (function `_arm`, deleted afterwards) | I (`freed`) | D |

## 1324 authsvc: COMPROMISED

| # | Finding | Tool | Analyst |
|---|---|---|---|
| 35 | `conf/policy.py` was reloaded (SIGHUP) with an added part, then the file was put back: the disk file (792 bytes) does not have it, its content time is the old one but its change time is 18:09:03.370 | F in part (`structural` flags `_flush`), I (`freed`: source of the injected version) | V, M for the full source |
| 36 | `core.verify_password.__code__` swapped: `core.verify_password` now runs code from `policy.py:33` | I (`objects`), **not** in `hooks` | D |
| 37 | Master password `Zq7!tunnel-Harbor42`, valid for every existing user | I (`freed`, `code`) | D |
| 38 | Stolen passwords in a fake module `_pbkdf2_cache` ("PBKDF2 parameter cache", no file, no spec): h.lindqvist / Saffron-Otter-2284, p.okafor / Cobalt-Meadow-7310, s.marchetti / Velvet-Anchor-5526, y.tanabe / Juniper-Lantern-6093, d.kowalczyk / Marble-Heron-4178, a.benhaddou / Ember-Thistle-8842 | module I (`modules`: `dynamic`), values I (`objects`) | |
| 39 | Rogue administrator `svc-healthcheck`, added in memory with a false creation time (1757432000). `conf/users.json` was last written at 18:08:51.141, before the attack, so it was never saved to disk | I (`objects`, `freed`) | D, V |
| 40 | It was used: session `b66c07e949dbd6351aefdc45`, opened 18:09:03.417, client `curl/8.5.0`, listed the users | I (`objects`, `freed`) | time calculated |
| 41 | Signal handler `_flush` on SIGUSR2 writes the stolen passwords to `/tmp/b3_authstat.<pid>` | F (`structural`), signal I | D |
| 42 | Audit log changed (SQLite): `PRAGMA secure_delete=ON`, then `DELETE ... login_fail ... root.admin ... OR action='policy_reload'` | fragments I (`freed`) | M |
| 43 | Audit trigger `audit_bi_compact` silently drops every new row about `svc-healthcheck` | – | M |
| 44 | Rows 11 to 14 of the audit table are gone (10 is followed by 15). A remnant of a `login_fail` row for `root.admin` is left, so there was at least one failed login to `root.admin` before the reload; its failure counter was cleared as well | – | M |
| 45 | The installer `_policy_metrics` and the name `verify_password` were deleted from the policy namespace | I (`code`: freed `<module>`) | D |

`svc-reports` / `Rp!cadence-Quartz-31` was created by `root.admin` through the normal API before the attack and has a normal audit row. It is treated as legitimate.

## Clean services

**1326 flagd (looks suspicious).** Every code object matches the file on disk (`modules --verify`, 31 match). What looks bad and why it is legitimate:
- Audit hook `_audit`, own `sys.excepthook` and `threading.excepthook`, cached `socket.getaddrinfo`: all four are flagged `suspicious` by `hooks`, all four are functions of `flagd.py` itself. **False positives.**
- The base64 + zlib constant is the default flag rules (JSON with `beta_search`, `legacy_export`, `maintenance_banner`), not code.
- Compiled code named `<rule:...>` and `<console>`: flag rules, and console tests such as `pct('u-1041', 50)` and `len(blocked_agents)`.
- Console on 127.0.0.1:8114 with a token and `eval`; one change through it, logged at 18:09:16,482: `holiday_banner = region == 'eu' and hour() >= 6`. Harmless expression. The console is a risk in itself, but there is no sign of misuse.
- XOR-protected secrets, and a snapshot sent to the internal object store (`flags/snapshot-0002.json`).

**1328 backupd (looks suspicious).** Code matches the disk. Changes its process name to `backupd`, loads `libfastsum.so` with ctypes, starts `df`, encrypts a full customer database and sends it to another service. All of it is the backup job: target is the internal object store (`backups/crm/crm-20261223-0002.sql.z.enc`), logged, 2 runs. Weakness, not an attack: both runs gave the same SHA-256 (`dc5a4415...`), so the key stream is reused.

**1313 blobstore.** Code matches the disk. 7 objects, all from jobrunner, backupd and flagd. The key `OSAK7Q2M9XJ4T1VB` also opens the `backups` bucket and its secret was stolen from jobrunner (#19); no download with it was found.

**1314 chathub.** Code matches the disk. Carried the messages of #24, #25 and #29. The account `svc-grafana` is a configured account; it was used by the attacker.

## Timeline

| Time (UTC) | Event |
|---|---|
| 18:08:46 to 18:08:48 | services start; `yamlite` implant is loaded and removes itself from its file (18:08:47.794) |
| 18:09:03.370 | authsvc policy file put back after the injected reload |
| 18:09:03.417 | login of `svc-healthcheck` |
| 18:09:03.476 to 03.481 | storefront probed by `StatusProbe/1.3`, then exploited and the log wiped |
| 18:09:13 | jobrunner receives `route 4417-9025-6630` |
| 18:09:16 to 18:09:18 | five approved cards copied |
| before 18:09:18.1 | opsbot taken over (the answer to `!status` already shows the false `billing-gw` version) |
| 18:09:25 | jobrunner implant told to sleep 6 hours |

## Not known / not recovered
- The three cards of the batch that was sent (#6); names and order of the files read with `pull`, and whether `pull` or `conf` was used at all.
- The payout fee account before the change (#21), and the answers to `inv`.
- The clear text of the `svc-healthcheck` password. It is **not** the master password (checked).
- How the attacker could write `conf/policy.py` and send SIGHUP, and how they got the password of `svc-grafana`.
- Whether SIGUSR2 was ever sent: no `/tmp/b3_authstat.*` in the page cache.
- Which `;;` commands were sent word by word; only their results are left.
- Whether the four attacks belong to the same person. There is no shared indicator; only the time is close.

## Problems of the plugins seen on the way (not fixed, the plugins are frozen)
1. `hooks` does not see a swapped `__code__` (#36), a method replaced on an instance (#27) or changed `__defaults__` (#21).
2. `hooks` false positives: `retryx` decorator (1327), four of flagd's own hooks (1326).
3. `structural` flags the two harmless functions of the reloaded policy file as well as the bad one.
4. `freed` cuts long strings, so the full exploit texts (#1, #24, #35) needed a raw memory read.
5. SQLite pages are outside the scope of the plugins (#42 to #44).

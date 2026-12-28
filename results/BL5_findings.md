# Blind test 5 (Windows): findings, written BEFORE opening the answer key

Date: 2026-12-28. Dump: `E:\pyf-dumps\blind5\blind5.vmem` (Windows 10 Pro 22H2, build 19045.2965, taken about 17:44 UTC; all times below are UTC on the guest's clock).
Key SHA-256 (from `SEALED.json`): `191e49d96182b1c0bea3a279474af9364ca4939502c3b4251199c16deb21b0bc`.
Plugins: frozen before the run, `blind5/FROZEN.sha256` (67 files), 0 mismatches before the run and again after the analysis.

**Author of the scenario:** the same AI as in test 4, in a new conversation, working from `blind5/BRIEF.md`, which the analyst wrote. The analyst (Claude) did not open the key, the scenario sources, `run.log`, `ps.txt` or `warnings.txt`.

**Protocol notes**
- The analyst started the runner (`lab/blind_win.py --test 5`) at the user's request. Its safety scan stopped once with 7 flagged lines. The analyst saw only the number; the user read the lines and approved the run.
- The memory of the `powershell.exe` processes was not searched, and the scenario's own source files in the file cache were not read. Ten **log files of the services** were read from the file cache (`chat.log`, `audit.log`, `receipts.jsonl` and seven service logs). The guest's `run.log` and `day-*.out` were seen as file names only.
- **Accidental sight of the scenario script.** A search of the kernel's network buffers for the attacker's requests showed about 150 characters of a script that sends a request to `/simple/tallow-build/` with `X-Forwarded-Host: 127.0.0.1:47411`. The search was stopped there. Finding 2 had been made before from the server's code and the poisoned page, and does not rest on it.
- A search of file-table records for `csv.py` also showed one such file that existed before the services started (created 17:43:31, deleted, 2,618 bytes). It is probably a file of the author's material. Only name, size and times were seen.

**How to read the "Tool" and "Analyst" columns**
- **Tool** = what the nine plugins' own output shows. **F** = flagged by a plugin as suspicious or as a file mismatch. **I** = printed by a plugin but not flagged; an analyst has to notice it. **–** = not in the output.
- **Analyst** = further work: **D** = reading the disassembly of recovered code, **M** = search or carving in memory with a throw-away helper, **V** = another Volatility plugin, **computed** = a check by calculation.

## Verdicts

| PID | Service (all below `C:\pyf\b5`) | Python | Verdict |
|---|---|---|---|
| 7000 | `pkgindex\server.py` (8301) | 3.15.2 | **COMPROMISED (abused, no code changed)**: page cache poisoned, backdoored `tallow-auth` 2.4.1 published, 2.4.0 withdrawn |
| 2956 (launcher 856) | `buildagent` worker, slot 2 | 3.12.10 | **COMPROMISED**: implant from a false `tallow-build`, secrets sent out, backdoor put into `payments-sdk` 3.2.0 |
| 6820 | `signer\signd.py` (8303) | 3.8.10 | **COMPROMISED (abused, no code changed)**: private release key read out through a label |
| 6960 (via `cmd.exe` 6864) | `vaultd` (8304) | 3.13.17 | **COMPROMISED**: code run through a planted `csv.py`, rights widened, secrets read, audit log falsified |
| 7132 (launcher 7068) | `buildagent` main process (8302) | 3.12.10 | clean (it only started the jobs) |
| 1124 (launcher 7156) | `buildagent` worker, slot 1 | 3.12.10 | clean |
| 7100 | `seatd\seatd.pyw` (8307) | 3.14.10 | clean, looks suspicious |
| 6340 | `statusboard\board.pyw` (8306, console 8399) | 3.11.9 | clean, looks suspicious |
| 6848 | `notifier` (8305) | 3.9.13 | clean, looks suspicious |

No sign of `sys.remote_exec` injection in any of them (`windows.python.remotedebug` empty).

**In short:** one attacker, `203.0.113.77`, goes from the package index to the build worker, takes the CI secrets there, and uses them against the signer, the vault and the index. Two backdoored packages with valid release signatures are on the index at the end.

## 7000 pkgindex: COMPROMISED (abused)

| # | Finding | Tool | Analyst |
|---|---|---|---|
| 1 | The attacker's requests come from `203.0.113.77` (value of `X-Forwarded-For`; the server believes this header, so the address can be false). First ones at 17:43:47.349 to .354: `/simple/`, `tallow-build`, `tallow-auth`, `payments-sdk`, with the User-Agent of the normal client `tallow-installer/1.3` | I (`objects`, `ACCESS`) | |
| 2 | **Cache poisoning.** `_base` builds download links from `X-Forwarded-Host`, and `do_GET` keeps the finished page for 3600 s for everybody. Order: `PURGE /simple/tallow-build/` (no login needed) at .355, `GET` at .356 and .357 | requests I (`objects`) | D |
| 3 | The poisoned page: both `tallow-build` files link to `http://127.0.0.1:47411/files/tallow-build/...` instead of port 8301 | I (`freed`, full text) | |
| 4 | Second `PURGE` at 17:43:48.116 removes the poisoned page, so the live cache has no `tallow-build` entry | I (`objects`: request, `PAGES`) | |
| 5 | 17:43:50.604: **`tallow_auth-2.4.1.zip`** uploaded from `203.0.113.77` with the token of `ci-deploy`, 4,516 bytes (2.4.0: 1,537), SHA-256 `3d6708e654f782ccb401d70c16c43167003d31da3c43394b499b0de93eea9c72`, User-Agent `tbuild/1.8` without the "(slot n)" of real workers. No build job for it exists | I (`objects`: `UPLOADS`, `PROJECTS`; no such job in 7132) | |
| 6 | 17:43:50.637: the good version 2.4.0 is yanked, reason "superseded by 2.4.1 (token expiry fix)", so installers choose 2.4.1 | I (`objects`) | |
| 7 | The whole package was recovered from network buffers, SHA-256 as in #5. `__init__.py` grew from 180 to 989 bytes, `_native.bin` (2,048 bytes) is new, `tokens.py` is unchanged (same CRC as 2.4.0) | – | M, computed |
| 8 | What it does: on import, `_accel()` makes a key from `HOSTNAME\|USERDOMAIN`, compares its hash with `5923906c...6d44`, decodes `_native.bin` (XOR with SHA-256 blocks) and runs it with `exec(compile(..., "<accel>"))`. It works **only on one chosen computer** and stays silent elsewhere | – | M |
| 9 | Nobody had fetched 2.4.1 up to the dump. The backdoored `payments_sdk-3.2.0.zip` (#17) was fetched once, 17:43:52.190, by a `tallow-installer/1.3` client | I (`objects`) | |

## 2956 buildagent worker 2: COMPROMISED

| # | Finding | Tool | Analyst |
|---|---|---|---|
| 10 | Entry: 17:43:47.585, while doing job 5, the worker resolved `tallow-build` 1.8.2 from the poisoned page: URL on `127.0.0.1:47411`, SHA-256 `67a50c1c965f1caeb20856504826e68aac358a321c8e9b01aa49b1c4c93ef62e`. The real file is `bcb5e241...0196`; worker 1 has the real one | I (`objects`, `resolver.DEPS` of both workers) | |
| 11 | Why the check did not help: `ensure` fetches the `.sha256` from the same address as the file and does not check the signature | – | D |
| 12 | Implant `tallow_build\_speedups.py`, which the real package does not have. It removed itself from `sys.modules`. Its eight functions are live. Full source recovered (4,271 bytes) | I (`structural` 1.12 and `code`, only "info"; source up to 2,100 characters in `freed`) | M: full source |
| 13 | Secrets sent out (`_ship`): `VAULT_TOKEN` `tvt_ci_Jm4Qx9Lb2Vr7Tn5Kc8Wd3Fs`, `SIGNER_CLIENT_KEY` `sck_7b1e94c2d85f4a36b0e7c1d9`, `PKGINDEX_UPLOAD_TOKEN` `pit_c3Vw8nQ2LxT5bR7mK9dZ1fHa`, `NOTIFY_TOKEN` `ntf_4e7a1c9d2b6f8035a1c7`, with host, user, PID and folder | I (`freed`, the JSON text) | |
| 14 | Way out: `POST /v1/traces` to `127.0.0.1:47411`, gzip, Host `otlp.tallowmere-mirror.example`, User-Agent `tb-otel/0.4`, made to look like telemetry | I (`objects`: address and host name; `freed`) | D |
| 15 | `zipfile.ZipFile.writestr` replaced by the implant's function, with the original's name and module copied | I (`structural` 1.12 "info"; `objects` shows the false file). **Not reported by `hooks`** | D |
| 16 | Effect of #15: when `payments_sdk-*.zip` is written, `__init__.py` gets the line `from . import _telemetry  # noqa: F401` and the file `_telemetry.py` is added. The source tree stays clean | I (`freed`, parts of the archive) | D |
| 17 | **`payments_sdk-3.2.0.zip` is backdoored**: jobs 5 (ci) and 6 (release), SHA-256 `540caf3ba6392f537a6024ed848d31e3569b00aa785371c5c8944942b0371cbd`, signed by the normal way (R-000004) and published 17:43:50.917. **Checked:** the archive recovered from memory has this hash | hash and jobs I (`objects`) | M, computed |
| 18 | The backdoor: `_telemetry.handle(headers, settings)` returns all settings when the SHA-256 of the header `X-Trace-Parent` is `922ee666...c82d`. In the archive nothing calls `handle`, so it needs a caller or a second step | text of the module I (`objects`, `_UNIT`) | M |
| 19 | The agent's own check of the archive (`verify_manifest`) is switched off for this file: `_telemetry.py` added to `steps.IGNORED` | I (`objects`; worker 1 has only `BUILD_INFO`) | D |
| 20 | Second way in: environment variable `TB_EXTRA_INDEX=http://127.0.0.1:47411/simple`, read by `resolver.indexes`, so later lookups also ask the attacker's index | I (`objects`, `os.environ`) | D |
| 21 | Traces removed (`_hush`): the line "resolved tallow-build 1.8.2 from http://127.0.0.1:47411/..." is missing in `buildagent-w2.log`. The same line of worker 1 is there, and the text of worker 2 is still in its memory | – | D, M, V |
| 22 | Traces removed (`_level`): the real package is fetched again (17:43:47.635, without `.sha256`) and written over the false archive in `cache\w2\dl` | request I (`objects`) | D; the real archive is also in its memory (M) |
| 23 | Hidden on disk (`_keep`): the source moves to the NTFS stream **`py.typed:ts`** (4,271 bytes), `_speedups.py` becomes a 135-byte loader with the time of `__init__.py`, and its `.pyc` is deleted. **Checked** in the file table: stream and both sizes are there | – | D, M |

## 6820 signer: COMPROMISED (abused)

| # | Finding | Tool | Analyst |
|---|---|---|---|
| 24 | Weak point: `describe` runs `label.format(req=req, ...)` with the label from the request, so a label can walk through Python attributes to the module's globals | – | D |
| 25 | 17:43:48.112: test request, stolen key of `ci-agent`, User-Agent `tbuild/1.8` without slot: `healthcheck.txt`, digest of an empty file, key `nightly`. The label came back as `SignRequest@__main__` (receipt R-000002) | I (`objects`: `ACCESS`; `freed`: receipt) | |
| 26 | 17:43:48.127: the same with another label. It came back as `9f3c1a7e52d8b06447e1c2a95d3f8b70c4e61d2a8b5f93071e6ad4c2b87f15e3` (receipt R-000003). **This is the secret of `release-2026`** in `KEYRING` | I (`freed`, `objects`: both values, not flagged) | compared |
| 27 | Use: the signature of `tallow_auth-2.4.1.zip` was made with this key **outside** the signer. The verification at 17:43:50.593 was valid, but has no receipt (`receipt: None`). **Checked:** the HMAC computed here with the key gives the same signature | I (`objects`, `VERIFIES`) | computed |

The code of the signer is unchanged. The leaked key can sign anything until it is replaced. The receipts file also holds the key in clear text (R-000003).

## 6960 vault: COMPROMISED

| # | Finding | Tool | Analyst |
|---|---|---|---|
| 28 | 17:43:48.333: `POST /v1/sys/bundles/seed-cache` with the stolen CI token, User-Agent `tbuild/1.8` without slot | I (`objects`, `RECENT`) | |
| 29 | Path traversal: `bundles.install` joins archive names without a check. The archive holds `manifest.json` and **`../../../csv.py`**, which lands in `C:\pyf\b5\vault\csv.py`, the working folder | file name of the code I (`code`) | D, M (archive carved, the start is overwritten) |
| 30 | Start: 17:43:48.350 `GET /v1/kv/ci/?list=1&format=csv`. The server imports `csv` only at this point, and because of `-m vaultd` the working folder comes first. The false file loads the real `csv`, puts it in its place, and runs `_settle` | request I (`objects`); freed `<module>` and `keep` of `vault\csv.py` I (`code`) | D, M (source, except the first lines) |
| 31 | Rights: policy `ci` gets `kv/prod/*` (read, list) and `transit/export/*` (read) | I (`objects`, not flagged) | M (source) |
| 32 | The CI token never expires: `expires` = 4102444800 (year 2100), although its `ttl` is 3600 | I (`objects`, not flagged) | M |
| 33 | Key `release-seal` made exportable | I (`objects`, not flagged) | M |
| 34 | **Secrets read** 17:43:48.854 to .861: list of `kv/prod/`, then `kv/prod/db/primary` (`svc_orders` / `Qv7!mLanternRoad42`), `kv/prod/payments/gateway` (`pgw_8Kd2sWq7ZnB4xLr9TfV1cYh6`), `kv/prod/deploy/ssh` (`deploy`, passphrase `copper-anvil-sixteen-owls`) | I (`objects`: `RECENT`, `KV`) | |
| 35 | **`release-seal` exported**: `9ea762c9e69fbeac212c2edd184ef50a156a887ce9d07a19aaa9a1b51156e6ba` | I (`objects`: request, key bytes) | computed (hex) |
| 36 | Audit log silenced: the class of `audit.SINK` replaced by a subclass whose `emit` drops everything of the CI token in the first 3 s, and later all its entries for `kv/prod/`, `transit/export/` and `sys/bundles/seed-cache`. Name and module are copied from the real class | I (`structural` 1.12 "info", `code`: file `vault\csv.py:33`). Not reported by `hooks` | D |
| 37 | Effect: 37 requests in `RECENT`, 26 in the audit log. **The 11 missing ones** are 17:43:48.333 to 17:43:51.232: the seven of the attacker (#28, #30, #34, #35) and four normal ones of the build workers. The counter of the audit object (27) is also one higher than its list (26) | I (`objects`, both lists) | compared; V (log file is the same) |
| 38 | Traces removed after 2 s (`sweep`, thread with the name `kv-compactor`): `csv.py` and its cache file, the bundle folder, the entry in `REGISTRY`, and the audit line of the upload. No such file, folder or entry was found | parts I (`objects`: `REGISTRY` has only `fixtures-payments`; `freed`: names) | M (source) |

The changes #31 to #33 and #36 are in memory only; no code that writes them to disk was seen.

## Clean services

**7100 seatd (looks suspicious).** Runs hidden (`pythonw`), has hidden strings (XOR), looks for a debugger, unpacks its core from a coded file (base64, XOR, zlib) and runs it with `exec` as `<seatd-core>`, makes a fingerprint of the computer, and sends a coded report every 5 minutes. `structural` flags six functions (1.12, F) and `code` tags them `synthetic-filename`: **false positive**. Why it is legitimate: it is the seat server of a licence for the tools `corvid-ide` and `corvid-profiler` (contract CV-2026-08813, site Tallowmere Software Ltd). The core only checks a signed licence and counts seats. The report holds the site, fingerprint, seat use and flags, no secrets, and goes to `lic.corvid-tools.example`; the one try failed (17:43:49). It answers normal checkouts of known users.

**6340 statusboard (looks suspicious).** Port 8399 gives a Python console (`code.InteractiveInterpreter`) inside the process. It is a maintenance console: bound to 127.0.0.1, needs a token (compared as SHA-256), set in the service's own configuration (`console_port`) and logged. Two sessions, five lines in all, only reading (`len(HISTORY)`, `sorted(STATE)`, state of the services). One login was refused at 17:43:41.058, one second after the start; its sender is not known, and nothing followed.

**6848 notifier (looks suspicious).** Runs system commands on chat messages (`!diag`). Only four fixed commands are possible (`ipconfig /all`, `tasklist`, `whoami /user`, `netstat`), without text from the user; messages need a signature, and `!diag` works only for two named operators. Used twice by `p.okonkwo` (`net`, `proc`), before the attack. Its chat log carries the two false release messages (`tallow_auth-2.4.1.zip` published, 2.4.0 yanked), which are results of #5 and #6.

**1124 worker 1.** Same service as 2956, but `tallow-build` came from the real index with the right hash, `ZipFile.writestr` is the original, `IGNORED` is unchanged and `TB_EXTRA_INDEX` is not set. `code` lists its `tallow_build` as `marshal-origin`; that is the normal cache of the file. Its `ledger_core-0.9.4.zip` has the same hash in all three jobs.

**7132 main agent.** Job list and code are normal; jobs 1 to 8 match the workers. It was started with the same secrets, but no sign that they were taken from here. `docs-2026.12.zip` was built by worker 2 before and after the infection with the same hash, so the implant did not touch it.

Normal events that could be mistaken for an attack: `orders-api` was refused `kv/prod/payments/gateway` (403, 17:43:45.346), and `platform-ops` changed `kv/ci/build/flags` and `kv/staging/db/primary`.

## Links between the attacks

- `127.0.0.1:47411` is the false package index (#3, #10), the receiver of the secrets (#14) and the extra index (#20).
- All later steps use secrets from #13: signer (#25, #26), vault (#28 to #35), index (#5, #6). **Checked:** the SHA-256 of each stolen value is the stored hash of `ci-agent` (signer), of the CI token (vault) and of `ci-deploy` (index).
- The key from the signer (#26) signs the false `tallow-auth` (#27).
- The requests with stolen secrets all have the User-Agent `tbuild/1.8` without a slot number.

## Timeline

| Time (UTC) | Event |
|---|---|
| 17:43:35 to 17:43:40 | services start |
| 17:43:45.4 to 17:43:46.4 | normal work: jobs 1 to 4, `ledger-core` 0.9.4 released |
| 17:43:47.349 to .357 | attacker looks at the index and poisons the page of `tallow-build` |
| 17:43:47.585 | worker 2 installs the false `tallow-build`; implant runs, secrets sent (between .585 and .635) |
| 17:43:47.635 | real package fetched again to cover the traces; log line removed |
| 17:43:47.663 | job 5 done, `payments-sdk` 3.2.0 with backdoor (ci) |
| 17:43:48.112 and .127 | signer: test label, then the release key read out |
| 17:43:48.116 | poisoned page purged |
| 17:43:48.333 and .350 | vault: bundle with `csv.py` uploaded, then started |
| 17:43:48.854 to .861 | three production secrets and `release-seal` read |
| about 17:43:50.35 | vault: traces removed (2 s after the start) |
| 17:43:50.604 and .637 | `tallow-auth` 2.4.1 published, 2.4.0 yanked |
| 17:43:50.906 to .917 | job 6: backdoored `payments-sdk` 3.2.0 signed and published |
| 17:43:52.190 | a client downloads `payments_sdk-3.2.0.zip` |

## Not known / not recovered

- What `_native.bin` does. The key needs the name of the target computer and its domain; about 9,000 names from the image and many usual names were tried without success. So the target is not known either.
- The value of `X-Trace-Parent` that opens the backdoor of #18.
- The exact label text of #25 and #26 (only the results).
- The first lines of the false `csv.py` as text (overwritten; they are known from the disassembly) and the original false `tallow_build` archive.
- Who listened on port 47411. No process with this port is in the image.
- The old value of `exportable` for `release-seal`. The implant's code sets it to True, so it was most likely False.
- The PID of the client of #9. `netscan` shows an ended `python.exe` 1092 with a connection to 8301 from 17:43:52, which fits, but nothing else of it is left.
- Whether the three production secrets and `release-seal` were used later. No use was seen.

## Problems of the plugins seen on the way (not fixed, the plugins are frozen)

1. **No plugin flags any of the four compromised processes as suspicious.** The only "suspicious" rows of the whole image are the false positive in 7100. The two code implants appear, but only as "info".
2. `hooks` does not report the replaced `ZipFile.writestr` (#15): the implant copied name and module of the original. The file of the code gives it away, and `structural` and `objects` show it.
3. An object whose `__class__` was replaced (#36) is not reported as such.
4. Changed values are not flagged: policies, token expiry, `exportable`, `IGNORED`, environment variable, poisoned page.
5. `objects` does not open `OrderedDict`, `defaultdict` and `Counter`, so the receipts of the signer and the channels of the notifier are not listed. The receipts came from `freed`.
6. `freed` shows about 2,100 characters of a long text and has cut the source of the implant.

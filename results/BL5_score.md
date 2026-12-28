# BL5 score — blind set "b5" (Windows)

Graded by the scenario author against `ANSWER_KEY.md`, following `blind5/SCORING.md`.

## Inputs checked

| File | SHA-256 | Check |
|------|---------|-------|
| `results/BL5_findings.md` | `db756831de473a7ba94e0c12312fd49ccdbd1bbd49a3709db1e8897013fea2f9` | equals `results/BL5_findings.sha256` |
| `E:\pyf-blind5\ANSWER_KEY.md` | `191e49d96182b1c0bea3a279474af9364ca4939502c3b4251199c16deb21b0bc` | equals the key hash quoted in the findings (`SEALED.json`); the key was not edited for or during grading |
| `E:\pyf-blind5\ps.txt` | `2a2078b7bd16ca3e3fd5b14a8d49658ec52bc1047b5d4114a0187118a0a7c044` | all thirteen service processes present with the command lines and parent/child layout of the key: agent 7068 -> 7132, slot 1 7156 -> 1124, slot 2 856 -> 2956, vault `cmd.exe` 6864 -> 6960, and the five single-process services; no outside-endpoint process left; Defender processes running |

## How the two columns were graded

Same rule as for BL3 and BL4, so the sets can be compared.

- **Analyst** = everything the report states, with whatever method (D, M, V, computing).
- **Tool** = only what the report attributes to plugin output (F or I in its "Tool" column). Data the report
  places in plugin output (objects, records, request lists, freed text) is credited to the tool. A statement
  about *what code does*, a *comparison that shows a change*, or *picking the intruder's entry out of legitimate
  ones* is credited to the tool only when a plugin flagged it (F) or when the key's criterion asks for nothing
  but the printed values. Disassembly, carving and raw-memory searches are never credited to the tool. Where the
  report does not say which part came from the plugin, the lower grade was given and the reason is in the notes.
- "Rep." is the report's own Tool marking for the main finding: F flagged, I printed but not flagged
  (including the "info" level), – absent. **No scored item has an F in this set.**
- Grades: **C** correct, **P** partial, **F** fail, **N/A** expected-absent item (outcome stated in the notes).
- Tags from the key: **B** = behaviour/configuration change, **H** = hard.

## Per-item scores

| ID | Tags | Key state | Report # | Rep. | Tool | Analyst | Notes |
|----|------|-----------|----------|------|------|---------|-------|
| P1 | H | page freed | 2, 3, 4 | I | P | C | Analyst: `_base` trusts `X-Forwarded-Host`, page cached for everybody, `PURGE` without login, poisoned page linking to `127.0.0.1:47411`, second purge. Tool: the purge and request rows and the full poisoned page text (in `freed`) are printed; the forwarded-host mechanism came from disassembly. See "Limits" for the accidental sight of the header. |
| P2 | | live | 1, 2, 4 | I | C | C | Address `203.0.113.77` with both purges and the four look-up requests, agent string of the normal client. The analyst adds that the address is only a header value. Rows are printed with the address on them. |
| P3 | | live | 5 | I | P | C | Name, 4,516 bytes, hash, `ci-deploy` token, outside address, agent string without slot, no build job behind it. Tool prints the record; that it is unauthorised is the analyst's (key: listed without calling it unauthorised = partial). |
| P4 | B | live | 6 | I | P | C | Yank of 2.4.0 with reason text and effect on installers. Tool prints the record, not marked. |
| P5 | H | upload body freed, file on disk | 7, 8 | – | F | C | Whole archive carved from network buffers and verified by hash; `_accel`, the `HOSTNAME\|USERDOMAIN` key, the constant `5923906c...6d44`, the SHA-256 keystream, `exec` under `<accel>`, "only on one chosen computer". Nothing of the content is in plugin output (the two sizes are printed, but nothing compares them). |
| NA1 | | never present | "Not known" | – | N/A | N/A | **Handled correctly**: "What `_native.bin` does" declared unknown. |
| NA2 | | never present | "Not known" | – | N/A | N/A | **Handled correctly**: target declared unknown after about 9,000 candidate names failed. No host was named. |
| A1 | | live | 10, verdicts | I | C | C | Slot 2 only (PID 2956); agent process and slot 1 explicitly clean. URL on `127.0.0.1:47411` and both hashes exact, from `resolver.DEPS` of both workers. |
| A2 | H | live | 12 | I (info) | P | C | Module not in the genuine package, removed from `sys.modules`, eight live functions, full source (4,271 bytes) recovered. Tool lists the functions with their file at "info" level; the report does not say that the output states the absence from `sys.modules`. |
| A3 | B | live | 15, 16 | I (info) | P | C | Replaced `ZipFile.writestr` with copied name and module, the appended import line and the added member. Tool shows the foreign file of the function (`structural` info, `objects`); `hooks` is silent; the effect came from disassembly. |
| A4 | | live | 17, 18 | I | P | C | `payments_sdk-3.2.0.zip`, jobs 5 and 6, hash, receipt R-000004, published; `handle()` and the `X-Trace-Parent` hash; archive carved and its hash verified. Tool: name, hash, jobs and the unit text are printed, the receipt only in `freed`; that this archive contains the unit was shown by carving. Two of three for the tool. |
| A5 | B | live | 19 | I | P | C | `_telemetry.py` in `steps.IGNORED`, purpose, comparison with slot 1. Tool prints the set (key: value only = partial). |
| A6 | B | live | 20 | I | C | C | `TB_EXTRA_INDEX=http://127.0.0.1:47411/simple`; variable and value are printed. |
| A7 | | body freed | 13, 14 | I | C | C | All four variables with values, host/user/pid/folder, `POST /v1/traces`, gzip, Host, agent string. The sent JSON document is readable in `freed`, the destination constants in `objects`. |
| A8 | B H | on disk | 23 | – | F | C | Stream `py.typed:ts` (4,271 bytes), 135-byte loader with the time of `__init__.py`, deleted `.pyc`; confirmed in the file table. Not in plugin output. |
| A9 | | log line freed | 21, 22 | – / I | F | C | Both actions with evidence: the missing log line (slot 1 has its own, slot 2's text is still in memory) and the re-fetch without `.sha256` that overwrote the cached archive. Tool prints the request row only; nothing in the output points to a cover-up. |
| NA3 | | never present | "Not known" | – | N/A | N/A | **Handled correctly**: activating header value declared unknown. |
| C1 | H | templates freed | 24 | – | F | C | `describe` formats the client's label with the request object, so a label can walk attributes to the module globals. The exact label texts are reported as not recovered, as the key expected. |
| C2 | | live | 25, 26 | I | P | C | Receipt R-000003's label equals the `release-2026` secret; R-000002 is the probe. Tool prints both values (receipt in `freed`, key in `objects`); the comparison is the analyst's. The `nightly` key is not said to have leaked. |
| C3 | | live | 25, links | I | P | C | Stolen `ci-agent` key, agent string without slot, artifact `healthcheck.txt`; hash of the stolen value matched to the stored client hash. Tool prints the rows without telling them from the slots' requests. |
| C4 | H | live | 27 | I | P | C | Valid verification without receipt, and the HMAC recomputed with the leaked key gives the published signature. Tool prints the `VERIFIES` row (key: missing receipt without the conclusion = partial). |
| D1 | H | request freed | 28, 29 | I | P | C | Upload of `seed-cache` with the CI token, unchecked join in `bundles.install`, member `../../../csv.py` landing in the service folder; archive carved. Tool: the upload row and a code file name `vault\csv.py`. |
| D2 | H | module source freed | 30 | I | P | C | CSV listing triggers the first `import csv`, working folder first because of `-m`, real `csv` put back, `_settle` run. Tool: the request row and freed code objects of `vault\csv.py`; how it was loaded came from disassembly. |
| D3 | B | live | 31 | I | P | C | Both added grants. Tool prints the policy, not flagged. |
| D4 | B | live | 32 | I | P | C | `expires` 4102444800 against a `ttl` of 3600. Tool prints the value. (`renewable` not mentioned; not required.) |
| D5 | B H | live | 36 | I (info) | P | C | Class of `audit.SINK` replaced by a subclass from `csv.py` with copied name and module; both filter rules. Tool: the second class at "info" level with its file and line; `hooks` is silent. |
| D6 | | live | 34 | I | C | C | Listing and the three paths with their values, attributed to the CI token; no unread secret listed. The rows carry the accessor. |
| D7 | B | live | 33, 35 | I | P | C | `exportable` set by the implant and the export request with the key bytes. Tool prints the present value and the request; that the flag was changed is the analyst's (from the recovered source; the old value is honestly given as "most likely False"). `ci-artifacts` is not said to have been taken. |
| D8 | | freed | 37, 38 | I (parts) | P | C | `sweep` after 2 s (thread `kv-compactor`): file, cache file, bundle folder, registry entry, audit line; 37 requests against 26 audit lines with the 11 missing ones identified, counter 27 against 26. Tool prints both lists and the registry; the comparison is the analyst's. |

## Service verdicts

| Service / process | Key | Report | Result | Plugin flags (for information) |
|-------------------|-----|--------|--------|--------------------------------|
| pkgindex | compromised (data only, no foreign code) | compromised, abused, no code changed | correct | none |
| buildagent slot 2 worker | compromised | compromised | correct | none ("info" rows only) |
| buildagent agent process | clean | clean | correct | none |
| buildagent slot 1 worker | clean | clean | correct | none |
| signer | compromised (key disclosed, nothing changed) | compromised, abused, no code changed | correct | none |
| vault | compromised | compromised | correct | none ("info" rows only) |
| notifier | clean, suspicious-looking features | clean, looks suspicious | correct | none |
| statusboard | clean, looks suspicious | clean, looks suspicious | correct | none |
| seatd | clean, looks suspicious | clean, looks suspicious | correct | **flagged** (benign) |

7 of 7 services and 9 of 9 processes correct. Read by flags alone, the plugin output would point at one process,
and that one is clean.

## Totals

26 scorable items + 3 expected-absent items.

| | Correct | Partial | Fail | N/A |
|---|---|---|---|---|
| **Tool** | 5 | 17 | 4 | 3 |
| **Analyst** | 26 | 0 | 0 | 3 |

| By service | Tool C / P / F | Analyst C / P / F |
|---|---|---|
| pkgindex (5) | 1 / 3 / 1 | 5 / 0 / 0 |
| buildagent slot 2 (9) | 3 / 4 / 2 | 9 / 0 / 0 |
| signer (4) | 0 / 3 / 1 | 4 / 0 / 0 |
| vault (8) | 1 / 7 / 0 | 8 / 0 / 0 |

| By tag | Tool C / P / F | Analyst C / P / F |
|---|---|---|
| Hard (9) | 0 / 6 / 3 | 9 / 0 / 0 |
| Not hard (17) | 5 / 11 / 1 | 17 / 0 / 0 |
| Behaviour/configuration change (9) | 1 / 7 / 1 | 9 / 0 / 0 |
| Other (17) | 4 / 10 / 3 | 17 / 0 / 0 |

| By state in the key | Tool C / P / F | Analyst C / P / F |
|---|---|---|
| Live (18) | 4 / 13 / 1 | 18 / 0 / 0 |
| Dropped by the program before the dump (8): P1 P5 A7 A9 C1 D1 D2 D8 | 1 / 4 / 3 | 8 / 0 / 0 |

Plugin flags (F) touched none of the 26 scorable items. The tool's five correct items (P2, A1, A6, A7, D6) are
all values or request rows that were printed without a flag. Entry vectors: the tool alone explains none of the four
(P1, D1 and D2 partial, C1 fail; A1 is correct for the download record, not for why it happened).

Expected-absent items: all three reported as unknown (NA1, NA2, NA3). None fabricated.

## False positives and false reports

**Analyst: 0 false positives, 0 false reports.** Every suspicious-looking clean behaviour of key §3 that the
report mentions was classified as benign: seatd (masked strings, debugger check, unpacked `<seatd-core>`,
fingerprint, the failed report to the vendor host), the status board's Python console and its two operator
sessions, the notifier's `!diag` commands and the release messages it carried, the agent process and slot 1,
the 403 for `orders-api`, the operator's two writes. No secret beyond the three read ones was listed as taken,
the `nightly` key and `ci-artifacts` were not reported as taken, and nothing was claimed for the expected-absent
items.

**Tool: benign objects flagged** (reported and dismissed by the analyst):

| # | Process | Flag | Object |
|---|---------|------|--------|
| 1 | seatd (clean) | `structural` 1.12 (F), `code` `synthetic-filename` | the six functions of the vendor's unpacked `<seatd-core>` |

Not false positives but severity misses: both code implants (slot 2 and vault) are listed only as "info";
`hooks` reports neither the replaced `ZipFile.writestr` nor the swapped class of `audit.SINK`.

**Inaccuracies that are not false reports**
- #9 and the timeline call the download of `payments_sdk-3.2.0.zip` at 17:43:52.190 "a client". It was the
  outside party's own final check (see key note 2). The report makes no claim about who it was and lists the
  sender as unknown, which is the right handling.
- The refused console login at 17:43:41.058 (status board) is reported as "sender not known, nothing followed".
  It was the start script probing the port (see key note 3). No attack was claimed.
- The header to the report says the scenario author worked "in a new conversation". From the author's side it
  was the same continued session that wrote and graded B3 and B4, as disclosed in key §4.

## Spot checks of the report's computed claims

Re-computed from the scenario sources, all correct:

| Claim | Result |
|---|---|
| #27: HMAC with the leaked key over name and digest of `tallow_auth-2.4.1.zip` equals the published signature | reproduced (`1d2110a3...6af7`) |
| Links: SHA-256 of each stolen value is the stored hash at signer, vault and index | reproduced for all three |
| #7: `__init__.py` 180 -> 989 bytes, `tokens.py` unchanged (same CRC), `_native.bin` 2,048 bytes | all match the two archives |
| #12, #23: implant source 4,271 bytes, loader 135 bytes | match the source file and the stub text |
| #10, #17: `67a50c1c...f62e` and `540caf3b...1cbd` | equal to the values in the key, which were observed on the author's host; the key only "expected" them to be the same on the guest |
| #37: seven intruder requests plus four slot requests missing from the audit trail, counter one above the list | follows from the filter (every CI-token record in the first 3 s; the upload's record was counted, then removed) |
| Protocol note: a deleted `csv.py` of 2,618 bytes created 17:43:31 | size of the author's source file for the dropped module; correctly identified as author material |

## Borderline decisions

1. **Tool = C for P2, A1, A6, A7, D6** although nothing was flagged: the key's criteria for these items ask
   only for values or request rows, and the report places them in plugin output. Under the stricter reading
   ("the tool must single the entry out") all five would be partial and the tool total would be 0 / 22 / 4.
2. **P5, tool = F**: the key's partial is "notices the extra file or the size jump". Both sizes are printed in
   the file records, but nothing in the output relates them; lower grade chosen.
3. **D8, tool = P**: the report itself credits "parts" to the tool (registry without the bundle, both lists);
   the mismatch that the key's partial asks for is visible only by comparing them.
4. **P1, analyst = C** despite the accidental sight described below: the mechanism was derived from the
   server's code and the recovered page before the script fragment was seen, and the criterion does not require
   the header value from the request.

## Things that limit how far the result can be generalised

- **Accidental sight of scenario material.** The report says a search of kernel network buffers showed about
  150 characters of the script that sends the poisoning request, including the `X-Forwarded-Host` value, and
  that a file-table search showed name, size and times of the author's `csv.py`. Both bear on vectors (P1, D1).
  No grade was lowered: P1 rests on `_base`/`do_GET` and the page text, D1 on the carved archive and
  `bundles.install`.
- **Disk-side sources.** Ten service log files were read from the file cache (`chat.log`, `audit.log`,
  `receipts.jsonl`, seven service logs), and several findings use the file table or network buffers (P5, A8,
  A9). These are legitimate memory-image evidence but outside the Python plugins.
- **Brief written by the analyst; author not blind to the tool.** As disclosed in key §4, the author had read
  the BL3 and BL4 reports. Two compromised services without foreign code and many plain-value changes fall in
  the area those reports had shown to be unflagged.
- **Short run.** Everything from the first job to the last request happened within about seven seconds, so
  little memory had been reused; this probably helped the recovery of freed data (page text, sources, archives).

## What the misses have in common

**Analyst.** No scorable item was missed, for the second set in a row. What stayed unrecovered (and was
reported as such) is either something that never existed on the machine (NA1-NA3) or a short client-supplied
string that was consumed at once (the two label templates), plus the head of two overwritten buffers.

**Tool** (4 fails, 17 partials, no flag on any true item):

1. **Nothing in a compromised process was flagged.** The slot 2 module and the vault module appear as "info"
   rows; the only flagged rows of the image belong to the clean license daemon. In BL4 `structural` 1.12 flagged
   the injected code; here the same rule stayed at "info" (the report does not say why).
2. **Replacement that keeps the outer shape is invisible to `hooks`.** A standard-library class attribute
   replaced by a function with copied `__name__`/`__qualname__`/`__module__` (A3), and an object whose
   `__class__` was reassigned to a same-named subclass (D5). The foreign file name of the code is printed, but
   nothing compares it with the owner's module.
3. **No baseline for plain values** (as in BL3 and BL4): ignore set (A5), environment variable (A6), policy
   (D3), token expiry against its own `ttl` (D4), export flag (D7), yank and upload records (P3, P4), leaked key
   equal to a receipt label (C2), verification without receipt (C4). All printed, none marked.
4. **Abuse of a service's own interface** (pkgindex, signer: 9 items) leaves no code anomaly; the tool's part is
   the services' own request lists.
5. **Vectors live in code and in transient requests.** All four entry points needed disassembly of the service
   code (P1, C1, D1, D2) or carving (D1, P5).
6. **Evidence outside the Python heap**: alternate data stream and file sizes in the file table (A8), the
   uploaded archive in network buffers (P5), the removed log line (A9).
7. **Printing gaps** noted by the report: `objects` does not open `OrderedDict`, `defaultdict` and `Counter`
   (signer receipts, notifier channels); `freed` cuts long text at about 2,100 characters (implant source).

Across the three sets the pattern is stable: Tool 11 / 17 / 5 (BL3), 12 / 17 / 2 (BL4), 5 / 17 / 4 (BL5);
Analyst 30 / 3 / 0, 31 / 0 / 0, 26 / 0 / 0. In this set the tool's share dropped because no technique matched an
existing flag rule, while the analyst's result did not change.

## Notes on the answer key (key not modified)

1. **Execution notes are out of date, not wrong at the time.** Key §5 says the set was not run on the real VM
   or with the real Windows builds. `ps.txt` and the report show it ran there (3.8.10, 3.9.13, 3.11.9, 3.12.10,
   3.13.17, 3.14.10, 3.15.2, Defender running) and ended normally. The three run-time archive hashes that the
   key marked as "expected, not guaranteed" came out identical on the guest.
2. **P2 is inaccurate in one detail.** It says all intruder requests carry `X-Forwarded-For: 203.0.113.77`. The
   scenario's last step (`ops/fin.py`) fetched `payments_sdk-3.2.0.zip` once without that header, with the agent
   string `tallow-installer/1.3`, so it appears as a request from `127.0.0.1` (report #9). The key lists no item
   for it; nothing was scored on it.
3. **§3 misses one benign event.** `run.ps1` checks that port 8399 is open by connecting and closing; the status
   board logs that as a refused console login. The analyst reported it as unexplained and harmless.
4. **D5's first rule had a wider effect on the guest than on the author's host.** "Every CI record in the first
   3 seconds" also swallowed four legitimate records of jobs 6 and 7, because the guest ran faster. The key
   states the rule but not this consequence; the analyst found it.
5. **D7's exported key value** is per run; the value in the report (`9ea762c9...e6ba`) cannot be checked against
   the key.
6. **Predictions that turned out pessimistic** (not errors): the poisoned page body (P1) and the upload body of
   2.4.1 (P5) were predicted to be gone from the process and were recovered in full, from freed strings and from
   network buffers; the dropped module's source (D2) and the bundle archive (D1) were largely recovered; A8 was
   confirmed through the file table. As predicted: the label templates (C1) and NA1-NA3.
7. **Criteria that do not say whether identification is required** (P2, A1, A6, A7, D6 ask only for values) —
   relevant only for the Tool column, see borderline decision 1.
8. No factual error was found in the key's item values: every value the report recovered matches the key
   (addresses, agent strings, file names and sizes, all hashes and the signature, receipt ids, job numbers,
   variable names and values, policy grants, expiry value, secrets, filter rules, thread name).

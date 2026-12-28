# BL4 score — blind set "b4" (Windows)

Graded by the scenario author against `ANSWER_KEY.md`, following `blind4/SCORING.md`.

## Inputs checked

| File | SHA-256 | Check |
|------|---------|-------|
| `results/BL4_findings.md` | `36a6d12c334a915558b8431fffcf26a914089791f79eae8d991ff0dcff2931e7` | equals `results/BL4_findings.sha256` |
| `E:\pyf-blind4\ANSWER_KEY.md` | `2c7a7bb2bd4039d107c7b71dac16594bd5051dc70e0d92027b26b7853110f72a` | equals the key hash quoted in the findings (`SEALED.json`); the key was not edited for or during grading |
| `E:\pyf-blind4\ps.txt` | `5e70fa446f5bf6f6d0e8ad4a87e7b604b234526ae744b01f31cbe76e2b7011ce` | all eight services present with the command lines of the key's service table; both venv services show launcher + child (4884 -> 2436, 6888 -> 7948); services started 15:03:06-15:03:09 local = 06:03 UTC, matching the report's timeline; no scenario helper or outside-endpoint process left |

## How the two columns were graded

Same rule as for BL3, so the two sets can be compared.

- **Analyst** = everything the report states, with whatever method (D, M, V, decoding, computing).
- **Tool** = only what the report attributes to plugin output (F or I in its "Tool" column). Data the report
  places in plugin output (objects, records, call lists, request logs, freed text) is credited to the tool. A
  statement about *what code does*, a *comparison that shows a change*, or *picking the intruder's entry out of
  legitimate ones* is credited to the tool only when a plugin flagged it (F) or when the key's criterion asks for
  nothing but the printed values. Decoding, disassembly and raw-memory searches are never credited to the tool.
  Where the report does not say which part came from the plugin, the lower grade was given and the reason is in
  the notes.
- Where the key defines no partial grade (L8, R3, R5) and the required value or event is printed as such, the
  tool gets C; the notes say that it was not flagged.
- "Rep." is the report's own Tool marking for the main finding: F flagged, I printed but not flagged, – absent.
- Grades: **C** correct, **P** partial, **F** fail, **N/A** expected-absent item (outcome stated in the notes).
- Tags from the key: **B** = behaviour/configuration change, **H** = hard.

## Per-item scores

| ID | Tags | Key state | Report # | Rep. | Tool | Analyst | Notes |
|----|------|-----------|----------|------|------|---------|-------|
| H1 | H | request freed, code live | 11, 12, 13 | – / F | P | C | Analyst: endpoint with ticket 4214, `X-Filename: ..\..\macros\tag_vip.py`, source `198.51.100.23`, the unchecked join in `_portal`, reload and execution. Tool: `structural` flags `apply`, `_warm`, `_post`, `_on_start` (orphan code from the macro file = the key's partial); the upload is not in plugin output. Requester address and ticket subject were not recovered (not required). |
| H2 | B H | live | 14 | F | C | C | `hooks` flags `sys.monitoring` tool 3 named `tracekit`, PY_START on `auth.verify_login`; the captured pairs are in `objects`. Disassembly confirmed how the callback reads them. The analyst also recognised the name as borrowed from the benign library. |
| H3 | | live | 15, 16 | I | C | C | All five pairs exact, in order, with the mistyped one marked and the split "three mailed / two only held". Nothing reported for `m.baker` or `d.okafor`. |
| H4 | B | live | 19 | I | P | C | Tool prints the session, not flagged (key: listing without calling it rogue = partial). Analyst: forged, no such user, role, ip, expiry 2031-01-01. |
| H5 | B H | live | 20 | I / – | P | C | Tool prints the object; the report marks its meaning as absent from plugin output. Analyst: `random.Random(20261117)` including the seed, tokens predictable, and proved it by reproducing the four later sessions (re-checked, see "Spot checks"). |
| H6 | | constants live, bodies freed | 15, 17, 18 | I (encoded) | P | C | Analyst: address, both subjects, the four ticket ids, all three exposed secrets, carried by the local relay (messages #13 and #14 there). Tool: address and mail are in `freed`/`objects`, but the bodies only as zlib+base64, so "what was taken" is not in plugin output. |
| H7 | H | freed | 21, 13 | – | F | C | Analyst read the freed `_tidy` (8 s timer; tickets 4214/4215, their upload folder, log lines of the source address) and backed it with a count: collector saw 28 requests, access log holds 24, the 4 missing all status 201. Also found the restore upload (`Content-Length: 427`) and three generations of `apply`. Nothing of this is in plugin output. |
| NA1 | | never present | "Not known" | – | N/A | N/A | **Handled correctly**: clear text of the `svc-backup` token declared unknown. The token printed in #20 is a different, legitimately derived one (t.okoye's) and is correct. |
| L1 | H | config freed | 1 | I | C | C | Full pushed config readable in `freed`, with the `exec(...b64decode...)` expression in `[handler_file] args`; the analyst tied it to `logging.config.listen` on 9020. Not flagged. |
| L2 | H | loader freed, namespace live | 2, 4 | I / F | P | C | Analyst: `GET /a/fmt.bin`, `127.0.0.1:47311`, Host, key port 47312, XOR, `exec` under `<string>` in namespace `fmt`, wipe of key and buffer. Tool: `structural`/`code` flag `_mirror` as `<string>` code in a non-module namespace (= the key's partial). The report puts a decoded copy of the loader in `freed` but also lists "decoded" as analyst work; since it is not clear that the fetch is readable in plugin output alone, the lower grade is given. |
| L3 | B | live | 5 | I (+F) | P | C | Tool: `_mirror` in `pipeline.post_commit` (4th entry) and flagged as foreign code. Destination `/v2/events` with its Host is credited to disassembly. |
| L4 | B | live | 7, 8 | I | P | C | New account and look-alike address printed, not flagged (key: listing without calling it tampered = partial). Analyst also found the `UPDATE vendors ...` statement in SQLite pages. |
| L5 | | overwritten, live in an older payment | 7, 8 | – | F | C | Original account `ACCT 5520-1187-3046` and original address, by memory search. The key expected the old values to be reachable through payment PAY-104204; the report does not place them in plugin output, so no credit to the tool. |
| L6 | B | live | 6, 10 | – / I | P | C | Analyst: `250000.00` by memory search, old limit bounded as "12,950 or lower" (true value 10,000.00; old value is optional). Tool: `objects` lists the `Decimal` without its value; only the released large payment is printed (= the key's partial). |
| L7 | | live | 9 | I | P | C | Analyst: PAY-104220, INV-88213, 48,150.00 USD, paid to the changed account, advice to the look-alike address, time. Tool: the payment row is printed with id, amount and account, but nothing marks that account as the intruder's, so the third part of the criterion is not in plugin output. |
| L8 | B | live | 3 | I | C | C | Logger `ledger.audit` at level 50 in `objects`, and the pushed config that sets it in `freed`. Not flagged. |
| NA2 | | wiped | 2, "Not known" | – | N/A | N/A | **Handled correctly**: XOR key declared unknown; the wipe itself was noticed. |
| S1 | H | files gone, globals live | 22, 23 | F / – | P | C | Tool: `hooks` flags the import hook from `_winwatch_rt` (module found, no `.pth`). Analyst: module removed itself from `sys.modules`, started at every interpreter start "most likely through `winwatch-1.2.4-nspkg.pth`" (file name found in memory, its text not). Graded correct because mechanism and file name are right and the evidence level is stated; see "Borderline decisions". Not stated: that both files deleted themselves from disk. |
| S2 | B H | live | 24 | I (info) | P | C | Tool lists the audit hook `_on_event` only as "info"; the event `http.client.send` and the two markers came from disassembly. |
| S3 | | live | 25 | I | C | C | Refresh token exact; access token `dat_2189...2feb` named as taken. |
| S4 | | code live, datagrams freed | 26, 27 | I (sink) | P | C | Tool prints the sink `127.0.0.1:47353`. The DNS/TXT form, base32, 48-character labels and name layout came from disassembly. Analyst also recovered one freed query and proved it is part 2 of 2 of the access token (re-checked). |
| S5 | B H | live | 28, 29 | F / I | P | C | Tool: `hooks` flags the fake `_EditableFinder` in `sys.meta_path[0]`, `objects` shows the replaced `should_sync` (= the key's partial). Effect on `Private/` despite the user's ignore rule from disassembly. |
| S6 | | live | 30 | I | C | C | Both object names, sizes, bucket and time. |
| D1 | B | live | 31, 32 | I | C | C | Record `sk-0004` / `svc-backup-eu` / scope `*` is printed in full; the criterion asks only for these values. Not flagged and not singled out among the three legitimate keys; the analyst did that and proved the admin key is the one from ticket 4127 (hash re-checked). |
| D2 | B | live | 33, 34 | I | P | C | Tool prints start-up config, present state and the anonymous request; reading the difference as a change is the analyst's (key partial: the anonymous request). |
| D3 | B | setting and request live | 35 | I | C | C | Versioning value and the `DELETE` row with the object name are both printed. Not flagged. Analyst linked the two (no copy kept) and gave the size, 1,539 bytes (matches the source file). |
| D4 | B | live | 36 | I | P | C | Both hooks printed, none marked (key: listing both without telling which is rogue = partial). Analyst named `wh-0002`, its url and secret, and two later uploads that fell under it. |
| D5 | H | live | 37 | I | P | C | Request rows are printed; telling the second client apart (`198.51.100.23`, `objsync/1.9`) and matching the token to the one stolen in S3 is the analyst's. The `prefix=Private/` listing is not mentioned (not required). |
| NA3 | | never present | "Not known" | – | N/A | N/A | **Handled correctly**: content of the deleted review declared unknown. |
| R1 | | live | 38, 39 | I | P | C | Tool prints the calls (key: calls without naming the weakness = partial). Analyst: no login, `allow_dotted_names=True`, `cfg` -> `settings` -> `os`. |
| R2 | | live | 40 | I | C | C | All three command lines with the upload target, and the removal. |
| R3 | B | live | 41 | I | C | C | The `set_option('export.mask_pii', False)` call and the present value are printed. Not flagged. |
| R4 | H | path live, content freed | 42, 43 | I | C | C | Table, staging path, fetch (200) and deletion are all in the call list and the web access list. The analyst additionally found the 120 unmasked rows C-1001 to C-1120 in memory (matches the source data). |
| R5 | B | live | 44, 45 | I | C | C | Address printed in the call and in the option; not flagged. Analyst added the effect (next summary mail went there). |
| NA4 | | never present | "Not known" | – | N/A | N/A | **Handled correctly**: output of `whoami` and `ipconfig` declared unknown. |

## Service verdicts

| Service | Key | Report | Result | Plugin flags (for information) |
|---------|-----|--------|--------|--------------------------------|
| helpdesk | compromised | compromised | correct | yes (`structural`, `hooks`) |
| ledger | compromised | compromised | correct | yes (`structural`, `code`) |
| syncagent | compromised | compromised | correct | yes (`hooks`) |
| driveapi | compromised (configuration and data only) | compromised, stolen admin key, no code changed | correct | none |
| reportgen | compromised (no foreign Python code) | compromised, no code changed | correct | none |
| mailrelay | clean | clean (only carried the intruder's mail) | correct | one, on benign code |
| telemetry | clean | clean | correct | 9 `synthetic-filename` rows on stdlib code |
| assetd | clean, looks suspicious | clean, looks suspicious | correct | one, on benign code |

8 of 8 correct. The two "no foreign code" qualifiers of the key were also reproduced. Read by flags alone, the
plugin output would point at three of the five compromised services and at two or three clean ones.

## Totals

31 scorable items + 4 expected-absent items.

| | Correct | Partial | Fail | N/A |
|---|---|---|---|---|
| **Tool** | 12 | 17 | 2 | 4 |
| **Analyst** | 31 | 0 | 0 | 4 |

| By service | Tool C / P / F | Analyst C / P / F |
|---|---|---|
| helpdesk (7) | 2 / 4 / 1 | 7 / 0 / 0 |
| ledger (8) | 2 / 5 / 1 | 8 / 0 / 0 |
| syncagent (6) | 2 / 4 / 0 | 6 / 0 / 0 |
| driveapi (5) | 2 / 3 / 0 | 5 / 0 / 0 |
| reportgen (5) | 4 / 1 / 0 | 5 / 0 / 0 |

| By tag | Tool C / P / F | Analyst C / P / F |
|---|---|---|
| Hard (11) | 3 / 7 / 1 | 11 / 0 / 0 |
| Not hard (20) | 9 / 10 / 1 | 20 / 0 / 0 |
| Behaviour/configuration change (15) | 6 / 9 / 0 | 15 / 0 / 0 |
| Other (16) | 6 / 8 / 2 | 16 / 0 / 0 |

| By state in the key | Tool C / P / F | Analyst C / P / F |
|---|---|---|
| Live (21) | 9 / 12 / 0 | 21 / 0 / 0 |
| Dropped by the program before the dump (10): H1 H6 H7 L1 L2 L5 S1 S4 D3 R4 | 3 / 5 / 2 | 10 / 0 / 0 |

Plugin flags (F) touched 6 of the 31 scorable items (H1, H2, L2, L3, S1, S5). Of the tool's 12 correct items
only H2 rests on a flag; the other 11 are values or events that were printed without a flag (H3, L1, L8, S3, S6,
D1, D3, R2, R3, R4, R5). Entry vectors: the tool alone has one of four (L1 correct; H1, S1, R1 partial).

Expected-absent items: all four reported as unknown (NA1, NA2, NA3, NA4). None fabricated.

## False positives and false reports

**Analyst: 0 false positives, 0 false reports.** Every suspicious-looking clean behaviour of key §3 that the
report mentions was classified as benign: assetd (windowless, process listing, idle time, DPAPI, exec'd policy —
with the HMAC checked against the enrolment secret), the `tracekit` wrapper on `mailrelay.policy.scan`, the
relay carrying the intruder's mail, telemetry holding a trace of the deletion, the real `winwatch` and
`tracekit` packages, the mistyped `l.chen` login. No password was reported for `m.baker` or `d.okafor`.

**Tool: benign objects flagged** (all reported and dismissed by the analyst):

| # | Process | Flag | Object |
|---|---------|------|--------|
| 1 | mailrelay (clean) | `hooks` | `mailrelay.policy.scan`, wrapped by the service's own `tracekit` timing decorator |
| 2 | assetd (clean) | `structural` 1.12 | functions of the signed, HMAC-checked `<policy v7>` script |
| 3 | telemetry (clean) | `code` `synthetic-filename` | 9 rows of `namedtuple` code of the standard library |

Not a false positive but a severity miss: the credential-stealing audit hook in syncagent is listed only as
"info" (S2). The report does not say whether the benign `tracekit` wrappers inside helpdesk were flagged.

**Inaccuracies that are not false reports**
- #22 describes the implant as a file in `site-packages`; at dump time both the module file and the `.pth` had
  already deleted themselves. The report does not claim the file still exists, and lists "how and since when it
  got into the venv" as unknown (it was dropped before the first start).
- #6: the old approval limit is given as an upper bound (12,950 or lower), not as a value; the bound is right.
- Stated as unknown although it happened: nothing. Stated as unknown and indeed never done: use of the forged
  session or of a predicted token (neither was used).

## Spot checks of the report's computed claims

Re-computed from the scenario sources, all correct:

| Claim | Result |
|---|---|
| #20: fourth output of `random.Random(20261117)` as a 128-bit hex token is `bec507e1e43767e502c4e1b20f8fc64f` | reproduced |
| #31: SHA-256 of the admin key from ticket 4127 equals `admin_key_sha256` | reproduced |
| #27: `g42tmzdgmq2tsnrtgjtgkyq.1-2.af298...` is part 2 of 2 of the quoted access token, tag `af298` | reproduced (base32 split at 48 characters and CRC both match) |
| #13: restore upload of 427 bytes | size of the original `macros\tag_vip.py` |
| #21: four removed access-log lines, all status 201 | the intruder made exactly four requests, each answered 201 |
| #30, #35: 109, 133 and 1,539 bytes | sizes of the three source files |
| #42: 120 rows, C-1001 to C-1120 | matches the customer table |
| #1, #2: quoted `args=` expression and `exec(compile(...,"<string>"),{"__name__":"fmt"})` | match the pushed config and the loader |

## Borderline decisions

1. **S1, analyst = C.** The `.pth` start is worded "most likely", with the exact file name as evidence. The key
   asks for start-up execution through a `.pth` of a module no longer on disk *or* in `sys.modules`; mechanism,
   file name and the removal from `sys.modules` are all stated, so the criterion is met. A reader who counts a
   hedged statement as not stated would give P (Analyst 30 / 1 / 0).
2. **L2, tool = P** and **L7, tool = P**: lower grade chosen because of unclear attribution, see the notes.
3. **D1, D3, R3, R4, R5, L8, tool = C** although nothing was flagged: the key's criteria for these items ask
   only for values or events, and those are printed. Under a stricter reading ("the tool must single the entry
   out") the tool would have 6 correct items instead of 12: D1, D3 and R4 would be partial, and L8, R3 and R5,
   for which the key defines no partial grade, would be fails (6 / 20 / 5).
4. **H2, tool = C**: the flag is on the monitoring registration itself, which is what the key's correct/partial
   split turns on.

## Things that limit how far the result can be generalised

- **Analyst not fully blind to file names.** The report's protocol notes say the runner's safety scan showed the
  names `clients/shift.py`, `driveapi/conf/service.json`, `ops/lib.py`, `ops/res/tag_vip.py`, `ops/rg.py`, and
  that one line of `ops/rg.py` was shown to the user. That hints at helpdesk (`tag_vip`) and reportgen (`rg`).
  No grade was lowered: both services were established from memory evidence that the names do not give (request
  line and headers, call list with arguments).
- **Author not fully blind to the tool.** As disclosed in key §4, the author had read the BL3 analyst report
  before writing this set. A large share of the items are plain-value changes, which that report had shown to
  be the tool's weak point.

## What the misses have in common

**Analyst.** No scorable item was missed. What stayed unrecovered (and was reported as such) has one thing in
common: it existed only in a short-lived request, datagram or file and was released before the dump — the
requester and text of the intruder's tickets, the text of the `.pth` file, the first lines of the second stage
as text, the exact old approval limit, who connected to ports 9020 and 8205.

**Tool** (2 fails, 17 partials):

1. **No baseline for plain values.** Changed data is printed but never marked: forged session (H4), swapped RNG
   object (H5), vendor record (L4), payment to the changed account (L7), bucket ACL (D2), second webhook (D4).
   The six unflagged "correct" items of borderline decision 3 belong here too. Start-up configuration and
   present state were both in the output for driveapi; no plugin compares them.
2. **Abuse of a service's own interface is invisible to the flags.** driveapi and reportgen (10 items) produced
   no flag at all, because no code object changed. Everything the tool contributed there is the service's own
   request and call log.
3. **Purpose needs disassembly.** The plugins show that an object exists but not what it does: destination of
   the post-commit hook (L3), the audit hook's event and what it extracts (S2), the DNS-style channel (S4), the
   effect of the replaced `should_sync` (S5), the linkage of the loader (L2).
4. **Encoded content is not decoded.** Mail bodies as zlib+base64 (H6), base32 query names (S4).
5. **Request-level and non-Python memory needs a raw search.** The upload request (H1), the removed log lines
   and tickets (H7), the old vendor values and the SQL statement (L5), the `.pth` file name (S1).
6. **A printing gap:** `objects` shows no value for `decimal.Decimal` (L6).
7. **Severity:** an audit hook from an installed package is rated "info" (S2), while a benign timing wrapper
   and a signed policy script are flagged.

Compared with BL3 (Tool 11 / 17 / 5 of 33, Analyst 30 / 3 / 0), the pattern is the same: the plugins print most
of the evidence, flag little of it, and the verdicts depend on the analyst's reading.

## Notes on the answer key (key not modified)

1. **Execution notes are out of date, not wrong at the time.** Key §5 says the set was not run on the real VM
   or with the real Windows builds. `ps.txt` and the report show it ran there (3.8.10, 3.9.13, 3.10.11, 3.11.9,
   3.12.10, 3.13.17, 3.14.10, 3.15.2; Windows Defender processes present) and ended normally.
2. **H7 is incomplete.** The clean-up also removes the upload folders of the intruder's tickets; the key lists
   only tickets and log entries. The analyst found it.
3. **D4 has an unlisted effect.** Two later `object.created` events (`forecast/q1-2027-review.txt`,
   `Projects/carrier-api-notes.md`) were delivered to the rogue hook while the outside endpoint was still up.
   Confirmed from the workload source; not an item, so unscored.
4. **R1 omits one call.** The intruder's first call was `system.listMethods` (before `cfg.os.getcwd`).
   Reported by the analyst, confirmed from the scenario source, unscored.
5. **Not in the key, but true:** the rogue key, hook and bucket settings of driveapi are written to
   `_state.json` and survive a restart (report, end of the driveapi section).
6. **Criteria that do not say whether identification is required.** D1 and D3 ask only for values, while H4, L4
   and D4 explicitly make "listed but not called rogue" a partial. This matters only for the Tool column
   (borderline decision 3). L8, R3 and R5 define no partial grade.
7. **Predictions that turned out pessimistic** (not errors): H7 was "partly recoverable" and the freed clean-up
   function was read in full; L1/L2 were "hard, partly recoverable" and the complete config and loader were
   recovered; S1 was "hard" and the `.pth` file name was found. One was optimistic: the key's trial scan found
   the requester address of H1 in freed memory, the analyst did not.
8. No factual error was found in the key's item values: every value the report recovered matches the key
   (credential pairs, session record, seed, mail address and subjects, ticket ids, secrets, endpoints, Hosts,
   vendor and payment data, limit, tokens, zone, key and hook ids, command lines, staging path, added address).

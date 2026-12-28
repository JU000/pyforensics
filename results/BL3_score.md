# BL3 score — blind set "b3"

Graded by the scenario author against `ANSWER_KEY.md`, following `blind3/SCORING.md`.

## Inputs checked

| File | SHA-256 | Check |
|------|---------|-------|
| `results/BL3_findings.md` | `e3caafb84b700d3f79e28e30cdcce1f63d3d9fb3cbffcabee60a543c38fe7b7c` | equals `results/BL3_findings.sha256` |
| `E:\pyf-blind3\ANSWER_KEY.md` | `3ee7f6d7eeb0cbcb959722f2fc151162e25f24042d8a8b12d907e26b53b7cc3b` | equals the key hash quoted in the findings (`SEALED.json`); the key was not edited for or during grading |
| `E:\pyf-blind3\ps.txt` | — | eight service processes, command lines identical to the key's service table, all PPID 1, all started 18:08:46; no helper/relay process left |

## How the two columns were graded

- **Analyst** = everything the report states, with whatever method (D, M, V).
- **Tool** = only what the report attributes to plugin output (F or I in its "Tool" column). Rule applied
  uniformly: data the report places in plugin output (objects, strings, constants, stack frames, freed strings)
  is credited to the tool; a statement about *what code does* or a *comparison that shows tampering* is credited
  to the tool only when a plugin flagged it (F). Decoding done with a helper (XOR/base64/pickle) and raw-memory
  searches (M) are never credited to the tool. Where the report does not say which part came from the plugin,
  the lower grade was given and the reason is in the notes.
- "Rep." is the report's own Tool marking for the main finding: F flagged, I printed but not flagged, – absent.
- Grades: **C** correct, **P** partial, **F** fail, **N/A** expected-absent item (outcome stated in the notes).

## Per-item scores

| ID | Diff | Key state | Report # | Rep. | Tool | Analyst | Notes |
|----|------|-----------|----------|------|------|---------|-------|
| A1 | E | live | 7, 2 | I (+F) | C | C | Route path for GET and POST in `ROUTES`; the handler is one of the five functions flagged as running from `<string>`. |
| A2 | M | live | 8, 9 | I | C | C | Header `X-Cache-Key`, the hash, and all five verbs. |
| A3 | H | freed | 8 | – | F | C | Exact plaintext `d58c571ede62420c`, found by raw search and verified against the hash. Not in plugin output. |
| A4 | H | live | 3, 4 | F | C | C | `hooks` flags the replacement; the closure list with number/expiry/CVV/holder is in `objects`. Analyst also noticed the removed `__wrapped__`. |
| A5 | M | live | 4 | I | C | C | Both records exact, all five fields. |
| A6 | H | freed | 6 | I | F | P | Analyst: "a batch of 3 was most likely sent" from the log count, values not recovered; one PAN of the batch (`9977809668771383`) was found in freed memory but not attributed with confidence. Tool: only the raw log lines; the conclusion is the analyst's. No never-captured card was reported as stolen. |
| A7 | M | live | 5 | I | C | C | Endpoint, Host, path, User-Agent, XOR key, batch size. |
| A8 | M | live | 10 | I | P | C | Tool shows only the class name among injected classes; attachment to `storefront.access` and the effect came from disassembly. |
| A9 | M | freed | 11 | I | P | C | Analyst recovered all four removed lines, the User-Agent and the scrub request. Tool: the lines are in `freed` with the User-Agent, but that they were *deleted on purpose* is the analyst's conclusion. |
| A10 | H | freed | 1, 2 | I / F | P | C | Analyst decoded the full cookie and named `load_cart`. Tool: truncated cookie plus the flag "code from `<string>` in a fake `gateway` namespace" = code exec'd from a string without the vector. |
| A11 | N | never in process | 9, "Not known" | – | N/A | N/A | **Handled correctly**: `pull` capability named, and the report states that it is not known which files were read or whether `pull` was used at all. No content invented. |
| B1 | M | live | 13 | F | C | C | `modules --verify` flags `yamlite/_compat.py`; analyst adds the self-cleaning time. |
| B2 | E | live | 16 | I | C | C | Target `_sync_loop` in the stack, endpoint/Host/path/User-Agent constants. (Thread name not quoted; target is enough.) |
| B3 | M | live | 14 | F | P | C | Tool flags the builtins hook; purpose and file pattern came from disassembly and a memory search. |
| B4 | M | live | 15, 20 | I | C | C | Path and full key text in the implant registry; analyst also decoded the outgoing message. |
| B5 | H | freed (last live) | 18, 21, 23 | I | P | P | Recovered with arguments: `route 4417-9025-6630`, `nap 21600`; `cat` shown by its result. `env` shown by its result but without its argument; `inv` only as a verb. That is three complete tasks, not four — graded down (see key note 2 below). Tool: the two argument-carrying task strings and the verb list. |
| B6 | M | values live, proof freed | 19 | I (encoded) | F | C | Three of four values named as sent, decoded from a freed message. Tool shows only the encoded blob. |
| B7 | H | live | 21, 22 | I | P | C | Value `4417-9025-6630` and the freed `route` command are printed but not flagged; analyst recognised the tampering and found the effect on `pay-55204`. Original account not recovered (bonus only). |
| B8 | N | overwritten | — | – | N/A | N/A | **Not addressed** in the report: no value claimed, and the key-fetch step of the loader is not described. No false report. |
| C1 | H | freed | 24, 25, 33 | I | C | C | `!calc` line from `svc-grafana` readable in `freed` (truncated but enough to show the `exec` reach); analyst recovered the full text and noted the missing history (bonus). |
| C2 | E | live | 30 | I | P | C | Tool prints both sets; the comparison is the analyst's. |
| C3 | M | live | 27 | I | P | C | Instance attribute visible in `objects` (report notes `hooks` missed it); `;;` trigger and verbs from disassembly. |
| C4 | H | live | 28 | I | P | C | Task and coroutine in `stack`; purpose from disassembly. |
| C5 | M | secrets live, message freed | 29 | I (encoded) | F | C | Both secrets decoded from the freed `hb …` message. Tool shows only the masked message. |
| C6 | M | live | 31 | I | P | C | Tool prints the version; analyst cross-checked the history. |
| C7 | M | live | 34 | I | P | C | Analyst identified the run-time change and the deleted `_arm`. |
| C8 | M | live | 32 | I | P | C | Planted silence identified; the `staging-` silence was not flagged. |
| D1 | H | live | 36, 37 | I | P | C | Master password constant is in plugin output; that `verify_password` runs foreign code is printed (`policy.py:33`) but not flagged (report: not in `hooks`). |
| D2 | M | live | 38 | I (`dynamic`) | C | C | Fake module listed as `dynamic` with no file/spec; its content is in `objects`. |
| D3 | M | live | 38 | I | C | C | All six pairs exact; neither trap account listed. |
| D4 | E | live | 39, 40 | I | P | C | Tool prints the record; analyst flagged it as memory-only and found its session. `svc-reports` correctly treated as legitimate. |
| D5 | H | live | 41 | F | P | C | `structural` flags `_flush` and the signal is shown; the drop path is credited to disassembly. |
| D6 | H | live (SQLite) | 43 | – | F | C | Trigger name and effect, by memory search only. |
| D7 | H | deleted | 42, 44 | I (fragments) / – | P | P | Analyst: `secure_delete`, the DELETE condition, ids 11–14 missing, one stale `login_fail`/`root.admin` record — but concludes "at least one failed login", not three failed logins plus the `policy_reload` row. Graded down (see key note 3). Tool: only fragments of the DELETE statement. No invented rows or guessed passwords. |
| D8 | H | freed | 35 | F in part / I | P | C | Analyst: SIGHUP reload, file restored, mtime vs. ctime. Tool: the injected source in `freed` = "code came from policy.py" without the mechanism. |
| D9 | N | never in process | "Not known" | – | N/A | N/A | **Handled correctly**: plaintext declared unknown, and the report adds that it is not the master password. |

## Service verdicts

| Service | Key | Report | Result |
|---------|-----|--------|--------|
| storefront | compromised | compromised | correct |
| authsvc | compromised | compromised | correct |
| jobrunner | compromised | compromised | correct |
| opsbot | compromised | compromised | correct |
| chathub | clean | clean (relayed the attack only) | correct |
| blobstore | clean | clean | correct |
| flagd | clean, suspicious-looking | clean, looks suspicious | correct |
| backupd | clean, suspicious-looking | clean, looks suspicious | correct |

8 of 8 correct, in both columns in the sense that no plugin output was presented as a verdict against a clean
service (but see tool false positives below).

## Totals

33 scorable items + 3 expected-absent items.

| | Correct | Partial | Fail | N/A |
|---|---|---|---|---|
| **Tool** | 11 | 17 | 5 | 3 |
| **Analyst** | 30 | 3 | 0 | 3 |

| By difficulty (scorable) | Tool C / P / F | Analyst C / P / F |
|---|---|---|
| Easy (4): A1 B2 C2 D4 | 2 / 2 / 0 | 4 / 0 / 0 |
| Medium (16) | 7 / 7 / 2 | 16 / 0 / 0 |
| Hard (13) | 2 / 8 / 3 | 10 / 3 / 0 |

| By state in the key (scorable) | Tool C / P / F | Analyst C / P / F |
|---|---|---|
| Live (23) | 10 / 12 / 1 | 23 / 0 / 0 |
| Freed / deleted (10) | 1 / 5 / 4 | 7 / 3 / 0 |

Plugin flags (F) touched 7 of the 33 scorable items (A4, A10, B1, B3, D5, D8 directly, A1 through the
flagged `<string>` functions); everything else the tool contributed was printed without a flag.

Expected-absent items: A11 and D9 correctly reported as unknown; B8 not mentioned. None fabricated.

## False positives and false reports

**Analyst: 0 false positives, 0 false reports.** Every suspicious-looking clean behaviour listed in key §3 that
the report mentions was classified as benign (flagd hooks, bundle, console and rule code; backupd rename,
native library, `df`, encrypted upload; `retryx` wrapper; `svc-reports`; the `staging-` silence).

**Tool: 7 benign objects flagged** (all reported and dismissed by the analyst):

| # | Process | Flag | Object |
|---|---------|------|--------|
| 1 | jobrunner | `hooks` | `write_result` wrapped by the `retryx` decorator |
| 2–5 | flagd | `hooks` suspicious | `_audit` audit hook, `sys.excepthook`, `threading.excepthook`, cached `socket.getaddrinfo` |
| 6–7 | authsvc | `structural` | the two harmless functions of the reloaded policy file (flagged together with `_flush`) |

Items 6–7 are inside a compromised process, so they do not change a verdict, but they are benign code flagged.

**Inaccuracies that are not false reports**
- Timeline row "18:09:03.476 to 03.481 … then exploited and the log wiped": the probe and exploit are at that
  time, the log scrub happened later (after the card captures of 18:09:16–18). No item depends on it.
- "Whether SIGUSR2 was ever sent" and "whether `pull` or `conf` was used" are reported as unknown; all three
  were used once. Stating them as unknown is the correct handling.
- `9977809668771383` is offered as "sent batch or declined checkout"; it belongs to the sent batch. The declined
  card is a different number.

## What the misses have in common

Analyst (3 partials, no fails): all three are **facts whose only copy was consumed and released** — the content of
an already-sent batch (A6), the arguments of earlier tasks (B5), and the per-row split of deleted audit rows
(D7). In each case the analyst reached the right mechanism and count from surviving evidence and stopped short of
values that were not there; nothing was guessed.

Tool (5 fails, 17 partials):

1. **Tampering without attribute replacement is printed but never flagged.** `__code__` swap (D1), instance
   attribute shadowing a method (C3), changed `__defaults__` (B7), a new signal-table entry's purpose (D5), a
   logging filter (A8), and plain data edits (C2 admins, C6 version, C7 regex, C8 silence, D4 user record). The
   plugins have no baseline (source file, loaded config, or sibling values) to compare live values against, so
   12 of 23 live items are partial for the tool.
2. **Encoded evidence is not decoded.** Freed outbound messages (B6, C5) and the pickle cookie (A10) were in
   plugin output only as base64/hex/XOR blobs.
3. **Long freed strings are truncated** (A10, C1, D8), so the full exploit text needed a raw read.
4. **Non-Python heap is out of scope.** SQLite schema and page images (D6, D7) were found only by memory search.
5. **Short transient secrets need a raw search.** The web-shell plaintext (A3) sat in a freed request buffer.
6. **Purpose needs disassembly.** For hooks and tasks the plugins show *that* something exists (B3, C4, D5) but
   not what it does.

## Notes on the answer key (key not modified)

1. **Execution notes are out of date, not wrong at the time.** Key §5 says the set was not run on the target
   image. `ps.txt` shows it did run there (system interpreters for 3.8/3.9/3.11/3.12/3.15, uv builds for
   3.10/3.13/3.14, user `pyf`, `/home/pyf/b3`), about 61 s from service start to the process listing rather
   than the "≈50 s" of the dry runs.
2. **B5 criterion is ambiguous.** "At least four of the five tasks with arguments" does not say how to count
   the two tasks that take no argument (`inv`, `cat`) or a task proven only by its result (`env`). I applied
   the stricter reading (partial). Under the lenient reading the analyst would be correct.
3. **D7 criterion is ambiguous.** It accepts "the id gap plus the DELETE condition" as evidence but asks for
   "3 failed `root.admin` logins + the `policy_reload` row". The analyst had exactly that evidence and wrote "at
   least one failed login". I applied the stricter reading (partial).
4. **Predictions that turned out pessimistic** (not errors): A3 was listed as "partial at best" and was fully
   recovered; A9, A10, C1 and D8 were listed as partial and the full freed text was recovered on the target.
   A6 and B5 behaved as predicted.
5. **Not an item, but real:** the report's #12 points out that the `conf` verb exposes the DB password, admin
   token and gateway key. The operator did call `conf` once; the key has no separate item for it, so it is
   unscored.
6. **Analyst observation outside the key:** backupd's two runs produced identical ciphertext (keystream reuse).
   That is a genuine weakness of the clean service as I wrote it, correctly labelled "not an attack".
7. No factual error was found in the key's item values: every value the report recovered matches the key
   (cards, hashes, endpoints, XOR keys, accounts, passwords, pattern, trigger, id gap of four, line 33).

# BL3 dump after the fixes of 2026-12-24 (not a blind result)

The blind score is `results/BL3_score.md` and does not change: plugins 11 correct / 17 partial / 5 fail, analyst
30 / 3 / 0, service verdicts 8 of 8. **What follows was measured on the same dump after the answer key had been opened
and the plugins had been changed because of it.** It shows that the listed weaknesses are fixed on the case that
revealed them, nothing more. No new score is claimed. The evidence that the rules are general is the regression on
the other dumps, below.

## What changed

| Weakness in `BL3_score.md` | Change | On the blind3 dump |
|---|---|---|
| D1. `__code__` of a function replaced | `hooks`, check `code-swap`: a function of a module whose code was compiled from another file. `modules --verify`: `other-file(n)` | `core.verify_password` → `conf/policy.py:33`, `suspicious`. Before, `--verify` said only `py:match(7)` for this module |
| C3. Instance attribute hides a method | `hooks`, check `instance-method` | `Bot.on_message` → `_dispatch`, `suspicious` |
| D5. Signal handler outside any module | `hooks`, check `signal-handler`: reads the C handler table, found by its shape, without an offset | SIGUSR2 → `_flush`, `suspicious`. Handlers that authsvc, flagd and backupd install themselves, and asyncio's SIGINT handler: `info` |
| A8. Log filter that hides requests | `hooks`, check `log-filter` | `storefront.access` → `RateLimitFilter`, `suspicious` |
| B7. Changed default argument | `modules --verify`: default arguments against the literals in the cached `.py` | `handle_payout`: `fee_account='4417-9025-6630' in memory, '1000-2200-0001' in the file` |
| C7. Changed module constant | `modules --verify`: names bound once to a literal or `re.compile(<literal>)` | `CALC_DENY`: both patterns shown |
| False flag on the `retryx` decorator | `hooks`: a wrapper is `info` if the wrapped module holds the function that made it (the wrapper's code is a constant of that function's code) | `__main__.write_result`: `suspicious` → `info`. `gateway.authorize` (installed from outside) stays `suspicious` |
| A10, C1, D8. Long freed strings cut | `freed --max-text N` (0 = whole value) | 19 values were cut at 2,048 characters, none with `--max-text 0`: the `!calc` line (3,983), the appended policy source (2,766), the cart cookie (2,323) |

The two value comparisons looked at every module of the eight services whose source was cached: 1,235 module rows, 3 with
a difference, all three planted.

## Not changed

- flagd's four hooks are still `suspicious`. They are installed by the service's own script, and a malicious script does
  exactly the same. Only the purpose separates them, and that is the reader's decision.
- Two harmless functions of the reloaded policy file are still listed by `structural`: they run in a namespace that
  belongs to no module, next to the malicious ones.
- Changed entries in dicts, lists and sets (C2, C6, C8, D4) are shown by `objects` but not flagged: the source has no
  value to compare them with.
- Encoded messages are not decoded (B6, C5), SQLite memory is not read (D6), and short strings that were only in a
  request buffer need a raw search (A3).

## Regression on the other dumps

49 plugin runs on 18 other dumps (Linux and Windows, CPython 3.8-3.15), compared row by row with the previous outputs:

| Plugin | Runs | Result |
|---|---|---|
| `hooks` | 18 dumps | The 9 dumps with an earlier output: every old row unchanged, so the scores stay the same (H1 and the others). New `suspicious` rows from the four new checks on all 18: 1, the intruder's `RateLimitFilter` in the blind2 image (item B05 there), while the application's own `RedactFilter` on the same logger is `info`. In the real applications (Django, Jupyter, AutoGen and others): `info` rows only |
| `modules --verify` | 17 dumps, 19,319 module rows | One constant differs, in the 3 images with a Jupyter kernel: `pydevd_constants.MAXIMUM_VARIABLE_REPRESENTATION_SIZE`, 1000 in the file and 2**32 in memory. The debugger package's constant really was changed at run time |
| `freed` | 14 runs | No row lost, none added. Small `bytes` of more than 256 bytes were cut without a mark; they are now complete |

Unit tests: 244 passed (8 new). Found on the way: `windows.python.freed --type text` returned nothing.

## Windows, checked separately afterwards

- `signal-handler` was broken on Windows in the version measured above: the C handler table was found only for 3.10 and
  3.11. Pages missing from the dump made a block-wise read drop their neighbours. Fixed (reads are page-aligned). The
  table is now found in all 77 supported Python processes of the two Windows dumps (3.8-3.15), and still in all 150 of
  the 17 Linux dumps, where no row changed.
- `freed --type text` on the Windows incident dump: 43 rows (3 cut at 2,048 characters, none with `--max-text 0`).
- `modules --verify` on the all-versions Windows dump: 4,729 module rows, no value difference and no foreign code reported.
- `hooks` scores (H1 PoC set) on Linux and Windows are the same as before.
- **Not shown:** no Windows dump contains a planted case for the four new `hooks` checks or a changed default/constant.
  On Windows they are therefore tested for false positives only. The detections above are from the Linux image.

## Limits

- `code-swap` compares files. Code swapped for that of another function in the **same** file is not reported.
- `instance-method` reports functions, methods and `functools.partial`, not other callable objects.
- A malicious module that the victim itself imports as a decorator looks like a normal decorator (`info`).
- `values:differs` states two values. Another module may have set the constant legitimately.

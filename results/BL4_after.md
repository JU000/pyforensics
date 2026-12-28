# BL4 dump after the fixes of 2026-12-24 (not a blind result)

The blind score is `results/BL4_score.md` and does not change: plugins 12 correct / 17 partial / 2 fail, analyst
31 / 0 / 0, service verdicts 8 of 8. **What follows was measured on the same dump after the answer key had been opened
and the plugins had been changed because of it.** It shows that four listed weaknesses are fixed on the case that
revealed them, nothing more. No new score is claimed. The evidence that the rules are general is the regression on the
other dumps, below. No rule uses a name, path or value from the sample.

## What changed

| Weakness | Change | On the blind4 dump |
|---|---|---|
| `Decimal` values not printed | `objects`, `stack`: the C `decimal.Decimal` is decoded (sign, exponent, coefficient, NaN, infinity). Its offsets come from the generated tables. The value is printed only if the coefficient has exactly the digit count stored in the object | `rules.APPROVAL_LIMIT` (ledger): `<decimal.Decimal object …>` → `Decimal('250000.00')` |
| A credential-stealing audit hook was only `info` | `hooks`: library code is not believed when its module was imported and then removed from `sys.modules`. Nothing is said if another object has that name (reload, a package that replaces itself) or if `sys.modules` could not be read completely | syncagent, `_winwatch_rt`: audit hook and replaced `exec_module`: `info` → `suspicious`. Two new `suspicious` rows: `should_sync` in `syncagent.rules` and `syncagent.engine` |
| A switched-off audit log was not shown | `hooks`, new check `logger-off`: `disabled` loggers, an own level of CRITICAL or above, `logging.disable()`. Always `info` | `ledger.audit`, level 50, and the program has logged at INFO since then without anything being written |
| False flag on an ordinary timing wrapper | `hooks`: a wrapper installed from outside is `info` if a function of a registered module made it, it still holds the function it replaced, and a module of another package imports its module | `mailrelay.policy.scan` (`tracekit`): `suspicious` → `info`, with the reasons in the row |

All other `hooks` rows of this dump are the same as in the blind run (3 rows changed, 3 added, 0 lost).

## Regression on the other dumps

`hooks` on 19 other dumps (Linux and Windows, CPython 3.8-3.15), compared row by row with earlier outputs:

- One new row: Jupyter Server's `lark` logger is at CRITICAL (`logger-off`, `info`; the library does this itself).
- No other row added, lost or changed. For the real-application dump the previous code was run again on eight
  processes, because the stored output was older than the last change.
- blind3's malicious `gateway.authorize` is still `suspicious`.
- H1 PoC set, rescored: Linux 16/16 and 17/17, Windows 14/14 and 15/15, controls 0 suspicious, as before.
- Run time: 153 s → 163 s on those eight processes, measured once, side by side.

That loggers can be read was checked separately by listing all of them, whatever their level: they were found in all eight
Windows services (3.8-3.15) and in the Linux agent processes (3.13).

Offset tables: 18 files regenerated with the new section. All other values are the same, except one unrelated field in
the two Linux 3.12 tables, a product of the reduced build configuration used this time. There only the new section was
added and the old value kept. The layout was also compared with live CPython 3.8, 3.10 and 3.13 on Windows, and with
the CPython sources.

Unit tests: 256 passed (12 new).

## Limits

- **`Decimal`: one real object, on Windows (3.9).** No Linux dump at hand contains one. There, only the tables and unit
  tests support it. Subclasses of `Decimal` are not decoded.
- A malicious package that stays in `sys.modules` still gets `info` ("installed third-party package"), its audit hook
  included. A module that hides by putting another object under its name is not caught either.
- A malicious package that the application itself imports, and that wraps a function without dropping it, now gets
  `info` where it was `suspicious` before. This is the price of the fourth fix. The row stays listed and names the maker.
- `logger-off` cannot tell who changed a level or what it was before.

## Not changed

Changed values in dicts and lists, callbacks added to lists, abuse of normal features (driveapi, reportgen), the
`structural` row on assetd's signed policy, and encoded content. See `results/BL4_notes.md`.

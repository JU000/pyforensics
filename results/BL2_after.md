# BL2 dump after the fixes of 2026-12-23 (measured after the key was opened)

The score of the test is `results/BL2_score.md` and does not change. **The numbers here were measured on the same dump after
the answer key had been opened and the plugins had been changed because of it.** They show that the listed weaknesses
are fixed on the case that revealed them, nothing more. The evidence that the rules are general is the regression on
the other dumps, below.

## What changed

| Weakness in `BL2_score.md` | Change | On the blind2 dump |
|---|---|---|
| 1, 2. Flags point the wrong way | `code_claim`: a library file name with matching `__name__` is no longer believed when the globals belong to no module and hold no `ModuleSpec`. Rows with the same code are one row with a count | `suspicious` rows, structural + hooks: benign `reportd.py` 299 → 6; `gateway.py` 0 → 5; `opsbot.py` 0 → 7; `backupd.py` 1 → 7 |
| 3. Fake `BuiltinImporter` skipped | importlib's finders are recognised by identity, not by name | `meta_path[0]` reported `suspicious`; `modules` notes the loader of `zstd_fallback` |
| 4. Freed buffers without a header | `freed` reports text runs of 128+ characters in free chunks (Type `text`) | K06: the `chunk=…;tag=BKX-55-CORMORANT` lines, in 4 rows; E05: the source fragment with both markers. 168 `text` rows in 6 processes, most of them ordinary data |
| 5. Closures, globals, `deque`, `StringIO` | rendered; `objects` lists the namespace of functions that belong to no module, and takes `--address` | G02 logins, G05 relay settings, B05 phrases, B07 messages in the default `objects` output; E02's 60 rows with `--path` |
| 6. Replaced methods | `hooks` checks the methods of module-level classes | G01 `Auth.verify`, B03 `Bot.dispatch` |
| 7. Module code against the file in the page cache | `modules --verify` (`MV_module_files.md`) | K01 `chunkhash`: `py:differs(4)`, the injected `_rekey` and the changed `digest` named |

**The benign process still has 6 `suspicious` rows.** They come from templates compiled with `exec`, a mock, a helper
module built from a string, and its own audit and import hooks. A program that runs generated code or installs hooks
looks like this; `suspicious` means "look here", not "malicious".

## Regression on the other dumps

76 plugin runs on 16 dumps (Linux and Windows, 3.8-3.15), compared row by row with the previous outputs:

- All scorers (T1, H1, IN, E2, C1, RW, W10, M315, M3839, IR) give the same or a better result.
- Real applications: 39 → 35 `suspicious` rows, because of the grouping. No new one.
- New `suspicious` rows: 3 on `ir_linux2` and 3 on `ir_win`, all in the layered loader (case B) and none in its control.
- `freed`: no row lost; 7 to 403 `text` rows added per run.

## Limits

- An attacker who also plants a real `ModuleSpec` in the globals, or replaces the class inside `_frozen_importlib`
  itself, is not caught by these two rules.
- `text` rows do not say who owned the text. Binary buffers and buffers of 512 bytes or less are not recovered.

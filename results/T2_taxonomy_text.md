# T2 — the seven techniques as the dissertation describes them

Added 2026-12-26/27. `T1_taxonomy.md` used programs made from the technique *names*. This test follows the
*text* of chapter 4 of H. Ali's dissertation (VCU 2026). The code is ours. It was first run with unchanged plugins; two gaps it showed
were then fixed. Both results are given.

## Setup
- `scenarios/taxonomy_text_target.py`, started by `lab/guest/taxt_run.sh`; harmless payloads.
- Ubuntu 24.04, CPython 3.8–3.15, one `poc` and one `control` process each: 16 processes in one image (`t2_text`,
  not in the sample package). The dissertation used 3.10 and 3.12.
- Score: `python tools/t2_score.py results/T2_truth.jsonl results/T2_structural.csv results/T2_code.csv`
  (first run; `T2_after_structural.csv` and `T2_after_code.csv` for the fixed plugins).
  Found = a `suspicious` row of `structural` with the exact address of a planted object. For 3.4: a `marshal` row of `code` inside
  the planted `bytearray`. `code` has no severity.

The text leaves two points open, so 2.4 and 3.4 were planted in two forms each.

## First run (the same on every version, except 3.4b)

| Technique | Found | By |
|---|---|---|
| 1.12 Dict-Only Execution | **no, listed as `info`** | `dict-only-execution` |
| 1.15 Finalizer Resurrection | yes | `finalizer-resurrection`, `module-mimic` |
| 2.1 Type Pointer Swap (to `dict`) | yes | `type-pointer-swap`, `module-mimic` |
| 2.2 Type Name Spoofing (as `dict`) | yes | `module-mimic`; the renamed type itself is `info` |
| 2.3 Custom Type Mimicry (as `dict`) | yes | `module-mimic`; the type itself is `info` |
| 2.4a functions that use the dict as globals | yes | `dict-only-execution` |
| 2.4b ordinary functions stored in a dict | **no** | – |
| 3.4a `bytearray`, function without arguments | yes | `code`, raw `marshal` stream |
| 3.4b `bytearray`, function with arguments | **only on 3.15** | `code`, `bytes` object |

The eight control processes have no `suspicious` row.

So four of the seven techniques are found, two are found in one of two forms, and one is only listed.

## Why the others were missed
- **1.12.** `structural` recognises that the globals belong to no module. The code claims to come from
  `encodings/__init__.py`, and the rule treats code from a library file as library code when its globals have no
  `__name__`. The file name is chosen by the attacker, so this trust is a weakness. In T1 the name was
  `<dictonly>`, which is why T1 did not show it.
- **2.4b.** Nothing is forged. These are normal functions of a normal module, and a dictionary refers to them.
- **3.4b.** `code` decodes `bytes` objects, and searches raw memory only for streams whose code has no arguments.
  It does not read `bytearray` objects. From 3.15 on, a `bytearray` keeps its data in a `bytes` object, so it is found there.

## After the fixes

| Technique | Before | After |
|---|---|---|
| 1.12 | `info` | **`suspicious`** (`dict-only-execution`) on every version |
| 3.4b | only on 3.15 | **found** (`marshal/bytearray-object`) on every version |
| 2.4b | not found | not found; nothing to flag |
| all others | found | found |

Six of the seven techniques are found, and 2.4 in one of its two forms. The control processes still have no `suspicious`
row and no `marshal` row. These results are not independent: the fixes were made for this test.

**What changed.**
- `structural` (`_code_claim`): code that names a library `.py` file or a frozen module, but runs in a dictionary that
  belongs to no module, was accepted when that dictionary had no `__name__` or the name `__main__`. It is now reported,
  unless an import left a `ModuleSpec` there. If a key of the dictionary cannot be read, nothing is
  claimed. The `__main__` case is not planted here; it is covered by a unit test.
- `code` (`marshal_hits`): the data of `bytearray` objects is decoded like that of `bytes` objects, for any argument count.

**Side effects.** The plugins from before and after the fix gave identical rows for `structural`, `code` and `hooks` on 20
other images, 17 from Linux and 3 from Windows. They include the real applications, the hook tests, the blind tests and both
main samples (`final_linux`, `final_win`), whose scores did not change either.

**What still gets through.** An attacker who copies a `ModuleSpec` into the dictionary gets `info` again. Data that is
encoded further (for example base64) is not decoded.

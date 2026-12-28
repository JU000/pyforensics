# C1: python.code on in-memory code-loading tricks, CPython 3.10 / 3.11 / 3.12 / 3.13 / 3.14

> **3.8 / 3.9:** validated on real dumps in `results/M3839_py38_39.md`; same outcome as the versions in this report.

Plugin: `linux.python.code`. It needs no Python debug symbols:
- `PyCode_Type` and the other types come from `.dynsym`.
- Code object, frame and opcode-deopt layouts come from `_Py_DebugOffsets` plus `tools/gen_offsets` tables. The tables include `_PyOpcode_Deopt`/`_PyOpcode_Caches` and the pyc magic number.
- Marshal is decoded with the pure-Python, version-aware reader in `pyforensics/marshal_fmt.py`.

## Setup
- Guest: Ubuntu 24.04. Interpreters `/usr/bin/python3.{10,12,13,14}`.
- Target: `scenarios/code_target.py`, started by `lab/guest/code_run.sh`.
- Dump: `E:\pyf-dumps\c1b_code`.
- Ground truth: `results/C1_truth.jsonl`. It includes the exact sources of all stages.
- Raw output: `results/C1_code.csv` (`--dump --refs`, regenerated 2026-12-17 with the current plugin; score with
  `tools/c1_score.py`) and `results/C1_code_all.csv` (`--all`). 3.11: `results/C1_311_code.csv` (same options).

| Stage | What the benign target does | Expected evidence |
|---|---|---|
| A | `exec(compile(src, "<string>"))` and keeps the code object in a global | unattached `<module>` with a synthetic filename; its function is attached |
| B | Keeps `marshal.dumps(code)` as bytes, then runs `exec(marshal.loads(blob))` | marshalled code in a live bytes object; the stage's live functions tagged `marshal-origin` |
| C | Second marshal blob, deleted with `del` just before idling | marshalled code in freed memory |
| D | Full `.pyc` image (magic + 12 bytes + marshal) as bytes | pyc image decoded |
| E | Worker thread parked inside a function defined by exec'd code | `reach=frame` |
| F | Hot function run 20,000 times, so 3.11+ specialises its bytecode | dumped `.pyc` equals a fresh compile (checks deopt) |

## Results

| Check | 3.10.22 | 3.11.18 ¹ | 3.12.3 | 3.13.18 | 3.14.10 |
|---|---|---|---|---|---|
| A: unattached `<module>` / `<string>` (pointer refs) | ✅ (2) | ✅ | ✅ (1) | ✅ (2) | ✅ (1) |
| Unattached code objects in total / all code objects | 1 / 1,380 | 1 / – | 1 / 1,510 | 1 / 1,370 | 1 / 1,362 |
| B: live bytes blob + `marshal-origin` on stage functions | ✅ | ✅ | ✅ | ✅ | ✅ |
| C: deleted blob recovered (`raw-marshal`) | ✅ | ✅ | ✅ | ✅ | ✅ |
| D: in-memory `.pyc` decoded | ✅ | ✅ | ✅ | ✅ | ✅ |
| E: worker's code `reach=frame,function` | ✅ | ✅ | ✅ | ✅ | ✅ |
| F: specialised `f_hot` dumped == fresh compile | ✅ | ✅ | ✅ | ✅ | ✅ |
| Dumped `.pyc` load in the target interpreter (live code + blobs) | 12/12 | 12/12 | 12/12 | 11/11 | 14/14 |
| …verified field by field against the stage source | 11 | 11 | 10 | 10 | 10 |

How the dumps were checked:
- `scenarios/code_pyc_verify.py` ran in the guest with each interpreter. Log of the 2026-12-17 rerun (all Linux C1 and E2
  `.pyc` checks, 3.8–3.15 and uv 3.15, same numbers as below): `results/PYC_verify_linux.txt`.
- It compared `co_code`, consts (recursively), names, varnames, qualname, linetable, exceptiontable, flags and counts.
- Problems: **0** on every version.
- Loaded but not verified = no stage source to compare against: a `<lambda>` from `collections.namedtuple` (it `eval`s source under the filename `<string>`), and dumped code whose file is not a stage file.

¹ 3.11 ran in its own dump (`m311`, `results/C1_311_*`), with deadsnakes 3.11.18 on the bundled 3.11.14 table (same-minor; a generated 3.11.18 table is identical, including the deopt and cache tables and the pyc magic). The E2 code objects in that dump: 300/300 verified against source.

### Earlier check on the E2 dump (`e2r_t0`, 100 known `compile()`d / `exec`'d code objects per process)
- All live code objects were dumped.
- 300 per version were verified exactly against source on 3.10, 3.12, 3.13 and 3.14.
- On 3.14, 298/300 **deleted** code objects were also reconstructed exactly from freed memory.
- On ≤3.13, freed code objects cannot be rebuilt because their consts tuples are linked through `ob_item[0]` on the tuple free list. This is the same mechanism E2 found.

## Findings worth noting
- **The deleted blob C was not in pymalloc even though its final size was under 512 bytes.**
  - `marshal.dumps` grows its output buffer past 512 bytes and then shrinks it, so the object ends up in the glibc heap.
  - When it is freed, glibc's tcache writes `next` and `key` over the first 16 bytes, which are exactly `ob_refcnt` and `ob_type`.
  - Type-pointer and pymalloc scans therefore cannot see it. A raw scan for marshalled module code (`c`/`0xe3` followed by zero argument counts) recovers it.
  - Top-level code dumped with refcount 1 is written as plain `c` without `FLAG_REF`, so both prefixes are needed.
- **Specialised bytecode.** The 3.12–3.14 adaptive bytecode is de-specialised with the target version's own `_PyOpcode_Deopt`/`_PyOpcode_Caches`, extracted from the CPython source tree by `gen_offsets`. The output is byte-identical to `compile()`.
- **Noise.**
  - Benign `<string>` code exists: `namedtuple` and `dataclasses` use `eval`/`exec`, and these are tagged `synthetic-filename`.
  - That code is attached through functions, though, so `unattached` stayed exact.
  - Freed stdlib code (for example pure-Python `operator` functions replaced by `_operator`) is reported as `freed`. It is evidence of deletion, not of anything malicious.
  - Marshal streams of modules under the interpreter's own `lib/pythonX.Y/` are tagged `import-residue` and hidden unless `--all` is given. None appeared in this dump.

## Limitations (current)
- Code objects freed into the glibc heap (3.11+ code objects are often over 512 bytes) lose `ob_type` to tcache.
  Since 12-19 they are recognised by their structure instead (also in Windows NT heap blocks); before that only
  marshal streams were found raw.
- complex constants and 3.14+ folded slice constants are rebuilt since 12-22 (before: `dump-failed`). CPython 3.14
  reads the written `TYPE_SLICE` back.

## Partial `.pyc` of freed code objects (12-21)

Freed code objects used to fail `--dump` whenever any part of them had been reused (55 of the rows in
`C1_code.csv`). Now a freed code object is rebuilt as far as memory allows.
- **What becomes `'<pyf-lost>'`.** An item that cannot be read (NULL, unknown type, reused by another kind of
  object) is written as that placeholder string. Item 0 of a freed tuple on CPython's tuple free list
  (refcount 0, item 0 is a NULL or another free tuple) is the free-list link, not the constant, so it is
  replaced the same way.
- **Fields of the wrong type** are reset: `''`/`()`/`'<pyf-lost>'`.
- **Locals.**
  - Missing or implausible local kinds (fewer locals than arguments) are rebuilt as plain locals.
  - Names are padded to the kinds.
  - Since 12-22, slots up to the code object's own slot count (`co_nlocalsplus`, ≤ 3.10 `co_nlocals`, ints
    inside the code object that outlive the freed tuples) are added as `'<pyf-lost>'` plain locals.
- **Constants and names cut short (12-22).** When `co_consts` / `co_names` came back shorter than the bytecode's
  operands need, they are padded with `'<pyf-lost>'` to the largest index the bytecode uses. Which instructions
  index them comes from each version's own `opcode` module (`tools/gen_opcodes.py` → `opcodes.json`).
- **What is not changed.** The bytecode is never changed. Live code still fails on any unreadable constant.
- **Bytecode gone (≤ 3.10).** Up to 3.10 the bytecode is a separate `bytes` object. When it was freed or reused, the
  `.pyc` gets empty bytecode and keeps the constants and names; Detail adds `bytecode lost (constants and names only)`.
  CPython 3.8–3.14 load and disassemble empty bytecode.
- **Detail column.** It says `partial: N unreadable item(s) written as '<pyf-lost>'`.

**Results**

| Dump | Failures before → after | Disassemble with the target interpreter |
|---|---|---|
| C1 (`c1b_code`) | 55 → 0 (the last one, 3.10, since 12-21: its bytecode object was reused, written without bytecode) | 98 of 103 `.pyc` (before the last fix); 104 of 104 since 12-22 |
| ir_linux | 0 failures among 117 partial `.pyc` | 172 of 173 `.pyc` |
| ir_linux2 (case processes) | 17 → 0 (all 3.10, bytecode gone); 110 partial | 160 of 160 `.pyc` |

- The other 6 `.pyc` loaded with `marshal`, but `dis` stopped with `IndexError`: a reused `co_names` / `co_consts` /
  local names tuple was shorter than the bytecode needs. Fixed 12-22 by the padding above (C1 104/104; `ir_win`
  237/237, was 229).
- A surviving item can still come from a reused block. In ir_linux, a 3.14 `encodings.idna` module shows the
  constant `(b'{"login": true}',)` where `('ucd_3_2_0',)` belongs.
- Treat partial `.pyc` as evidence to read, not as the original file.
- Code reachable only through an object other than a function, frame, generator or code constant is reported `unattached`. One example is code stored in a dict, which is exactly the case of interest. `--refs` shows how many pointers to it exist.
- 3.12+ instrumented bytecode (`sys.monitoring`) is not de-instrumented.

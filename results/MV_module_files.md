# MV — module code in memory against the module's files in the OS file cache (`python.modules --verify`)

Question: is the code that a process runs the code that is on disk? A module can be changed on disk, imported, and
then put back; or its functions can be replaced after the import. The file then looks clean, and the process does not
run it. Both sides of the comparison come from the same memory image: the code objects from the interpreter's heap, the
file from the kernel's file cache (Linux: dentries and page cache; Windows: file objects, cache map, data section).

Reason for the work: item K01 of internal test 2 (`BL2_score.md`), which no plugin reported. **The K01 result
below is not a result of that test**: the answer was known when this was written.

## How it compares

| Against | How | Sees |
|---|---|---|
| `.pyc` | exact: bytecode, constants, names, locals, argument counts, line table, by name and first line. Specialised and instrumented opcodes are brought back to the original ones | any change |
| `.py` | structural: the source is parsed (`ast`), never compiled or run. A definition of that name on that line, no unknown name or constant, no name missing, no statement without code, no line outside the definition | added, removed, disabled and moved code, changed constants; **not** a changed operator |
| `.pyc` against `.py` | header (size, time), then the structural check | a poisoned `.pyc` |

## False positives

Files compiled by the real interpreter, compared with their own source:

| Set | Files | Code objects | Reported as different |
|---|---|---|---|
| Standard library 3.8–3.15 (the rules were developed on this set) | 4,431 (8 not parsed: 3.14 and 3.15 syntax) | 140,353 | 0 |
| Third-party packages, 3.10 and 3.13 | 6,564 | 158,948 | 0 |

The first run on the third-party set, before any rule had seen it, reported 4 of 158,948 (relative imports with three
or more dots). They were fixed, so the 0 is a result after tuning on both sets.

## All dumps

`--verify` on 18 dumps (16 Linux, 2 Windows): 14,361 rows for modules that have a source or bytecode file (the same
module in several processes counts each time). For 11,518 of them at least one file could be compared; the rest are not
cached, not found, or have no code left in memory.

| Result | Rows | What they are |
|---|---|---|
| `pyc:match` | 10,060 | |
| `pyc:differs` | 2 | both planted: code with the file name of `csv.py` (blind2) and of `logging/handlers.py` (blind) |
| `py:match` | 6,407 | |
| `py:differs` | 7 | 1 planted: K01. **6 were false:** `IPython.utils.PyColorize`, statements after `assert False`, which the compiler drops |

The rule was corrected and the affected processes were run again: the 6 rows are now `match`, K01 and the planted code
are still reported, and the false-positive numbers above are from the corrected rule.

**K01** (blind2, process 5772): `chunkhash` → `py:differs(4)`. `digest` uses `_rekey`, which the file does not
contain; `_rekey` and a generator expression are not in the file; `short` is defined on another line. The file's inode
changed after its modification time (02:06:43 against 02:03:42), which fits a file put back with its old time.

Processes under `sys.settrace` or `sys.monitoring` (blind, 1517 and 1523) match; Notes say how many code objects are
instrumented. `absent` found two scripts whose file was deleted while the program ran (`update_helper.py` in ir_linux2
and blind2, `vendor/netrc.py` in blind).

## Changed functions that the `.py` comparison finds

400 random functions of the 3.13 standard library, one change each, all other lines kept in place (the hardest case).
A change that does not apply to a function is left out. No `.pyc` was used.

| Change | Found |
|---|---|
| Call added | 400 / 400 |
| `return True` put first | 193 / 199 |
| One statement removed | 187 / 199 |
| One string changed | 125 / 153 |
| One comparison reversed (`==` to `!=`, `<` to `>=`) | 0 / 111 |

Reversed comparisons are invisible to this check by design. They need the `.pyc` in the cache, where the comparison is
exact.

## Cost and limits

- 30 s to 3 min per dump in most cases; about 7 min for 9 large applications (rw_real) and 12 min for w10_all. Use
  `--pid`. Without `--verify` nothing changes.
- Only what is still cached can be compared. Files on overlayfs (containers) and modules inside a zip archive are not
  found. Windows gives no file times.
- Module-level code is usually freed after the import, so it is rarely compared.
- A source with newer syntax than the Python that runs Volatility is `not parsed`; its `.pyc` is still compared.
- A difference is not proof of an attack: an upgrade under a running process looks the same. And an attacker who
  leaves the changed file on disk leaves no difference.
- `python.code --dump` writes the instrumented opcodes of a traced function as they are in memory.

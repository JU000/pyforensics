# W10 NT heap: large (> 512 B) str / bytes on Windows

Dump: `E:\pyf-dumps\w10_all\w10_all.vmem` (the W10 dump of `W10_windows.md`: Windows 10 build 16184, python.org
3.8.10–3.15.2, 73 Python processes). Code: `plugins/pyforensics/winheap.py`, OS adapter
`PythonRuntime.native_heaps` in `plugins/windows/python/runtime.py`.

```
vol -c E:/pyf-dumps/w10_all/w10_all.volcfg.json -p plugins -f w10_all.vmem windows.python.freed --type str bytes
python tools/w10_ntheap_score.py results/W10_ntheap_freed.csv results/W10_*truth.jsonl
```

`results/W10_ntheap_freed.csv` keeps the `ntheap*` rows of that run (558 rows); the pymalloc rows are unchanged from
`W10_e2_freed.csv` / `W10_freed.csv`. The scan of all 73 processes took about 1.5 minutes.

## Why large objects needed their own parser

CPython serves requests up to 512 bytes from pymalloc. Larger objects go to `PyMem_RawMalloc`, which on Windows is the
UCRT `malloc`, i.e. `HeapAlloc` on the process heap. Until now `python.freed` recovered these objects only from glibc
chunks, so on Windows it returned nothing for them.

What the dump showed about the NT heap (Windows 10 x64), and how the parser uses it:

| Part | What a freed block keeps | How it is recognised |
|---|---|---|
| Back end (heap segments) | Everything except the first 16 bytes of the user region (the free-list `LIST_ENTRY`), i.e. `ob_refcnt` and `ob_type`. | The 16-byte `_HEAP_ENTRY` before each block is XOR-encoded with the heap's `Encoding` key; decoded, it has a checksum (`SmallTagIndex` = XOR of the `Size` bytes and `Flags`). The walk follows the checksummed headers and resynchronises after non-resident pages. A freed `str` / `bytes` is then recognised by the same invariants as for glibc (length, state bits, terminator, canonical charset; `ob_shash == -1` for bytes). |
| Back end, merged | An object whose block was merged into a free neighbour keeps its old header and everything after its first 16 bytes. | ntdll leaves the headers it merges **decoded**, so old headers are accepted in both forms (checksum either way). A bytes object at the start of a block that was merged with the next one is accepted only if the next block's old header sits exactly where the object's own block ended. |
| LFH (front end, ≤ 16 KiB) | Everything: freeing an LFH block changes only its header byte and the run's bitmap. The object keeps `ob_type` and its content, with `ob_refcnt` 0. | `UnusedBytes`, the last header byte, is stored in clear: bit 0x80 marks an LFH block, exactly 0x80 a free one. |
| Large (`VirtualAlloc`) | Nothing: the region is released. | Live objects only, by type pointer. |

Live back-end objects are confirmed by the exact request size: `Size * 16 - UnusedBytes` equals the object's size.
All structure offsets (`_PEB`, `_HEAP`, `_HEAP_SEGMENT`, `_HEAP_ENTRY`) come from the kernel symbol table, which
carries the `Rtl` heap types; the LFH key is not needed.

Three bugs were found and fixed on this dump before the final run:
- Heap segments start mid-page (`FirstEntry` = segment + 0x70 or + 0x720). The block cache borrowed from the glibc walk
  assumed page-aligned ranges, so one non-resident page zero-filled the readable page next to it and hid its headers.
  The NT walk now reads whole pages and treats a missing page as missing.
- An object merged into a free block at once keeps its type pointer; the in-block search skipped such candidates.
- Merged headers are left decoded (see above). Before accepting the plain form, 5 of the 32 truth strings were missed.

## Score: each process's own truth JSON

Every scenario target ends with `print(json.dumps(truth))`. The JSON text is a temporary `str` that is freed right after
the print, and the same line was captured in `results/W10_*truth.jsonl`. For the 32 processes whose line is long enough
to be a heap object (472 characters or more), the scorer looks for a freed `ntheap*` str of that PID whose text is the
line (exact match; lines over 2048 characters are compared on the 2048-character preview).

| Truth file | Recovered |
|---|---|
| `W10_tax_truth.jsonl` (T1 PoC and control, 3.8–3.15) | 8/8 |
| `W10_code_truth.jsonl` (C1) | 8/8 |
| `W10_hooks_truth.jsonl` (H1 PoC) | 8/8 |
| `W10_insp_truth.jsonl` (inspect) | 8/8 |
| **Total** | **32/32** |

Before the three fixes: 12/32 (scorer bug: Volatility's CSV renderer doubles backslashes), 25/32, 27/32, then 32/32.

## All freed rows

| Heap | str | bytes |
|---|---|---|
| `ntheap` | 44 | 123 |
| `ntheap/coalesced` | 5 | 39 |
| `ntheap/lfh` | 21 | 326 |

Every freed back-end and merged `bytes` row (162) was read by hand and has an explanation:
- bytecode, line tables and exception tables of code objects (bytes objects made while compiling, or when `co_code`
  is read);
- the contents of `.pyc` files read by the import system (magic number + `\r\r\n`);
- the truth JSON encoded for stdout (with `\r\n`);
- the 3.15 scenario source read from disk;
- memory snapshots that the H05/H06 hook PoCs read with `ctypes` (blocks of 16 KiB to 297 KiB).

No row was left unexplained. The str rows are source text, docstrings and the truth JSON.

## `python.code`: freed code objects in the NT heap (3.11+)

From 3.11 the bytecode is stored inside the code object, so a code object over 512 bytes is a heap block.
`windows.python.code` now checks free back-end blocks with the same structural test as for glibc chunks (`co_names`
tuple, name / qualname / filename strings, line table, counts, size). Freed code in LFH blocks keeps its type pointer
and was already found by the type-pointer scan.

Run over the whole dump and compared with the earlier `W10_code.csv`: all 6,278 earlier rows are unchanged (by value)
and 9 rows are new (`results/W10_ntheap_code_added.csv`). All 9 are freed standard-library code of 3.11–3.15
processes: `subprocess.Popen._internal_poll` / `_get_handles`, `ctypes.util.find_library` / `_get_soname`,
`operator.methodcaller.__repr__`, and the `<module>` code of `contextlib` and `ctypes.wintypes`.

Linux is unchanged: `M315_freed_live.csv` (`--pid 1490 --include-live`) and `C1_code.csv` (`--dump --refs`) were
regenerated after the change and are byte-identical.

## Not covered

- **Segment heap.** UWP apps and processes that opt in use the segment heap (a different signature). Such heaps are
  skipped; python.exe uses the NT heap.
- **One Windows build.** The layouts come from the kernel symbols, but the behaviour above (merged headers left
  decoded, LFH free marker) was observed on build 16184 only.
- **Freed `VirtualAlloc` blocks** (requests above about 1 MiB) are released and cannot be recovered.

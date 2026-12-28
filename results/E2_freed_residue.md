# E2: freed-object residue in pymalloc, CPython 3.10 / 3.11 / 3.12 / 3.13 / 3.14

> **3.8 / 3.9:** validated on real dumps in `results/M3839_py38_39.md`; same outcome as the versions in this report.

Plugin: `linux.python.freed`. It needs no Python debug symbols:
- Built-in types come from `.dynsym`.
- Struct layouts come from `_Py_DebugOffsets` (3.13+) plus the bundled `tools/gen_offsets` tables.
- pymalloc pools are found by validating their headers.

## Setup
- Guest: Ubuntu 24.04, kernel 6.8.0-147. Interpreters `/usr/bin/python3.10`, `3.12`, `3.13` and `3.14` (Ubuntu and deadsnakes builds).
- Target: `scenarios/e2_target.py NAME 100`, started by `lab/guest/e2_run.sh`.
  - For each of 11 kinds it builds 100 *live* objects (`_L<i>`) and 100 *deleted* objects (`_D<i>`).
  - Each object carries a unique marker `PYFE2<pid>_<kind>_{L|D}<i>`.
  - It then runs `del` and `gc.collect()` and idles.
  - Deleted float and int values are re-derived from the pid and `i` by the scorer. They are not stored in the ground truth, because storing them would keep them alive.
- Dumps: VMware suspend.
  - `e2r_t0` was taken about 25 s after deletion.
  - `e2r_t10m` was taken 10 min after deletion.
- Ground truth: `results/E2r_truth.jsonl`.
- Raw output:
  - `results/E2r_t0_freed.csv` and `results/E2r_t10m_freed.csv` (`--include-live`). The `t10m` file is the original one (106k rows; its dump no longer exists), and the original `t0` file was byte for byte the same. The `t0` file here was made again on 2026-12-25 with the current plugin: 116k rows, same score.
  - Scorer: `tools/e2_score.py`.

A deleted marker counts as **recovered** only when a *non-live* block (`free`, `virgin`, or `dead` free-list entry) decodes to that exact object:
- str, ustr, bytes: the object contains the marker.
- tuple, list: item 0 resolves to the marker str.
- code: `co_name` is the marker.
- func: `func_name` is the marker, or `func_code`'s `co_name` is.
- float, int: exact value.
- instance: an object of type `Secret`.
- dict: a dict with `ma_used == 2`. This is a count only, so it is an upper bound.

The parentheses in the table show content evidence for the same deleted markers:
- **(str N)**: the marker string itself was recovered as a freed str.
- **(code N)**: the deleted function's own code object was recovered.

## Results (t0 and t10m are identical row for row: the targets are idle)

| Process | Version | str | ustr | bytes | dict | list | tuple | float | int | code | func | instance | live str control |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| python3.10 | 3.10.22 | 100 | 100 | 100 | 100 (str 100) | 0 (str 100) | 0 (str 100) | 98 | 100 | 100 | 0 (code 100) | 100 (str 100) | 100 |
| python3.11 | 3.11.18 ¹ | 100 | 99 | 100 | 100 (str 100) | 0 (str 94) | 0 (str 100) | 95 | 100 | 100 | 100 (code 100) | 100 (str 100) | 100 |
| python3.12 | 3.12.3 | 98 | 99 | 100 | 100 (str 100) | 0 (str 100) | 0 (str 100) | 96 | 100 | 100 | 100 (code 100) | 100 (str 96) | 100 |
| python3.13 | 3.13.18 | 100 | 100 | 100 | 100 (str 100) | 0 (str 100) | 0 (str 100) | 99 | 100 | 100 | 100 (code 100) | 100 (str 100) | 100 |
| python3.14 | 3.14.10 | 100 | 100 | 100 | 100 (str 100) | 0 (str 100) | 100 (str 100) | 100 | 100 | 100 | 100 (code 100) | 98 (str 100) | 100 |

All values are out of N = 100. Every row also had 100/100 live controls decoded.

¹ 3.11 was added afterwards. It ran in its own dump (`m311`, t0 only; `results/E2r311_*`) using deadsnakes 3.11.18 and the bundled 3.11.14 table (same-minor fallback). A 3.11.18 table generated later was identical to the 3.11.14 one.

## Why some cells are 0, and what still recovers them
These cells are 0 because of what CPython's deallocators overwrite. They are not caused by the scanner.

| Case | What the deallocator overwrites | Evidence that survives |
|---|---|---|
| **list** (all versions) | `ob_item` is a separate `PyMem_Malloc` array. Freeing it puts the pymalloc free link into its first word, which is item 0 (the marker). | The list header (`len=3`) and items 1..n survive. The marker str is recovered separately (str 100). |
| **tuple** ≤ 3.13 | The tuple free list links through `ob_item[0]`, so `[0]` points to the next tuple. A full `gc.collect()` later returns the tuples to pymalloc. | The marker str is recovered (str 100). In 3.14 the generic `_Py_FREELIST` links through the first word (`ob_refcnt`), so item 0 survives and the score is 100. |
| **float** ≤ 3.13 | `float_dealloc` links the free list through **`ob_type`** (`Py_SET_TYPE(op, free_list)`), so the type pointer is gone. | `ob_fval` is intact. The scanner recognises these blocks structurally: a link to the start of another block in a float-sized pool, and `ob_refcnt` 0 or freed. They are reported as `float … (free-list linked)` and give 95–99/100 (3.11.18: 95, `E2r311`). The misses have not been analysed; the chain end (NULL link) is one expected cause. |
| **func** 3.10 | `func_clear` uses `Py_CLEAR` on every field, including `func_name` and `func_code`. | The function shell is found (type `function`) but is anonymous. Its code object is freed separately and recovered (code 100). In 3.12+, `func_clear` resets `func_name` to `""` but keeps `func_code`, so the name comes from `co_name`. |

## Scanner details that mattered (found during this experiment)
1. **GC header offset.** GC-tracked objects (list, tuple, dict, function, instances) are allocated with a `PyGC_Head` in front of the `PyObject`. Managed-dict types on 3.11+ also have a two-pointer pre-header. The object header is therefore at block offset 16 or 32, not 0. Both sizes come from the offset tables (`gc_object.head_size` / `managed_preheader`, generated with `sizeof(PyGC_Head)`). For these objects the clobbered first word is `gc_next`, so the whole object survives.
2. **Liveness.** Live versus dead is decided from `ob_refcnt` at the object header, not from the first word of the block.
3. **Partial pools.** A pool is read page by page. A never-touched or paged-out page now skips only its own blocks. Before this, a single unreadable 4 KiB page dropped the whole 16 KiB pool, which explains the earlier 3.10 str control at 52/100.
4. **Scenario bug in the first run.** The first E2 run (dumps `e2_t0` and `e2_t10m`) kept the deleted floats and ints referenced from the ground-truth dict. Those numbers are invalid and were superseded by the `e2r_*` run.

## Takeaways
- On idle processes, freed small objects survive essentially completely and for at least 10 minutes. This holds for str, bytes, code, dict, int and user instances on every tested version.
- E1 showed that heavy allocation churn erases such residue within seconds (LIFO reuse). The time and churn axis for E2 remains to be measured.
- What is lost is decided by version-specific deallocator behaviour, not by pymalloc. That makes the per-version tables above a direct guide to what an analyst can expect.

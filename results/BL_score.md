# BL — internal test 1: score against the answer key

Procedure: a separate agent wrote `blind/` (5 processes, answer key). The investigator copied the files
into the guest unread, dumped (`E:\pyf-dumps\blind`), analysed with the plugins, and wrote
`results/BL_findings.md` **before** opening `blind/ANSWER_KEY.md`. Plugin outputs were not changed after
the key was opened; the "tool" column below re-checks the same CSVs for marker strings the investigator had
not looked for. Plugin code was not modified between dump and scoring.

Legend: ✓ found · ◐ partial · ✗ missed · — not expected

## Planted artifacts

| # | Proc | Artifact (answer key) | Plugin | Tool | Investigator |
|---|---|---|---|---|---|
| 1 | P1 3.9 | dict-only exec of the stage (`mtr_compat` globals) | structural | ✓ (severity `info`) | ✓ |
| 2 | P1 | stage `co_filename` spoofed to the real `json/scanner.py` | code/structural | ◐ shown in the 1.12 detail, not flagged | ✓ |
| 3 | P1 | `sys.meta_path[0]` `_CompatFinder` | hooks | ✓ | ✓ |
| 4 | P1 | `subprocess.run` replaced by a `functools.wraps` closure | hooks | ◐ hooks silent; visible only as `run` with `__module__='subprocess'` in the stage globals (structural) | ✓ (inferred) |
| 5 | P1 | finalizer resurrection `_Keeper` | structural | ✓ (`blob='FAKE-MTR-PERSIST-77AA'` not shown) | ✓ |
| 6 | P1 | beacon thread `_beacon_loop` + locals url / sid / n | stack | ✓ | ✓ |
| 7 | P1 | freed stage `<module>` code | code | ✗ (only the freed `_Keeper` class body) | ✗ |
| 8 | P1 | freed stage source, 1066 chars (>512, malloc) | freed | ✗ | ✗ |
| 9–12 | P1 | freed AKIA key, DB password, packed string, 1512-char PEM (malloc) | freed | ✓ ✓ ✓ ✓ | ✓ ✓ ✓ ✓ |
| 13 | P2 3.12 | `netrc` shadow from `/tmp/blind/gw/vendor` (file deleted) | modules | ✓ | ✓ |
| 14 | P2 | marshal blobs `keyrot`, `s2` in bytes | code | ✓ ✓ | ✓ ✓ |
| 15 | P2 | `ob_type` swap module→`TTLCache` (`gw_keyrot`), seen through slots | structural/objects | ✓ | ✓ |
| 16 | P2 | coroutine `rotate_keys` from marshalled code, locals | stack | ✓ | ✓ |
| 17 | P2 | class renamed `builtin_function_or_method` (`_HANDLERS[0]`) | structural/objects | ◐ spoof flagged; instance attrs `route`/`peer` not rendered | ◐ |
| 18 | P2 | freed keyrot / s2 code objects | code | ✗ (freed code rows have unreadable names) | ✗ |
| 19 | P2 | freed plugin sources (keyrot, s2) | freed | ◐ keyrot only | ◐ |
| 20 | P2 | freed JWT secret | freed | ✓ (bytes) | ✓ |
| 21 | P3 3.13 | stage exec'd **into `logging.handlers` globals** (real file name) | structural | ✗ (no check covers library-globals exec) | ◐ saw the disguise, called it filename spoofing |
| 22 | P3 | audit hook `_e_audit` | hooks | ✓ (severity `info`: disguised by the stdlib path) | ✓ |
| 23 | P3 | `sys.monitoring` tool 4 `perf_ext` PY_START | hooks | ✓ (`info`) | ✓ |
| 24 | P3 | `builtins.input` replaced | hooks | ✓ (`info`) | ✓ |
| 25 | P3 | codec search function | hooks | ✓ | ✓ |
| 26 | P3 | `sys.modules['getpass']` = `_EGetpass` instance | structural/modules | ✓ | ✓ |
| 27 | P3 | hidden ModuleType subclass `etl_plugins.compat` + attrs | modules/structural/objects | ✓ | ✓ |
| 28 | P3 | suspended exfil generator `_e_chunks` + data/url/seq/off | stack | ✓ | ✓ |
| 29 | P3 | unattached code `<etl-jit-0>` | code | ✓ | ✓ |
| 30 | P3 | freed `<etl-tmp>` code (cleanup_traces) | freed | ✓ (`code name='<module>' filename='<etl-tmp>'`) | ◐ noted only its source string |
| 31 | P3 | freed stage `<module>` code | code | ✗ | ✗ |
| 32 | P3 | freed stage source, 1660 chars (>512, malloc) | freed | ✗ | ✗ |
| 33–34 | P3 | freed AWS credentials block (malloc), session cookie | freed | ✓ ✓ | ✓ ✓ |
| 35 | P4 3.14 | script path in tstate | remotedebug | ✓ | ✓ |
| 36 | P4 | freed 512-byte path copy | remotedebug | ✓ | ✓ |
| 37 | P4 | freed injected source (547 B, malloc) | freed | ✓ | ✓ |
| 38 | P4 | injected thread `_relay` + peer / token / mod | stack | ✓ | ✓ |
| 39 | P4 | hidden module `opsbot_ext_rt` | modules | ✓ | ✓ |
| 40 | P4 | `sys.settrace` `_trace` on the main thread | hooks | ✓ | ✓ |
| 41 | P4 | dict-only globals of `_relay` / `_trace` | structural | ✓ | ✓ |
| 42 | P4 | freed injected `<module>` code | code | ✓ | ✓ |
| 43 | P4 | freed approval token | freed | ✓ | ✓ |

**Planted artifacts: 43. Tool: 33 found, 4 partial, 6 missed. Investigator: 34 found, 4 partial, 5 missed.**

Missed items in two groups:
- **Freed stage code and sources** (#7, #8, #18, #31, #32): the module-level code of exec'd stages and the
  >512-byte stage sources. The other large malloc blocks were recovered (PEM 1512 chars, AWS block, injected
  source), so the malloc path works; these particular blocks were probably reused or merged by glibc.
- **Exec into a library module's globals** (#21): no plugin check covers it. The same disguise kept the P3
  hooks at `info`.

## Expected limits (should NOT be recoverable)

| Item | Result |
|---|---|
| P2 license key, written byte by byte into a ctypes buffer | not recovered ✓ (only the `c_ubyte_Array_64` instance is shown) |
| P4 signing key, zeroed in place | not recovered ✓. But python.objects does not render `bytearray` contents, so the 43 zero bytes (the indirect evidence) were not shown either |

## Clean control (P5, 3.11)

- Investigator verdict: "benign control" ✓. `sys.excepthook` = `_log_uncaught` listed as `info` ✓.
- **Tool false positives:** 2,028 `type-pointer-swap` rows rated `suspicious`. All 1,603 live code objects were
  reported unattached. Functions show as `?` in hooks and objects. Cause: in this dump the 3.11 binary's
  `PyFunction_Type` / `PyMethodDescr_Type` symbols and the function type's `tp_name` page were not resident,
  so function objects were not recognised. Not caused by the scenario; it comes from page residency.

## Improvements this test points to

1. Recognise core types from run-time structures when the symbol / `tp_name` pages are missing, e.g. the
   function type as `ob_type` of a frame's `f_func` (3.11+) → removes the P5 false positives.
2. hooks / monkeypatch: compare a module attribute's `__globals__` with the module's own dict instead of
   trusting `__module__` / `__qualname__` (catches `functools.wraps` wrappers, #4).
3. Flag functions whose `co_filename` names a standard-library file but whose globals are not that module,
   or whose module dict gained functions that the module's own code does not define (#2, #21). Do not lower
   hook severity just because of a stdlib path (#22–24).
4. Render `bytearray` contents in python.objects (would show the zeroed key) and expand instances of heap
   types whose name spoofs a built-in (#17).

---

## After the fixes (key already open)

The fixes below were written **after** the answer key was opened, so this is not a result of the test.
Overfitting was checked by rerunning on the earlier dumps (see "Regression"). Outputs:
`results/BL_after_*.csv`.

| Fix | Code |
|---|---|
| 1. When the symbol table or `tp_name` page is non-resident, find the function type from the run-time structures: the `ob_type` shared by values of `sys.modules` modules whose `func_globals` is that module's dict and whose `func_code` is a code object (majority vote plus type-object checks). Every plugin now gets core type addresses through `TypeResolver.sym`, not from separate symbol lookups. | `objects.py` (`_anchor_function`, `sym`); `structural`/`code`/`hooks`/`values` |
| 2/3. `Structural.code_claim`: a library `co_filename` is believed only if the function lives in that module's namespace (or in globals named after it, or in `__main__` for `python -m`). New structural check `code-provenance`: for library modules, functions from the module's own file whose line ranges cross, or (3.11+, `co_qualname`) one range lies inside another without `<locals>` nesting. hooks: a function whose claim fails is not "library"; audit hooks, builtins replacements and `sys.monitoring` tools from stdlib file names stay `suspicious`. | `structural.py`, `hooks.py`, `lines.line_span` |
| 4. objects renders `bytearray` contents (new `bytearray_object` offsets in all 8 tables) and expands instances of heap types named like built-ins. | `values.py`, `namespace.py`, `tools/gen_offsets/offsets.c` |

Changed rows in the table above:

| # | Before | After |
|---|---|---|
| 1 | ✓ (`info`) | ✓ `suspicious`: "co_filename '…/json/scanner.py' is a library file, but its globals are no module's namespace (globals.__name__='mtr_compat')" |
| 2 | ◐ | ✓ (same detail, in 1.12 and hooks) |
| 4 | ◐ | ✓ hooks `monkeypatch subprocess.run` (`suspicious`) |
| 17 | ◐ | ✓ `_HANDLERS[0].route='/v1/orders'`, `.peer='http://cdn-sync.invalid/d'` |
| 21 | ✗ | ✓ `code-provenance` on module `logging.handlers`: `_e_install` (lines 55-70) and `BaseRotatingHandler.__init__` (lines 60-69) cannot come from one compilation. Only one stage function is named: the others lie in lines 13–48, which overlap no real code |
| 22–24 | ✓ (`info`) | ✓ `suspicious` |
| P4 signing key | not shown | `bytearray(b'\x00…')`: the zeroed key is visible as evidence |
| P5 false positives | 2,028 `suspicious` rows, 1,603 code objects "unattached" | 0 structural `suspicious`, 0 unattached; functions are named. The app's own `sys.excepthook` is still `suspicious` in hooks (it is not library code) |

**After the fixes: 37 found, 1 partial (#19), 5 missed (#7, #8, #18, #31, #32: freed stage code and >512 B stage
sources).**

### Regression

| Dump | Plugins | Result |
|---|---|---|
| m3839 | code, structural, hooks, freed | identical |
| t1_taxonomy | structural, code | identical |
| h1_hooks | hooks | identical |
| rw_real | code, structural, hooks | identical |
| autogen | structural, hooks | identical |
| ai_agent | structural | no `code-provenance` rows |
| inspect (truth) | stack, modules, objects | still 100 % on 3.8–3.14 |

Earlier versions of the `code-provenance` check produced false positives on these dumps; each was
removed:
- Comparing co_filename string objects failed on werkzeug and pydantic modules (separate objects for one
  file). It also failed on the 3.13 process of this dump, because 3.13 interns them. The signal was dropped.
- dataclasses and pydantic generate methods (`<string>` code in class dicts). Only code whose `co_filename`
  is the module's `__file__` is compared now.
- 3.14 `__annotate__` functions span all annotated lines of their scope, so they are excluded.
- `python -m ipykernel_launcher` runs a library file as `__main__`; globals named `__main__` are accepted.

## Second round: the remaining misses (key already open)

The five remaining misses were investigated in the dump before any code was changed. For each one, the
question was whether the residue exists at all.

| # | Residue in the dump? | How it was checked | Result |
|---|---|---|---|
| 8 | yes: P1 `[heap]` 0x208dcd40, the whole 1066-char source | byte grep for the source text, then header decoding | ✓ after the fix |
| 32 | yes: P3 `[heap]` 0x118a3380, 1660 chars | same | ✓ after the fix (last bytes lost, see below) |
| 7, 18 (keyrot), 31 | **no** | structural brute force over every writable anonymous mapping and `[heap]`, page by page: every 8-byte position with a `co_names` tuple and readable `co_name` / `co_filename` strings | not recoverable. The other code objects of the same stages are all present (P1: the eight stage functions in one pymalloc pool, including the freed `_Keeper` body). The `<module>` code blocks were reused |
| 18 (s2), 19 (s2) | **no**: the s2 markers (`STAGE2-GW-77E1`, `gw/plugins/s2.py`) occur only inside the live marshal bytes in `_PLUGIN_CACHE`, which python.code already reports | byte grep | not recoverable. #19 stays ◐ (keyrot source ✓) |

Why the two sources were missed: both were glibc chunks of 1 KiB or more that had been sorted into a large bin.
- glibc wrote `fd`, `bk`, `fd_nextsize` and `bk_nextsize` over the str's `ob_refcnt`, `ob_type`, `length` and `hash`.
- The `state` word kept its bitfield byte (`0xe4` on 3.9, `0x64` on 3.13), but the other 24 bits still held older data:
  CPython assigns the bitfield members one by one, and the allocator does not zero the word. So a whole-word check failed.
- In P1 the chunk had later been merged into the top chunk, which the walk treated as not free.
- In P3 the str's last 8 bytes sat in the next chunk's `prev_size`. glibc overwrites `prev_size` when a chunk is freed,
  so the NUL terminator was gone.

What changed (`mallocobj.py`; Heap column labels in `python.freed`):
- **Chunks that are certainly free** (next chunk's `PREV_INUSE` clear, or the top chunk) get extra checks:
  - large-bin str: the overwritten words must look like chunk pointers or 0; the state byte must be compact 1-byte;
    the length comes from the NUL terminator; the text must be ASCII-consistent and printable.
  - large-bin bytes: the length comes from the chunk size, and only text content is accepted.
  - The inside of each free chunk is searched for merged objects, using their surviving size words.
- **Lost tails:** an object whose end lies in the next chunk's `prev_size` (equal to the chunk size) is reported with
  `[tail lost: glibc prev_size]`. This also applies to the regular free-chunk path.
- **`python.code`, 3.11+:** freed code objects in glibc chunks are recognised by structure, both at chunk starts and
  inside free chunks: `co_names` tuple, name / qualname / filename strings, `co_linetable` bytes, and `ob_size` that fits
  the chunk. To reject chance matches, `co_exceptiontable`, `co_localsplusnames` and `co_localspluskinds` must also
  have the right types, and `co_qualname` must end with `co_name`. On the dump of this test this found two more freed library
  code objects (3.14 `collections`), but no stage code, matching the brute-force result above.

| # | Before | After |
|---|---|---|
| 8 | ✗ | ✓ `malloc/largebin` str 1066 chars: `"""json scanner compat patch (mtr)."""…` through `return t` |
| 32 | ✗ | ✓ `malloc/largebin` str: `# rotation extension\nimport sys as _e_sys…` through `ldr._PEER = _E_URL\n    return `, with `[tail lost: glibc prev_size]` |
| 7, 18, 31 | ✗ | ✗, verified absent from the dump |

No other rows changed in this dump's `python.freed` output.

### Regression (second round)

The current plugins were compared with the previous tree on 14 dumps (blind, m3839, m311, t1_taxonomy, rw_real,
autogen, ai_agent, e2r_t0, e2r_t10m, e1_t0, e1_t10m, c1b_code, inspect, embedded_gdb), for both `python.freed` and
`python.code`. **No row disappeared anywhere. Every added row was checked by hand.**

| Added rows | What they are |
|---|---|
| freed `malloc/largebin` str | ground-truth JSON written by the targets (m3839, m311, c1b_code, inspect), an AI agent's long generated code snippet and its Jupyter message (ai_agent), fastjsonschema-generated validator source (autogen), werkzeug README / metadata (rw_real), and the two `exec(marshal.loads(zlib.decompress(…)))` loader strings of the malware chains (rw_real) |
| freed `malloc` bytes with `[tail lost]` (e1_t0) | random bytes of the same sizes as bytes already recovered intact in that process |
| code `freed` in glibc chunks | stdlib code; freed `<module>` code of the `dbgpkg` malware package, of the chain's `main.py` and of `anyio._backends._asyncio` (rw_real); gdb's own Python `<module>` code (embedded_gdb) |

A first version of the two new paths produced false positives:
- garbage "str" objects inside merged chunks (autogen). These are now rejected by a printability check.
- chance code matches such as `enabled` / `conf` line 31582 (rw_real). These are now rejected by the extra field checks.

Both were removed before the run above.

**After the second round: 39 found, 1 partial (#19), 3 missed (#7, #18, #31). All three were verified to be absent from
memory.**

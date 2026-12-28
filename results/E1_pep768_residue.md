# E1 — PEP 768 (`sys.remote_exec`) injection residue, CPython 3.14.10

Plugin: `linux.python.remotedebug` (no Python debug symbols; offsets from `_Py_DebugOffsets`,
`PyBytes_Type` from `.dynsym`, pymalloc pools found by header validation).

## Mechanism (Python/ceval_gil.c, 3.14.10)
1. Debugger writes the path into `PyThreadState.remote_debugger_support.debugger_script_path[512]`
   and sets `debugger_pending_call = 1`.
2. `_PyRunRemoteDebugger` sets `pending_call = 0` but **never clears the 512-byte path buffer**.
3. It copies the buffer to `PyMem_Malloc(512)` (pymalloc size class 31), runs the script, frees the
   copy → only the first 8 bytes are overwritten by the free-list link.
4. `run_remote_debugger_script` reads the file into a `bytes` object, runs it with `PyRun_String`,
   frees the bytes → for small scripts a pymalloc block keeping `ob_type`/`ob_size`/full text.

## Setup
- Guest Ubuntu 24.04 (6.8.0-147), `/usr/bin/python3.14` (3.14.10, deadsnakes), user `pyf`, ptrace_scope 0.
- Targets: `scenarios/e1_target.py` — idle (sleep loop) or churn (random `bytes` of every pymalloc
  size class, bounded pool with random eviction). Injector: `scenarios/e1_inject.py` writes a benign
  229-byte script (fake C2 URL / fake key into `__main__`), `sys.remote_exec`, waits, **deletes it**.
- Dumps: VMware suspend (`.vmem`+`.vmss`), first dump ≈ 30 s after injection (suspend latency).
- Ground truth: `results/E1_truth.txt` (run A), `results/E1b_truth.txt` (run B).
- Raw plugin output kept: run A at t ≈ 30 s (`e1_t0`): `results/E1_t0_remotedebug.csv`, recovered sources in
  `results/E1_t0_sources/` (byte-identical to the truth, 229 B each); non-injected control `embedded_gdb` with
  `--sources`: `results/E1_embedded_gdb_sources.csv` (header only, 0 rows). Regenerated 2026-12-17 with the current
  plugin. The other run A/B dumps were deleted to free disk space; their rows below come from the runs at the time.

## Results

Run A (churn targeting only a few size classes — none of 272/512):

| Target | t | tstate path | freed 512-B path copy | freed source (bytes) |
|---|---|---|---|---|
| idle | 30 s / 1 min / 10 min | ✅ / ✅ / ✅ | ✅ / ✅ / ✅ | ✅ exact 229 B / ✅ / ✅ |
| churn (classes ≠ 272, 512) | 30 s / 1 min / 10 min | ✅ / ✅ / ✅ | ✅ / ✅ / ✅ | ✅ exact / ✅ / ✅ |

Run B (churn across all size classes):

| Target | allocations/s | t ≈ 30 s | t ≈ 1 min | t ≈ 10 min |
|---|---|---|---|---|
| idle | ~0 | path ✅ · copy ✅ · source ✅ | ✅ ✅ ✅ | ✅ ✅ ✅ (source exact) |
| churnlow | ~400 | path ✅ · copy ❌ · source ❌ | ✅ ❌ ❌ | ✅ ❌ ❌ |
| churnhigh | ~40 000 | path ✅ · copy ❌ · source ❌ | ✅ ❌ ❌ | ✅ ❌ ❌ |

Recovered sources were compared byte-for-byte with the ground truth: **exact** in every ✅ case.
No false positives: every `freed-copy` / `freed-source` row in all dumps was a true injection artefact,
and the non-injected dump `embedded_gdb` (four idle 3.14 / 3.14t processes) produces **zero rows even
with `--sources` forcing the freed-source scan**.

## Findings
1. **The thread-state path buffer is durable**: present in every dump, for every workload, until the
   next `remote_exec` overwrites it. `pending=0` + non-empty path ⇒ a script *was executed* in this
   thread; `pending=1` ⇒ injection requested but not yet run.
2. **Freed residue (path copy, full script source) survives on idle processes** for at least 10 min,
   because pymalloc does not scrub freed blocks; recovery is byte-exact.
3. **Freed residue is fragile under allocation churn**: pymalloc reuses the most recently freed block
   of a size class first (LIFO free list), so a few hundred allocations per second destroy it within
   30 s. The path in the thread state still names the (deleted) script.
4. `remote_debug=1` in the interpreter config shows the feature was enabled
   (`-X disable_remote_debug` / `PYTHON_DISABLE_REMOTE_DEBUG` would set 0).

## Limits / next
- Scripts larger than ~479 bytes are read into a `bytes` object > 512 B → system malloc, not pymalloc
  (glibc chunk recovery would be needed).
- Free-threaded builds (3.14t) use mimalloc → freed scans skipped; tstate path still reported.
- Measure time-to-overwrite at finer granularity (SIGSTOP the target right after injection
  to separate acquisition latency from churn).

# R1 — linux.python.runtime on the baseline matrix

> **3.8 / 3.9:** validated on real dumps in `results/M3839_py38_39.md`; same outcome as the versions in this report.

Dump: `E:\pyf-dumps\embedded_gdb\embedded_gdb.vmem` (Ubuntu 24.04, kernel 6.8.0-147-generic, 2 GiB).
Ground truth: `results/baseline_truth.txt` (written by each target from `/proc/<pid>/task`) + gdb pid 8363.
Raw output: `results/runtime_embedded_gdb.csv`. Run time ≈ 16 s on the host.

| PID | Interpreter | Linking | Version found | Method | Threads (found / truth) | TID source | Match |
|---|---|---|---|---|---|---|---|
| 7333 | /usr/bin/python3.10 (deadsnakes) | libpython in executable | 3.10.22 | dynsym+table | 7336,7335,7333 / 7333,7335,7336 | fsbase | ✅ |
| 7339 | /usr/bin/python3.12 (Ubuntu) | in executable | 3.12.3 | dynsym+table | 3/3 | tstate+fsbase | ✅ |
| 7345 | /usr/bin/python3.13 | in executable | 3.13.18 | debug_offsets | 3/3 | tstate+fsbase | ✅ |
| 7351 | /usr/bin/python3.14 | in executable | 3.14.10 | debug_offsets | 3/3 | tstate+fsbase | ✅ |
| 7357 | /usr/bin/python3.13t | in executable | 3.13.18 free-threaded | debug_offsets | 3/3 | tstate+fsbase | ✅ |
| 7363 | /usr/bin/python3.14t | in executable | 3.14.10 free-threaded | debug_offsets | 3/3 | tstate+fsbase | ✅ |
| 7369 | uv cpython-3.10.22 | in executable (PIE) | 3.10.22 | dynsym+table | 3/3 | fsbase | ✅ |
| 7375 | uv cpython-3.12.16 | in executable | 3.12.16 | dynsym+table | 3/3 | tstate+fsbase | ✅ |
| 7381 | uv cpython-3.13.18 | in executable | 3.13.18 | debug_offsets | 3/3 | tstate+fsbase | ✅ |
| 7387 | uv cpython-3.14.10 | in executable | 3.14.10 | debug_offsets | 3/3 | tstate+fsbase | ✅ |
| 8363 | gdb (embeds Python) | **shared** libpython3.12.so.1.0 | 3.12.3 | dynsym+table | 1/1 Python thread | tstate+fsbase | ✅ |

**11/11 processes, 31/31 Python threads correct.** No Python debug symbols used.

Observations
- Every interpreter in this matrix (Ubuntu, deadsnakes, uv/python-build-standalone) carries libpython
  inside the executable even though `sysconfig Py_ENABLE_SHARED=1`; the shared-libpython case is
  covered by embedders (gdb). → "static vs shared" matrix axis = "interpreter binary vs embedder".
- ≤3.10 has no `native_thread_id`; `PyThreadState.thread_id` (pthread_t) equals the kernel
  `task->thread.fsbase` on x86-64 glibc, so the Linux TID is recovered from kernel state. For 3.11+
  both sources agree on every thread (a disagreement is reported as `MISMATCH`).
- Patch version for 3.10 (no `Py_Version`) recovered from `PY_VERSION` strings in the image (majority vote).

## Addendum: CPython 3.11 (dump `m311`)
`/usr/bin/python3.11` (deadsnakes 3.11.18) was found by `dynsym+table` with the bundled 3.11.14 table (same-minor fallback). A 3.11.18 table generated afterwards is identical.
All threads map to the right Linux TIDs via tstate `native_thread_id` + `fsbase`:
- baseline target: 3/3 (2833, 2837, 2838)
- E2 target: 1/1
- code target: 2/2, including the worker thread
Raw output: `results/R1_311_runtime.csv`.

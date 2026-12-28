# FP2: eight more ordinary programs (false positives only)

**Result: 50 `suspicious` rows, all false positives, in 10 of 13 Python processes** (`structural` 47, `hooks` 3).
Of the eight programs, only the pandas job has none.

**After two changes to `structural` that this test led to: 27 rows in 6 of 13 processes.** That number is not an
independent result, because the rules were changed with these programs in view. See
[After the change](#after-the-change).

The first application corpus ([RW](RW_realworld.md)) had 35 rows in 3 of 8 processes (7 rows since `hooks` joins equal ones). It contained mostly web servers. This
second one was chosen for packages that were not covered, and the result is worse: more programs are affected, and there
are causes that RW did not show.

## Rules, fixed before the dump was analysed

- The plugins were not changed for this test. All numbers up to "After the change" are from the unchanged plugins.
- Every `suspicious` row of `python.structural` and `python.hooks` in these processes, children included, counts.
- The result is published as it came out.

## Programs

Linux guest, 2026-12-25, current PyPI versions, one virtual environment each. All traffic stayed on 127.0.0.1.
Versions: `FP2_packages.txt`. Scripts: `scenarios/apps/more_apps.py`, `lab/guest/more_apps_run.sh`.

| Program | Python | What it did |
|---|---|---|
| Celery 5.7.0 worker + pool child | 3.10 | took three tasks from a filesystem broker |
| SQLAlchemy 2.1.10 | 3.14 | ORM queries on SQLite in a loop |
| pandas 3.1.2 | 3.13 | CSV, merge, groupby, rolling window in a loop |
| scikit-learn 1.10.0 | 3.12 | trained a pipeline, predicts in a loop |
| boto3 1.42.97 | 3.9 | S3 calls to a local HTTP server |
| Scrapy 2.20.0 (Twisted 26.10.0) | 3.11 | crawled a local HTTP server |
| Gunicorn 27.0.1 + Flask, master + worker | 3.13 | answered requests |
| ansible-core 2.21.7, controller + worker + module process | 3.12, 3.14 | ran a playbook on localhost |

The 13th process is the local HTTP server itself (standard library only, 0 rows).

**Dump:** `fp2_apps`, 2 GB. Processes of an earlier test were still running in the guest; they were not analysed (`--pid`).
**Score:** `tools/fp_score.py`, output in `FP2_score.txt`, which lists every row.

## Per process

| Program | `structural` | `hooks` |
|---|---|---|
| Celery worker / pool child | 9 / 9 | 0 / 0 |
| Scrapy | 12 | 0 |
| Ansible controller / worker / module process | 1 / 1 / 6 | 0 / 0 / 3 |
| Gunicorn master / worker | 0 / 4 | 0 / 0 |
| scikit-learn | 3 | 0 |
| SQLAlchemy | 1 | 0 |
| boto3 | 1 | 0 |
| pandas | 0 | 0 |
| local HTTP server | 0 | 0 |

A forked child inherits its parent's objects, so the nine rows of the Celery child repeat those of the worker, and the
one row of the Ansible worker repeats that of the controller. Without these repeats there are 40 rows.

## Causes

| Rows | Check | Cause |
|---|---|---|
| 24 | `dict-only-execution` | Libraries that build functions with `exec` in a private namespace: Celery (task signature), Werkzeug (routes), Jinja2 (a template compiled from a string), SciPy (`_parse_args`), SQLAlchemy (attribute setter), Ansible (dataclass `__post_init__`), and `getvalue`/`getraw` property code in the Celery processes. The same mechanism as in RW. |
| 22 | `namespace-substitution` | Libraries that put something other than the expected module into `sys.modules`: Twisted (`_ModuleProxy`, the reactor object), cffi extensions (`_openssl.lib`, `_cares.lib`), Celery's compatibility modules, the `six.moves` copy in urllib3. **New: RW had no such row.** |
| 3 | `monkeypatch` | Ansible's module process keeps old names for renamed functions (`json_dict_bytes_to_unicode` is `container_to_text`), and its code is in a temporary `.zip`, not in an installed package. |
| 1 | `code-provenance` | Twisted defines the class `XLock` inside a function but declares its name `global`. The check reads this as two overlapping pieces of source. This is an error in the check. |

The causes in the first row are named from the function names, file names and namespace keys in the output.

## What it means

- `suspicious` marks a row to look at. It is not a verdict, and on real applications an analyst must expect some rows that
  belong to a library. On this corpus the most in one process was 12.
- The mechanisms are the same ones that malware uses: `dbgpkg` also puts a proxy into `sys.modules`. An exception for
  a library name would hide a module that uses that name, so there is none.

## After the change

Changed on 2026-12-26, in `plugins/pyforensics/structural.py`. Neither change names a library.

1. **An object that a package registers under a name of its own is `info`.** The row is still printed and gives the reason.
   All of this must hold:
   - the object's class, or a base of it, belongs to an installed or stdlib module of the *same* package as the name in
     `sys.modules`;
   - the class is really in that module's namespace (`__module__` alone is only a claim);
   - every function of the class was compiled from a library file.

   A second case covers cffi: the object has a static C type, and the parent C extension module holds it under that name.
2. **`code-provenance` accepts nested code by the compiler's own record.** If the inner code object is among the
   constants of the outer one, both come from one compilation, whatever the qualified name says.

| | Before | After |
|---|---|---|
| `structural` rows | 47 | 24 |
| `hooks` rows | 3 | 3 |
| Processes with a row | 10 of 13 | 6 of 13 |

The 24 rows that remain in `structural` are the functions made with `exec`. Output: `FP2_after_structural.csv`,
`FP2_after_hooks.csv`, `FP2_after_score.txt`.

On the same day `hooks` got a display change: functions of one module that were made at the same place and have bytecode of
the same size are one row, which names each of them. It joins some `info` rows here, and none of the three `suspicious` ones.

**What did not change.** `structural` was run again on the other dumps: the techniques (3.8–3.15, Linux and Windows), the
loading chains with the first applications, both AI agent tests, the incident images and the images of the two internal and two blind tests.
Every row is the same as before. `dbgpkg` is still `suspicious`: its proxy stands in for `requests` and `socket`, which are
not its own names. The unit tests in `tests/test_origin.py` cover a proxy for another package's module, a false
`__module__`, and methods compiled from a string.

**The cost.** A malicious package that is installed normally and puts an object under *its own* name now gets `info`
for that row, like its other code (see the installed-package limit in [RW](RW_realworld.md)).

## Limitations

One dump, one version of each package, small programs written for the test or taken from the packages' command lines.

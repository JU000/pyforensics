# RW: published Python malware loading chains and real applications (CPython 3.8–3.14 in this run)

**Result:**
- **Malware loading chains: 7 of 9 processes flagged, 2 listed as `info` only.** The corpus re-creates 5 published
  families, run on 3.8–3.14. The two that are only listed are both fshec2.
- **Real applications: 7 suspicious rows in 3 of 8 processes,** down from 2,440 in the first run.
  - The rows come from 2 mechanisms, which are explained below.
  - Until 2026-12-26 this was 35 rows. `hooks` now joins functions that were made at the same place in one module: 28 rows
    fewer, with the same functions named in the output and the same three processes.
  - The fixes that removed the rest are general: they are not tuned to our PoCs. The regressions on T1, H1, C1 and M3839 are unchanged.

**Correction, 2026-12-24.** This report used to say 9/9. Two of our test programs (`cookiezlog`, `fshec2`) compile their
own payload, so their process also holds a copy of its code that no real sample would leave. For fshec2 the detection
rested only on that copy (the `unattached` rows). The module that was really loaded is found at its exact address, by
`structural` ("module object not registered in sys.modules") and by `modules --hidden`, but as `info`. For cookiezlog the
detection stands: `structural` flags the running functions at their exact addresses. `code` rows no longer count in
the score.

This answers two questions the controlled experiments (T1, H1, C1) could not:
1. Do the plugins catch the way *real* Python malware loads its code?
2. Do they stay quiet on ordinary Python applications?

## Corpus

### (1) Malware loading chains
No real malware was used.
- Only the **loading chain** follows the public reports: how the code is decoded, compiled, executed and where it ends up in the interpreter.
- Every payload is a harmless stand-in:
  - fake C2 `http://c2.invalid/...`
  - fake tokens
  - no network, no credential access
  - files are written only under `/tmp/pyf_real`
- Sources: `scenarios/realworld_target.py`, `scenarios/apps/pth_payload.py`, `lab/guest/real_run.sh`.

| Case | Family / report (loading chain only) | What the re-creation does |
|---|---|---|
| w4sp | W4SP stealer: Phylum / Veracode 2022, Palo Alto Unit 42 2023 | Package `__init__.py` with a far-right one-liner: `__import__('builtins').exec(__import__('builtins').compile(__import__('base64').b64decode(...),'<string>','exec'))`. Stage 1 writes a temp `.py` and starts it as a **new** Python process; the installer exits. The temp script runs `exec(zlib.decompress(...))` (stage 2: stealer functions + beacon thread). The *child* is the target. |
| cookiezlog | JFrog 2022 (PyPI `cookiezlog` and others) | setup.py `cmdclass` stand-in → `exec(marshal.loads(zlib.decompress(b'...')))` with a fresh namespace; RAM/CPU/process checks before the payload. |
| fshec2 | ReversingLabs 2023 | `__init__` → `main.py` loads `full.pyc` with importlib (`spec_from_file_location`, sourceless); the `.pyc` is deleted from disk afterwards; collector + command-polling thread. |
| dbgpkg | ReversingLabs 2025 | `__init__` replaces `sys.modules['requests']` and `['socket']` with a recording `Proxy`; sentinel file; reverse-shell stand-in thread. |
| pth | LiteLLM / TeamPCP supply-chain compromise (Snyk 2026), Hades (TuxCare, Orca 2026) | A `litellm_init.pth` in the venv's site-packages: `import os, base64; exec(base64.b64decode(base64.b64decode('...')))`. It runs at start-up of **every** process of that environment; here, a Flask app. |

Versions: w4sp 3.12 + 3.9, cookiezlog 3.10 + 3.14, fshec2 3.11 + 3.13, dbgpkg 3.14 + 3.8 (both in venvs with `requests`), pth 3.12.

### (2) Real applications (false-positive corpus)
Each application runs in its own venv (`lab/guest/apps_setup.sh`), with the current PyPI versions as of 2026-12-03. Each one was exercised with HTTP requests before the dump.

| Process | Python | Packages |
|---|---|---|
| flask39 | 3.9.25 | Flask (werkzeug, jinja2) |
| flask312 | 3.12.3 | Flask |
| aiohttp311 | 3.11.18 | aiohttp (Cython extensions, attrs) |
| fastapi314 | 3.14.10 | FastAPI + uvicorn + pydantic, a POST with model validation |
| poller38 | 3.8.20 | requests (urllib3, charset_normalizer Cython build) |
| django310 | 3.10.22 | Django `runserver --noreload`, default project |
| jupyter313 | 3.13.18 | jupyter_server, with tornado, jinja2, attrs, jsonschema, six |
| jupyter313-child | 3.13.18 | ipykernel kernel started through the REST API: pyzmq, debugpy/pydevd Cython |

The `.pth`-infected Flask app (3.12) is listed with the malware. Its findings outside the truth are the same werkzeug rows as flask312.

- **Dump:** `E:\pyf-dumps\rw_real`, one dump with 17 Python processes, all found by `python.runtime`.
- **Ground truth:** `results/RW_truth.jsonl` holds the `id()` of the stage functions, the loaded module and the Proxy objects.

## Scoring
Run `tools/rw_score.py`; the output is in `results/RW_score.txt`.

- **Malware process** is
  - **flagged** if a **suspicious** structural/hooks finding has a truth address;
  - **listed** if only an `info` finding has one.
  - `python.code` rows are printed but do not count (see the correction above).
- **Application process:** every suspicious structural/hooks row and every such code row counts as a false positive.
- Info rows never count either way.

## Results

| Case | Version | structural | code (not scored) | Result |
|---|---|---|---|---|
| w4sp (child) | 3.9.25 | `string-defined-function` ×4 (stage-2 functions, at their exact addresses) | – | flagged |
| w4sp (child) | 3.12.3 | `string-defined-function` ×4 | – | flagged |
| cookiezlog | 3.10.22 | `dict-only-execution` (stage functions) | unattached `main.py` code: the test program's own copy | flagged |
| cookiezlog | 3.14.10 | `dict-only-execution` | (same) | flagged |
| fshec2 | 3.11.18 | `module-mimic`, **`info`**: module `full` not registered in `sys.modules` | unattached `full.py` code: the test program's own copy | listed |
| fshec2 | 3.13.18 | (same) | (same) | listed |
| dbgpkg | 3.14.10 | `namespace-substitution`: `sys.modules['requests']` / `['socket']` hold a `Proxy` (both Proxy addresses) | (import residue of its `__init__`, see below) | flagged |
| dbgpkg | 3.8.20 | `namespace-substitution` ×2 | (same) | flagged |
| pth | 3.12.3 | `string-defined-function`: `collect_env`, `exfil_loop` "with the globals of stdlib module 'site' but not defined in it" | – | flagged |

`python.hooks` reports nothing for these cases, which is expected: none of these families installs an interpreter hook.

For dbgpkg, the code column only shows the `.pyc` read buffer of its own `__init__.py`, which is in `/tmp/...` and not in a library directory. That is ordinary import residue, so the detection rests on `structural`.

| Application | Python | structural susp. | hooks susp. | code evidence | info rows (struct + hooks) |
|---|---|---|---|---|---|
| flask39 | 3.9 | 2 | 0 | 0 | 35 |
| flask312 | 3.12 | 2 | 0 | 0 | 37 |
| aiohttp311 | 3.11 | 0 | 0 | 0 | 211 |
| fastapi314 | 3.14 | 0 | 3 (31 functions) | 0 | 100 |
| poller38 | 3.8 | 0 | 0 | 0 | 118 |
| django310 | 3.10 | 0 | 0 | 0 | 45 |
| jupyter313 | 3.13 | 0 | 0 | 0 | 209 |
| jupyter313-child | 3.13 | 0 | 0 | 0 | 114 |
| **Total** | | **4** | **3** | **0** | |

Since 12-23 `structural` reports functions with the same code as one row with a count (39 rows before that; no
finding was dropped).

### The remaining 7 (not hidden; listed as they are)
- **werkzeug URL builders, 2 rows (4 functions) per Flask process.**
  - werkzeug compiles each route's builder with `exec(code, {'__builtins__': ...})` under the filename `<werkzeug routing>`. This is exactly the dict-only execution pattern: the function's `__globals__` belongs to no module and its `__module__` is `None`.
  - The functions are referenced only from `Rule` instance dictionaries, which we cannot yet attribute to an owner.
  - The rows name the file `<werkzeug routing>`, so an analyst recognises them at once.
- **typing_inspection (pydantic dependency), 3 rows for 31 functions in fastapi314.**
  - `typing_inspection.typing_objects` builds `is_annotated`, `is_any`, … with `exec` into a private namespace and binds them in its own module.
  - The hooks monkeypatch check reports "function in module X whose globals are another namespace". A function an attacker `exec`s into a library module looks the same: same `<string>` file, same shape.
  - So we keep them `suspicious`. (`structural` grades the same functions `info`, as "owned by module … (site)".)

## What the first run showed, and what changed (all general mechanisms)
The first run gave 2,440 suspicious rows and missed both w4sp children. The pth "detection" in that run turned out to be one of the benign `<module>@<string>` objects below, so it was not a real detection.

1. **Code objects held by their owners.**
   - 1,536 unattached `<module>@<string>` objects were `typing.ForwardRef` / 3.14 `annotationlib.ForwardRef` caches of compiled annotation expressions, created by `compile(arg, '<string>', 'eval')`. Every package with string annotations (requests/urllib3, pydantic, …) produces them.
   - About 320 more belonged to Cython functions (`.pyx`, `<stringsource>`, `(tree fragment)`, and pure-Python-mode `.py` builds such as pyzmq).
   - `python.code` now finds **who points at** each unattached code object. It runs one multi-pattern scan of writable memory. The containing object is found through the pymalloc pool header, which gives the block start and then the object after any GC or pre-header. The plugin reports the holder's type as `held-by=`.
   - Accepted owners:
     - Cython function objects.
     - `ForwardRef`, but only for a module-level code object without nested code, i.e. a bare expression.
     - The writable data of an extension module (`.so`) in the stdlib or an installed package: Cython's static code table.
     - Anonymous native memory, for code with Cython file names (Cython module state).
   - Everything else stays `unattached` and now shows its holder, which also helps the analyst.
2. **Library paths read from the process.**
   - Before, "library" meant only `<interpreter prefix>/lib/pythonX.Y/`. A venv's site-packages counted as unknown, so every third-party re-export, monkeypatch and `.pyc` read buffer looked suspicious.
   - The new module `libpaths.py` reads these values out of memory: `sys.prefix`, `sys.exec_prefix`, `sys.base_prefix` and `sys.path`.
   - It keeps two tiers:
     - **stdlib**
     - **site**, meaning installed into this environment. This is not proof of being benign: a pip-installed malicious package lives there too, so rows say "installed third-party package".
3. **Code generated for a library.**
   - A dict-only function is graded `info`, with the owner named, if any of these holds:
     - it is stored in the namespace of a stdlib/site module or class (attrs-generated `__init__`/`__repr__`, …);
     - it was compiled from a file in those directories (jinja2 templates);
     - its `__module__` is such a module;
     - it shares globals with such a function (3.14 `__annotate__`).
   - A `ModuleType` subclass from a library (the `six.moves` lazy modules) is `info`.
   - A heap type made by `PyType_FromSpec` takes its module from the spec name (`_cython_3_x.generator`).
4. **New check, `string-defined-function` (the w4sp miss).**
   - W4SP's stage 2 is ordinary source `exec`'d into the temp script's `__main__`. Every function is attached to a real module, so there was no dict-only and no unattached code.
   - What is anomalous is that **functions compiled from a string are defined at module level of a non-library module**.
   - The check also reports functions compiled from a string that run with a library module's globals without being part of it. This is the `.pth` case: `site.addpackage()` `exec`s the line inside a function, so the payload's functions carry `site`'s globals.
   - Code generators are excluded by construction: dataclasses/attrs rename their functions to `Cls.__init__`, and namedtuple uses its own globals.
   - It reported **0 rows in all 8 applications**, and 0 in the T1/H1 controls.

All of these are triage, and the names they rely on can be forged: `__module__`, file names, holder type names and so on. The plugins never hide such rows. They are `info` with the reason given, and `python.code --all` lists every code object.

## Regression (same dumps as before, after the changes)
| Experiment | Result |
|---|---|
| T1 taxonomy, 3.10–3.14 (`t1_taxonomy`) | 7/7 on every version, control suspicious 0 (unchanged) |
| T1 on 3.8/3.9 (`m3839`) | 7/7, control 0 (unchanged) |
| H1 hooks (`h1_hooks`) | 3.10/3.11 16/16, 3.12–3.14 17/17, control 0 (unchanged) |
| H1 on 3.8/3.9 (`m3839`) | 15/15, 16/16, control 0 (unchanged) |
| C1 code (`c1b_code`), M3839 code | same reported rows as before |
| Unit tests | 32 passed (3 new: libpaths tiers, holder re-classification) |

## Limitations
- **Re-creations, not samples.**
  - The loading chains follow the reports; the payloads are stand-ins. Real samples add obfuscation layers (PyArmor, deeper nesting), but these change neither the end state in the interpreter nor where it shows up.
  - Each case was run once, on one version pair.
- **The application corpus is small.**
  - 8 processes with mainstream packages. A second set (Celery, Scrapy, Ansible, scikit-learn, pandas, …) is in [FP2_apps.md](FP2_apps.md): 50 rows in 10 of 13 processes, 27 in 6 after a rule change. Gevent-style monkeypatching and frozen apps (PyInstaller) are not covered yet.
  - gevent would show up as `info` monkeypatches from an installed package. This is by design.
- **Installed-package grading.** A malicious package installed with pip is graded "installed third-party package" when it monkeypatches or generates code. In this corpus the evidence came from other signals:
  - code compiled from a string
  - a non-module in `sys.modules`
  - unattached or marshal-loaded code
- **werkzeug builders and typing_inspection** remain as described above.

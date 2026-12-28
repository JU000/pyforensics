# IN — inspection plugins (python.stack / modules / objects) against ground truth, 3.8–3.14 (3.15: `M315_py315.md`)

Dump: `E:\pyf-dumps\inspect` (2026-12-04). Guest Ubuntu 24.04, distro / deadsnakes
interpreters 3.8.20, 3.9.25, 3.10.22, 3.11.18, 3.12.3, 3.13.18, 3.14.10, one process each.

Scenario `scenarios/inspect_target.py` (runner `lab/guest/inspect_run.sh`): a harmless
simulation. Each process holds known values and prints them as ground truth
(`results/IN_truth.jsonl`, the target's own `repr`):

- globals: a dict of str / float / int / bool / None / bytes values, a tuple with a
  negative int and `2**70`, a set;
- instances: a plain class (two instances, one with its `__dict__` materialised by
  `vars()`), a `__slots__` class with one slot left unset, a `@dataclass`, and on
  3.10+ a `@dataclass(slots=True)`;
- a worker thread blocked in `Event.wait()` with four locals;
- a suspended generator (`next()` once) and a suspended coroutine (`send(None)` on a
  custom awaitable), with their locals;
- modules: an app-directory source module, a module named like the standard-library
  `colorsys` loaded from the app directory, a module created at run time with
  `types.ModuleType` and registered in `sys.modules`, and one removed from
  `sys.modules` but kept alive.

Plugin output: `results/IN_stack.csv` (`--locals --generators`), `IN_modules.csv`
(`--hidden`), `IN_objects.csv` (`--instances --depth 4`). Scoring:
`tools/inspect_score.py` → `results/IN_score.txt`.

## Result

| Check | per version | total (7 versions) |
|---|---|---|
| objects: leaf values at their paths (exact `repr`) | 25/25 (3.8/3.9: 23/23, no `slots=True` dataclass) | 171/171 |
| objects: unset `__slots__` member not reported | 1/1 | 7/7 |
| objects: live instances per class (`--instances`) | 4/4 (3.8/3.9: 3/3) | 26/26 |
| stack: worker frame (TID, function, line) and main `<module>` line | 2/2 | 14/14 |
| stack: worker locals | 4/4 | 28/28 |
| stack: suspended generator + coroutine (function, line) | 2/2 | 14/14 |
| stack: their locals | 5/5 | 35/35 |
| modules: found with the right listed / hidden state | 4/4 | 28/28 |
| modules: kind | 4/4 | 28/28 |
| modules: tier (app) | 2/2 | 14/14 |
| modules: standard-library name from an app path (3.10+, needs `sys.stdlib_module_names`) | 1/1 | 5/5 |

Every check passes on every version. The layouts exercised differ per version:
line tables (3.8/3.9 lnotab, 3.10 PEP 626, 3.11+ PEP 657), frames (`PyFrameObject`
≤3.10, `_PyInterpreterFrame` 3.11+, tagged `_PyStackRef` slots in 3.14), generator
frame state (constants changed in 3.13), and instance attributes (dict; 3.11 managed
dict + split values; 3.12 tagged dict-or-values; 3.13+ inline values; `__slots__` via
`PyMemberDef`). All come from the offsets provider; none is written in the plugins.

## Notes

- `python.objects` expands each object once, at the first path that reaches it
  (cycle-safe, bounded). The first truth run recorded `REGISTRY[1]`, which is the
  global `AGENT2` met earlier; the scorer maps that path, and the scenario now records
  `AGENT2` directly.
- The CSV renderer escapes backslashes; the scorer undoes that before comparing
  `bytes` renderings.
- The 3.8/3.9 interpreters have no `sys.stdlib_module_names`, so the shadowing note
  is not produced there (by design, not counted).

## Also seen on earlier dumps

- AutoGen 0.7.5 (`E:\pyf-dumps\autogen`, 3.13): the thread stacks only show the
  asyncio loop; `--generators` shows the suspended `main()` coroutine with the team,
  both agents, the replayed model replies and the `TaskResult`.
- Taxonomy dump (`t1_taxonomy`, 3.10–3.14): `modules --hidden` shows 2.4 (the
  `base64` key holds a `SimpleNamespace`; the original `base64` module object is still
  alive and reported as replaced) and 2.3 (a `ModuleType` subclass kept out of
  `sys.modules`). `objects --path __main__.evil` shows the 2.1 type-swapped module
  through its claimed class's slots: slot `a` holds the module's dict, `e` its name.

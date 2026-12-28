# Results

Reports, the raw plugin output they are based on, and the ground truth. File names start with the experiment.

| Prefix | Report | Subject |
|---|---|---|
| `R1` | [R1_runtime_baseline.md](R1_runtime_baseline.md) | Finding the interpreter, 3.10–3.14 |
| `C1` | [C1_code.md](C1_code.md) | Unattached, marshalled and freed code |
| `T1` | [T1_taxonomy.md](T1_taxonomy.md) | Seven hiding techniques (our variants) |
| `T2` | [T2_taxonomy_text.md](T2_taxonomy_text.md) | The same techniques as the dissertation's text describes them |
| `H1` | [H1_hooks.md](H1_hooks.md) | Interpreter hooks |
| `E1` | [E1_pep768_residue.md](E1_pep768_residue.md) | Traces of `sys.remote_exec` |
| `E2`, `E2r` | [E2_freed_residue.md](E2_freed_residue.md) | Deleted objects |
| `IN` | [IN_inspect.md](IN_inspect.md) | Stacks, modules, object values |
| `MV` | [MV_module_files.md](MV_module_files.md) | Code in memory against the file (`modules --verify`) |
| `M3839`, `M315` | [M3839_py38_39.md](M3839_py38_39.md), [M315_py315.md](M315_py315.md) | The same tests on 3.8/3.9 and on 3.15 (`M315uv`: python-build-standalone, `M315t`: free-threaded) |
| `w22h2_all/`, `rnw_win22h2/` | [W22H2_windows.md](W22H2_windows.md) | The same tests, and renamed interpreters, on Windows 10 22H2 |
| `W10` | [W10_windows.md](W10_windows.md), [W10_ntheap.md](W10_ntheap.md) | The same tests on a preview build of Windows 10 (16184), made earlier |
| `RW` | [RW_realworld.md](RW_realworld.md) | Published loading chains, real applications |
| `FP2` | [FP2_apps.md](FP2_apps.md) | False positives on eight more ordinary programs |
| `RN` | [RN_renamed.md](RN_renamed.md) | Interpreters whose file is not called python (Linux) |
| `RNW` | [RNW_renamed_windows.md](RNW_renamed_windows.md) | The same on Windows, and interpreter DLLs that only one process uses |
| `AI`, `AG` | [AI_agents.md](AI_agents.md), [AG_autogen.md](AG_autogen.md) | AI agents that run Python |
| `final_linux/`, `final_win/` | [FINAL_linux.md](FINAL_linux.md), [FINAL_windows.md](FINAL_windows.md) | The main sample images: eight cases each, all nine plugins |
| `ir_linux2/`, `ir_win/` | [IR_linux.md](IR_linux.md), [IR_windows.md](IR_windows.md) | Incident cases; `ir_linux2` is in the sample package, `ir_win` is not (`final_win` holds the same cases) |
| `BL`, `BL2`, `BL3`, `BL4`, `BL5` | `BL*_findings.md`, `BL*_score.md` | Two internal tests (`BL`, `BL2`: written by a separate Claude agent of this project, scored by the analyst; folder and dump names keep the word "blind") and three blind tests (`BL3`, `BL4`, `BL5`: written and scored by another AI; `BL4_notes.md` and `BL5_notes.md` say what limits the scores). `BL*_after.md` are later results and not blind |
| `DF` | [DF_dfrws2025_run.md](DF_dfrws2025_run.md) | The DFRWS 2025 plugins on one of our dumps |

## Which plugin version made the CSV files

- `T1`, `H1`, `RW`, `C1`, `E1`, `E2r_t0`, `E2r311`, `IN`, `R1_311`, `runtime_embedded_gdb`, `M3839`, `M315*`, `W10`, `AI`,
  `AG` and `ir_linux2/freed.csv` were made again on 2026-12-25 with the plugins as submitted, and scored again.
- Left as they were on purpose: everything of the internal and blind tests (`BL*`, `blind*/`); `E2r_t10m_freed.csv`, because its dump
  no longer exists; `W10_ntheap_*.csv`, extracts described in `W10_ntheap.md`; and `*_markers.csv`, raw byte searches that
  do not use the plugins.
- `FP2_structural.csv` was made before two rules of `structural` were changed on 2026-12-26, `FP2_after_structural.csv`
  after it. The change alters no row in the stored `structural` output of the other experiments. `RW_hooks.csv`,
  `AG_hooks.csv` and `FP2_after_hooks.csv` are from the same day, when `hooks` began to join equal rows; the other
  `hooks` output has no such rows.
- The reports were written at the time of each experiment. Where a number in a report depends on the plugin version, the
  report says so.

## Files that are not in the repository

16 CSV files over 2.5 MB (222 MB together, mostly `freed` output) are left out. `left_out.sha256` has their names and hashes.
The scores computed from them are in the reports. `tools/run_ir.sh` and `tools/run_corpus.sh` make the plugin output again
for the images of the sample package; the images of the other experiments are not published.

Read the CSV files with `csv.DictReader(f, escapechar="\\")`: Volatility escapes quotes with a backslash.

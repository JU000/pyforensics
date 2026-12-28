# Sample memory images

**Start with `final_linux`** (0.5 GB compressed, 2 GB unpacked) and `symbols/linux`: eight cases in one image, with something
to see for each of the nine plugins. For Windows, take `final_win` (0.7 GB compressed, 4 GiB unpacked) and
`symbols/windows`: also eight cases, also all nine plugins. The other four images are optional.

Six memory images. Three show the plugins on realistic cases, most of them next to a clean control process. Three
show single techniques on many Python versions: interpreter hooks, hiding techniques, and the loading chains of
published malware next to ordinary applications.

Everything suspicious in them is a harmless simulation written for this project: fake credentials, "C2" names under
`.invalid`, no contact with other machines, no real malware.

**Incident images**

| Image | OS | Python | Cases | Write-up |
|---|---|---|---|---|
| **`final_linux`** | Ubuntu 24.04, kernel 6.8.0-147, 2 GB | 3.10–3.15 | A, B, C, D, F as in `ir_linux2`, and G hooks in a login service, H notebook agent, I renamed and deleted interpreter with a hidden module | [results/FINAL_linux.md](../results/FINAL_linux.md) |
| `ir_linux2` (optional) | Ubuntu 24.04, kernel 6.8.0-147, 2 GB | 3.10, 3.12, 3.13, 3.14 | A poisoned `.pth`, B layered marshal loader, C `exec(base64…)` shell, D poisoned AI agent, F `sys.remote_exec` injection | [results/IR_linux.md](../results/IR_linux.md) |
| **`final_win`** | Windows 10 Pro 22H2 (build 19045.2965), x64, 4 GB | 3.10–3.15 | A poisoned `.pth`, B layered marshal loader, E bundled-runtime stealer (renamed `svchost.exe`), E2 the same stealer packed with PyInstaller, F `sys.remote_exec` injection, G hooks in a login service, H AI agent that runs generated code, I renamed interpreter and DLL with a hidden module | [results/FINAL_windows.md](../results/FINAL_windows.md) |

The scenarios and why they were chosen: [docs/IR_SCENARIOS.md](IR_SCENARIOS.md).

**Technique images** (the same Ubuntu guest, 2 GB each)

| Image | Python | Processes | Write-up |
|---|---|---|---|
| `h1_hooks` | 3.10–3.14 | One process per version with up to 17 planted hooks, one clean process per version | [results/H1_hooks.md](../results/H1_hooks.md) |
| `t1_taxonomy` | 3.10–3.14 | One process per version with seven hiding techniques, one clean process per version | [results/T1_taxonomy.md](../results/T1_taxonomy.md) |
| `rw_real` | 3.8–3.14 | Nine processes that repeat the loading chains of five published malware cases with harmless payloads; eight processes of real applications (Flask, Django, FastAPI, aiohttp, Jupyter, requests) | [results/RW_realworld.md](../results/RW_realworld.md) |

Each image can be used without the others.

## Download

The files are attached to the release [v1.0](https://github.com/JU000/pyforensics/releases/tag/v1.0) of the pyforensics repository:

- `pyforensics-samples-base.zip` (always needed): this folder without the `.vmem.zst` files, that is the `.vmss` files,
  the kernel symbols, the ground truth and the checksums;
- one `.vmem.zst` per image. It belongs in the folder of the same name.

```
R=https://github.com/JU000/pyforensics/releases/download/v1.0
curl -LO $R/pyforensics-samples-base.zip
unzip pyforensics-samples-base.zip && cd pyforensics-samples
curl -L -o final_linux/final_linux.vmem.zst $R/final_linux.vmem.zst    # the same for each other image
```

## Package contents

```
pyforensics-samples/
  README.md                      this file
  SHA256SUMS                     checksums of every file below
  SHA256SUMS.unpacked            checksums of the six unpacked .vmem files
  final_linux/final_linux.vmem.zst   VMware memory (zstd, 486 MiB; 2 GiB unpacked)
  final_linux/final_linux.vmss       VMware state file, read by Volatility together with the .vmem
  final_linux/truth.json pids.txt inject_f.txt
  ir_linux2/ir_linux2.vmem.zst   VMware memory (zstd, 142 MiB; 2 GiB unpacked)
  ir_linux2/ir_linux2.vmss       VMware state file, read by Volatility together with the .vmem
  ir_linux2/truth.json pids.txt inject_f.txt
  final_win/final_win.vmem.zst   VMware memory (zstd, 635 MiB; 4 GiB unpacked)
  final_win/final_win.vmss
  final_win/truth.json pids.txt launch.json launch_f.json inject_f.txt os.txt
  h1_hooks/h1_hooks.vmem.zst         313 MiB; 2 GiB unpacked
  h1_hooks/h1_hooks.vmss truth.jsonl
  t1_taxonomy/t1_taxonomy.vmem.zst   294 MiB; 2 GiB unpacked
  t1_taxonomy/t1_taxonomy.vmss truth.jsonl
  rw_real/rw_real.vmem.zst           486 MiB; 2 GiB unpacked
  rw_real/rw_real.vmss truth.jsonl apps.txt ps.txt
  symbols/linux/ubuntu-6.8.0-147-generic.json.xz                          Linux kernel ISF (dwarf2json)
  symbols/windows/ntkrnlmp.pdb/89284D0CA6ACC8274B9A44BD5AF9290B-1.json.xz Windows kernel ISF
```

- `truth.json` is the ground truth written by the scenario setup script, a process that exits before the case processes
  start (so no copy of it is in their memory; the cells of case H were added after that case ran). `pids.txt` maps each case and control label to its PID.
- `inject_f.txt` is the script injected into case F, kept by the injector; the file itself was deleted
  in the guest before the dump.
- `truth.jsonl` (technique images) was printed by the target processes: one line per process with the exact address of
  each planted object. `apps.txt` and `ps.txt` name the processes of `rw_real`.
- `launch.json`, `launch_f.json` and `os.txt` (Windows) are the command lines of the case processes and the guest OS build.

## Unpack

```
sha256sum -c --ignore-missing SHA256SUMS
zstd -d --long=27 final_linux/final_linux.vmem.zst
zstd -d --long=27 ir_linux2/ir_linux2.vmem.zst
zstd -d --long=27 final_win/final_win.vmem.zst
zstd -d --long=27 h1_hooks/h1_hooks.vmem.zst
zstd -d --long=27 t1_taxonomy/t1_taxonomy.vmem.zst
zstd -d --long=27 rw_real/rw_real.vmem.zst
sha256sum -c --ignore-missing SHA256SUMS.unpacked
```

Leave out the lines of images you did not download. Unpacking everything needs 14 GB. `--ignore-missing` checks only the
files that are there.

zstd 1.4 or later is needed (Linux and macOS packages; on Windows the `zstd` release binaries or 7-Zip with zstd
support). The unpacked `.vmem` files have the same SHA-256 as the original dumps.

## Run the plugins

From the pyforensics repository root, with Volatility 3 2.28.2 (`SAMPLES` = the unpacked package):

```
# Linux: the kernel ISF comes from the package
vol -s $SAMPLES/symbols -p plugins -f $SAMPLES/final_linux/final_linux.vmem linux.python.runtime
vol -s $SAMPLES/symbols -p plugins -f $SAMPLES/final_linux/final_linux.vmem linux.python.structural --pid 1498 1500
vol -s $SAMPLES/symbols -p plugins -f $SAMPLES/final_linux/final_linux.vmem linux.python.hooks --pid 1557 1559
vol -s $SAMPLES/symbols -p plugins -f $SAMPLES/h1_hooks/h1_hooks.vmem linux.python.hooks --pid 14891
vol -s $SAMPLES/symbols -p plugins -f $SAMPLES/rw_real/rw_real.vmem linux.python.structural --pid 17707

# Windows: the kernel ISF is in the same folder
vol -s $SAMPLES/symbols -p plugins -f $SAMPLES/final_win/final_win.vmem windows.python.runtime
vol -s $SAMPLES/symbols -p plugins -f $SAMPLES/final_win/final_win.vmem windows.python.structural --pid 4688 6800
vol -s $SAMPLES/symbols -p plugins -f $SAMPLES/final_win/final_win.vmem windows.python.hooks --pid 2340 6844
```

The case-by-case walkthroughs of the incident images (which plugin answers which investigator question, with the exact
commands) are the write-ups linked in the first table.

## Reproduce the scores

### Incident images

```
VOL=vol tools/run_ir.sh final   $SAMPLES out_final     # ~9 min
VOL=vol tools/run_ir.sh final-win $SAMPLES out_final_win  # ~12 min
VOL=vol tools/run_ir.sh linux   $SAMPLES out_linux     # ~4 min
python tools/ir_score.py out_final
python tools/ir_score.py out_final_win
python tools/ir_score.py out_linux
```

`run_ir.sh` runs every plugin on every case and control process and writes the CSV files and dumped `.pyc` that
`ir_score.py` reads. `ir_score.py` lists, for each indicator in `truth.json`, which plugins surfaced it in the case
process, and names those that also appear in the control process. The expected output is
`results/final_linux/score.txt`, `results/final_win/score.txt` and `results/ir_linux2/score.txt`:

An indicator counts when any plugin prints it for the process. It does not have to be flagged.

| Image | Case | Indicators surfaced |
|---|---|---|
| final_linux | A, B, C, D, F | the same as `ir_linux2` below |
| final_linux | G hooks in a login service | 6/6; 3 of 4 planted hooks `suspicious` |
| final_linux | H notebook agent | 1/1; source of 6 of 6 cells |
| final_linux | I renamed interpreter, hidden module | 5/5 |
| final_win | A poisoned `.pth` | 16/17 |
| final_win | B layered loader | 8/8 |
| final_win | E bundled runtime renamed `svchost.exe` | 27/27 |
| final_win | E2 PyInstaller | 25/26 |
| final_win | F `sys.remote_exec` | 6/6 |
| final_win | G hooks in a login service | 6/6; 3 of 4 planted hooks `suspicious` |
| final_win | H AI agent | 1/1; source of 6 of 6 pieces of code |
| final_win | I renamed interpreter and DLL, hidden module | 5/5 |
| ir_linux2 | A poisoned `.pth` | 16/17 |
| ir_linux2 | B layered loader | 8/8 |
| ir_linux2 | C `exec(base64…)` shell | 15/16 |
| ir_linux2 | D poisoned agent | 7/7 |
| ir_linux2 | F `sys.remote_exec` | 6/6 |

The misses, explained in the write-ups:
- A, every image: the `.pth` line itself. `site` executes it once and its freed copy was not found.
- C: the `python3 -c` one-liner text. It is in the process command line, which the standard `linux.psaux` shows.
- E2: the full exe name `MicrosoftEdgeUpdateCore.exe`. The process name is cut to 15 characters;
  the standard `windows.cmdline` shows the full name.

The kube token of Linux case A lost its last bytes in one freed copy (`malloc/largebin`, tail lost) and is complete in
another, headerless one (`malloc/raw`).

### Technique images

```
VOL=vol tools/run_corpus.sh hooks     $SAMPLES out_h1    # about 1.5 min
VOL=vol tools/run_corpus.sh taxonomy  $SAMPLES out_t1    # about 2 min
VOL=vol tools/run_corpus.sh realworld $SAMPLES out_rw    # about 12 min
```

The script runs the plugins on every Python process of the image and prints the score table (also in `score.txt`). A
planted object counts only when a finding names its exact address.

| Image | Expected score |
|---|---|
| `h1_hooks` | 16 of 16 hooks on 3.10 and 3.11, 17 of 17 on 3.12–3.14; no `suspicious` row in the clean processes |
| `t1_taxonomy` | 7 of 7 techniques on every version; no `suspicious` row in the clean processes |
| `rw_real` | Loading chains: 7 of 9 processes flagged, the two `fshec2` processes listed as `info` only. Applications: 7 `suspicious` rows, all false alarms, from two libraries (3 `typing_inspection`, 4 Werkzeug) |

## What else is in the images

The images are complete memory of lab machines. `final_linux` and all three technique
images were searched for personal data of the author, for names of the host computer and for real credentials, and none were found. What
such a search does show comes from open-source packages: maintainers' and translators' e-mail addresses (Debian, Python,
Django) and the test keys of Python packages. The virtual machine's own SSH host key is also in memory; it protects
nothing.

`final_win` was made on a newly installed Windows without a network card. The same search found no personal data, no name of the
host computer and no password. The guest's user name is `pyf`, its name `PYF-WIN22H2`. Its clock is nine hours ahead of
UTC. Windows is not activated. Windows Defender runs in this image, so its signature texts, with names and strings
of real malware, are in memory too; an antivirus on your machine may react to them.

## How the images were made

- Linux: `lab/vmlab.py` (VMware guest, suspend → copy `.vmem`/`.vmss` → resume) and `lab/guest/ir_run.sh`, which
  runs `scenarios/ir/ir_setup.py` and starts the case processes. `final_linux`: `lab/guest/final_run.sh`, on a freshly
  booted guest. The technique images were made the same way with
  `lab/guest/hooks_run.sh`, `tax_run.sh` and `real_run.sh`; their programs are `scenarios/hooks_target.py`,
  `hooks_native.c`, `taxonomy_target.py`, `realworld_target.py` and `scenarios/apps/`.
- Windows: `lab/winvm.py` installs the guest from Microsoft's ISO; `lab/guest/final_run_win.ps1` with `scenarios/ir/ir_setup_win.py`, `ir_launch_win.py` and `final_setup_win.py`,
  on a freshly booted guest, dumped the same way.

# AI: what an AI agent ran in Python, recovered from memory (CPython 3.13 / 3.14)

**Question** (from the lab seminar on the DFRWS 2025 paper): AI coding and data agents generate Python and run it. Codex, Claude Code, Code-Interpreter-style notebooks and LangChain tools all do this. After the fact, what can memory forensics recover about **what the agent ran**, including code and files it deleted?

**Result:**
- **Source text.** For snippets up to ~500 bytes, the full source of every executed snippet is recoverable as live `str` objects, in all three execution patterns.
  - In a persistent Jupyter kernel it survives **inside the kernel process itself** (3–5 copies per cell), with no help from the agent's transcript.
- **Functions the agent defined** survive as code objects and can be dumped as `.pyc`. The kernel shows them under `/tmp/ipykernel_<pid>/<hash>.py`, the in-process REPL under `<string>`.
- **A secret the agent loaded and then deleted** (`del` + `gc.collect()`) was recovered from freed memory in the kernel.
- **Long snippets:** a long snippet (~1.4 KB) is now recovered too.
  - Strings over 512 bytes are glibc malloc chunks, not pymalloc blocks. The first version of `python.freed` recovered 0 copies of this snippet.
  - `python.freed` now also scans malloc'd `str`/`bytes`: live ones by type pointer, freed ones by structure (`pyforensics/mallocobj.py`). It recovers 2–3 live copies per process, plus 1 freed copy in the kernel.

## Setup
- **Script:** `scenarios/ai_agent_target.py`. Benign, no LLM, no network.
- **How a step runs:** the "model reply" is a fixed string with a fenced code block. The agent extracts the code with a regex, runs it, and keeps a `messages` transcript (user, assistant, tool output), as real agents do.
- **Snippets** (each carries the marker `PYFAI<pid>_S<n>` in its first comment and in a string literal):

| # | Kind | What it does |
|---|---|---|
| S1 | short | list the work directory |
| S2 | secret | read `EXAMPLE_API_KEY=FAKE-PYFAI<pid>-SECRET` from `.env` |
| S3 | def | define `summarize_log()` and call it |
| S4 | long | ~1.4 KB CSV aggregation, writes a JSON report |
| S5 | tempfile | write a scratch file, then delete it |
| S6 | cleanup | `del api_key, cfg; gc.collect()` |

| Mode | Pattern it re-creates | Processes in the dump |
|---|---|---|
| kernel (3.13.18, venv with `jupyter_client` + `ipykernel`) | persistent notebook kernel (Code Interpreter, notebook agents): one cell per snippet | agent 20492 + **kernel 20511** |
| repl (3.13.18, 3.14.10) | LangChain `PythonREPL`: `exec(code, self.globals, self.locals)` in the agent process | 20493, 20494 |
| subproc (3.13.18) | CLI coding agents: `python -c` per snippet; long ones go through a temp `.py` that is deleted; each child exits | 20495 (children exited) |

- **Runner:** `lab/guest/ai_run.sh`. **Dump:** `E:\pyf-dumps\ai_agent`, about 10 s after the last snippet. **Truth:** `results/AI_truth.jsonl`.
- **Plugin output:** `results/AI_{code_all,freed,structural,hooks,runtime}.csv`.
- **Upper bound:** `results/AI_markers.csv`, every byte occurrence of each marker per process. It comes from `tools/volextra/linux/markerscan.py`, a ground-truth helper that is not part of the submission.
- **Scoring:** `tools/ai_score.py`, output in `results/AI_score.txt`.
  - code = a dumped code object whose constants contain the marker, or the snippet's known function;
  - text = a `str`/`bytes` object from `python.freed --include-live` that holds the marker;
  - *source text* = one that starts at the snippet's `# <marker>` comment line.

## Results

### Source text of each snippet (`python.freed --include-live`; live / freed copies)

| Process | S1 | S2 | S3 | S4 (long) | S5 | S6 |
|---|---|---|---|---|---|---|
| **kernel 20511** (no transcript) | 3 / 0 | 3 / 0 | 3 / 3 | **3 / 1** | 4 / 3 | 5 / 3 |
| kernel agent 20492 (transcript) | 2 / 1 | 2 / 2 | 2 / 1 | **2 / 2** | 2 / 7 | 2 / 1 |
| repl 3.13 (20493) | 2 / 0 | 2 / 0 | 2 / 0 | **2 / 0** | 2 / 1 | 2 / 1 |
| repl 3.14 (20494) | 2 / 0 | 2 / 0 | 2 / 0 | **2 / 0** | 2 / 1 | 2 / 1 |
| subproc 3.13 (20495) | 2 / 0 | 2 / 1 | 2 / 1 | **2 / 0** | 2 / 1 | 2 / 1 |

- Counts include the malloc'd `str`/`bytes` that `python.freed` reports since version 0.2. With pymalloc only, S4 was 0 / 0 everywhere except 1 line in the kernel.
- In the kernel, part of the copies are single lines: IPython's `linecache` entry stores the cell split into lines, and only the first line holds the marker comment.

**Where the copies come from.**
- In the **kernel** they are IPython's input history and the `linecache` entry IPython registers for every cell, as the whole cell and as individual lines. The constants of the cell's code also survive.
- In the **agent** processes they are the transcript: the model reply and the extracted code.
- **Raw byte hits** (the upper bound) are 12–82 per marker. They include large strings in malloc'd memory and ZeroMQ message buffers. For S4 there are 23–46 raw hits; the whole-text copies are malloc'd objects (see above).

### Code objects (`python.code --all --dump`)

| Context | Function defined by the agent (S3 `summarize_log`) | Top-level code of the snippet / cell |
|---|---|---|
| kernel 20511 | **live**, `reach=function`, file `/tmp/ipykernel_20511/1748502482.py` (a file that does not exist on disk) | one cell's `<module>` found **freed** (`/tmp/ipykernel_20511/3272581055.py`); the others are overwritten |
| repl 3.13 / 3.14 | **live**, `<string>`, `reach=function` | 3.14: S6's `<module>@<string>` found **freed**, with its marker in the constants; 3.13: none |
| subproc | – (the children exited; nothing of them remains in this process) | – |

The kernel's per-cell file names (`/tmp/ipykernel_<kernel pid>/<hash>.py`) tie code to the notebook session. The `.pyc` dumps of the live functions load in the target interpreter, as checked in C1 for this code path.

### Secret loaded and then deleted (S2, then S6 `del` + `gc.collect()`)

| Process | Live | Freed |
|---|---|---|
| kernel 20511 | 0 | **1** (the deleted value, recovered by `python.freed`) |
| repl 3.14 | (1) ² | **1** |
| repl 3.13 | (1) ² | 0 |

² The agent driver itself holds the secret as a harness constant, and also in its truth JSON and docstring. Those copies (pymalloc and malloc) are not evidence and are not counted. AG removes this harness copy.

The *source* of S2 survives everywhere, so even where the value is gone, the investigator learns which file the agent read the key from and under which name.

### Detection plugins on benign agent activity
- `python.hooks`: 0 suspicious.
- `python.structural`: **2 `dict-only-execution`**, both for `summarize_log` in the REPL processes. The LangChain `PythonREPL` pattern runs code with private `globals`/`locals` dicts, which is exactly technique 1.12.
  - The finding is accurate: this is code executed from a string with a non-module namespace.
  - For agent forensics it marks *agent-executed* code rather than malice.
  - The kernel produced none: IPython runs cells in the `__main__` namespace.

## What this means
1. A long-running Python agent process keeps a **near-complete record of the code it ran**. A persistent kernel keeps it inside the kernel process itself (history and linecache), even when the files involved (S5's scratch file, CLI agents' temp scripts) were deleted from disk.
2. When the code runs in **child processes** (CLI agents), nothing remains of the children. The evidence is in the long-running parent: the agent's transcript, plus freed copies of the code strings it built.
3. **Functions** defined by an agent outlive the snippet that defined them, and their `.pyc` can be dumped.
4. **Values the agent deleted** can be recovered from freed memory, but less reliably (2 of 3 processes for the secret).

## Limitations and next steps
- **Large objects in glibc malloc:**
  - *Live* `str`/`bytes` over 512 bytes are recovered.
  - *Freed* ones are recovered only while their chunk is in tcache, the unsorted bin or a small bin.
  - Freed ones are lost in these cases (as of this run):
    - the chunk has moved to a glibc large bin (chunks of 1 KiB and up), where the length field is overwritten;
    - the chunk merged into the free chunk before it;
    - it was a freed mmapped chunk.
  - Since 2026-12-04 the first two cases are recovered as well (`malloc/largebin`, coalesced chunks; see
    `plugins/pyforensics/mallocobj.py`). Reruns of this dump on 12-22 and 12-25 raised only one cell, whose new value is in the table above: kernel agent 20492 S4,
    freed 6 → 8 and source text 0 → 2 (two `malloc/largebin` copies); `code --dump` failures 1450 → 0. Freed
    mmapped chunks stay lost.
  - A partial `.pyc` can hold a constant from reused memory: in that rerun the freed stdlib `DevpollSelector`
    code object (pid 20494) carries the S2 snippet text as a constant. Read partial `.pyc` as evidence, not as
    attribution.
  - Other large objects (dict tables, lists) are not decoded.
- **One dump, about 10 s after the session.** Persistence over time (minutes or hours, more cells) has not been measured.
- **Re-created patterns with scripted model replies.** No real agent product was run here; a follow-up on real AutoGen 0.7.5 code is in `results/AG_autogen.md`. The CPython mechanisms are the same: `exec`, IPython cells, child interpreters. A real agent's own data structures (its transcript format) will differ.
- The markers make scoring exact. In a real case the investigator searches for code-like strings, or starts from the `ipykernel` file names and `<string>` code that `python.code` lists.

# AG: a real agent framework, AutoGen 0.7.5 (CPython 3.13)

Follow-up to `results/AI_agents.md`, which re-created agent execution patterns by hand. Here the agent session runs on **real AutoGen code**:
- `autogen-agentchat` / `autogen-ext` 0.7.5
- an `AssistantAgent` and a `CodeExecutorAgent` in a `RoundRobinGroupChat`
- AutoGen's two local executors

Only the model is replaced, by AutoGen's own `ReplayChatCompletionClient`. It returns fixed replies, so there is no LLM, no API key and no network.

**Result:**
- All six snippets ran in each session.
- **Source text:** every short snippet's source is recoverable, as in AI.
  - The Jupyter kernel holds 4–5 live copies of each cell itself, and here also 2 of the long one.
- **Function:** the agent-defined function survives in the kernel.
- **Deleted temp scripts:** `LocalCommandLineCodeExecutor` deletes each script after running it, but **all 6 file names (`tmp_code_<sha256>.py`) are still in the agent's memory**. Each name is the SHA-256 of the code, and all 6 match the snippets.
  - So the investigator can prove that a recovered source text is exactly the deleted file that ran.
  - This includes the long snippet.

## Setup
- **Script:** `scenarios/autogen_target.py`. **Runner:** `lab/guest/autogen_run.sh`.
- **venv:** `/home/pyf/apps/ag313`, Python 3.13.18. Packages: autogen-agentchat 0.7.5, autogen-ext[jupyter-executor] 0.7.5 (ipykernel 7.4.0, nbclient 0.11.0).
- **Snippets:** the same six as in AI (list dir, read `.env` secret, define `summarize_log`, ~1.4 KB report, scratch file, drop secrets). Two changes from AI fix its caveats:
  - The S3 marker is now a constant in the function body.
  - The fake secret's `.env` is written by the shell runner, so the agent driver never holds it.

| Session | Executor | What AutoGen does | Processes in the dump |
|---|---|---|---|
| local313 | `LocalCommandLineCodeExecutor` | writes `work_dir/tmp_code_<sha256(code)>.py`, runs a child `python`, deletes the file (`cleanup_temp_files=True`, the default) | driver 1560 (children exited) |
| jup313 | `JupyterCodeExecutor` | runs each block as a cell in a persistent kernel via nbclient | driver 1562 + **kernel 1578** |

- **Dump:** `E:\pyf-dumps\autogen`, about 10 s after the last step. **Truth:** `results/AG_truth.jsonl` (14 messages per session).
- **Plugin output:** `results/AG_{code_all,freed,structural,hooks}.csv`. **Upper bound:** `results/AG_markers.csv`.
- **Scoring:** `tools/ai_score.py` (as in AI), output in `results/AG_score.txt`.

## Results

### Source text of each snippet (`python.freed --include-live`; live / freed copies that start at the snippet's `# <marker>` line)

| Process | S1 | S2 | S3 | S4 (long) | S5 | S6 |
|---|---|---|---|---|---|---|
| **kernel 1578** | 4 / 0 | 4 / 0 | 4 / 1 | **4 / 2** | 4 / 5 | 5 / 0 |
| jupyter driver 1562 | 5 / 2 | 3 / 3 | 3 / 4 | **3 / 0** | 3 / 10 | 3 / 8 |
| local driver 1560 | 4 / 2 | 2 / 4 | 2 / 4 | **2 / 0** | 2 / 10 | 2 / 7 |

The table is from the rerun of 2026-12-25 with the current plugins. Four cells gained one freed copy each since the
first run; no cell went down.

- The drivers' copies are AutoGen's message objects (model reply, extracted `CodeBlock`) in the team's and agents' model contexts.
- The kernel's copies are IPython history and `linecache`.
- These counts include malloc'd objects over 512 bytes (`python.freed` 0.2).
  - With pymalloc only, S4 was 0 / 0 in both drivers and 2 / 0 (cell lines) in the kernel.
  - The other columns also gained freed copies: these are AutoGen's serialised messages, which are long JSON strings.
- Among the freed malloc'd `bytes` are also the bytecode (`co_code`), line tables and even the `.pyc` file contents of freed code objects.

### Deleted temp scripts (`LocalCommandLineCodeExecutor`)
- Live `str` objects in the local driver hold 6 distinct `tmp_code_<64 hex>.py` names (7 live, 1 freed copy).
- For each snippet, the SHA-256 of its source equals one recovered name (6/6, including S4).
- The files themselves are gone from disk (`ls` after the run).
- The name is AutoGen's content hash. A recovered source text can therefore be tied to the deleted file it ran from, and a name with no matching source shows that an unrecovered script ran.

### Code objects (`python.code --all --dump`)
- **kernel 1578:** `summarize_log` is **live**, `reach=function`, with file `/tmp/ipykernel_1578/2152779824.py`. Its body constant holds the S3 marker, and it is dumped as `.pyc`.
- **local driver:** none from the snippets. They ran in children, which exited.

### The secret (fake key read in S2, dropped in S6)

| Process | raw hits | recovered |
|---|---|---|
| kernel 1578 | 1 (in `[heap]`) | 0 |
| drivers | 0 | 0 |

- **Kernel:** the one remaining copy is in the glibc heap, not inside a `str` object our plugins decode. It is most likely the file read buffer.
- **Drivers:** they correctly hold no copy. The output only prints the key's length.

In AI, the deleted key was recovered as a freed `str`. The difference is that here it was removed with `globals().pop` and was never echoed. Recovery of a deleted value depends on how much churn follows, so it is not dependable.

### Detection plugins on a benign real stack (false positives)

| Plugin | Suspicious | What it is |
|---|---|---|
| `python.hooks` | 4 | `typing_inspection.typing_objects.*` monkeypatch, 2 rows for 30 functions per driver (60 rows until 2026-12-26, when `hooks` began to join them). This is the known residual pydantic pattern from RW: AutoGen depends on pydantic. |
| `python.structural` | 18 | `dict-only-execution` (1.12) on `validate*` functions in the Jupyter driver |
| `python.code` | – | Many `<string>` functions (`dataclasses` `__create_fn__`) are attached and not flagged |

- **The 18 structural rows:** `fastjsonschema` (used by nbformat) generates validator source and runs it with `exec(code, global_state)` into a private dict (keys `REGEX_PATTERNS`, `JsonSchemaValueException`, `re`, …).
  - Structurally this is exactly 1.12, like the werkzeug URL builder in RW.
  - It is left as a documented residual false positive: suppressing it would need a rule keyed on one library.
  - 348 other `dict-only-execution` rows on the same stack were graded `info` by the library-ownership rule.

## What this adds to AI
1. The AI findings hold on a real agent framework.
   - Short code is recoverable from the long-running agent or kernel.
   - Kernel-defined functions survive and can be dumped, with `/tmp/ipykernel_<pid>/` file names.
   - Child interpreters leave nothing of their own.
2. **New:** AutoGen's local executor leaves a verifiable index of what it ran. The content-hash names of its deleted scripts stay in memory.
3. False positives on this stack are the two known library code-generation patterns (pydantic's `typing_inspection`, a `fastjsonschema`/werkzeug-style `exec`). There is no new class of false positive.

## Limitations
- **One framework, one version, one dump** about 10 s after the session. Other frameworks (Open Interpreter, smolagents, LangChain) are not covered.
- **Scripted model replies.** A real LLM produces different text, but the AutoGen code path (message objects, executors) is the same.
- **Long text in glibc malloc:** recovered live. Freed copies are recovered only until their chunk is sorted into a large bin; see AI limitations.

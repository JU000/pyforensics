# BL4: blind test on Windows, protocol

Written before the test (2026-12-24). Author: another AI, chosen and run by the user. Analyst: Claude Code.

| Step | Who | What |
|---|---|---|
| 1 | user | Gives `BRIEF.md`, and nothing else from this repository, to the author, in a new conversation |
| 2 | user | Puts the result in `E:\pyf-blind4` (`guest\`, `ANSWER_KEY.md`), restarts the `pyf-win10` VM, logs in and starts `agent.ps1` |
| 3 | analyst | Runs `lab/blind4_win.py`, which shows hashes and exit codes only |
| 4 | analyst | Analyses `E:\pyf-dumps\blind4`, writes `results/BL4_findings.md`, records its SHA-256 |
| 5 | author | Scores the findings with `SCORING.md` |
| 6 | analyst | Checks the key against `SEALED.json`, publishes the score unchanged, lists disagreements separately |

Rules for the analyst:

- Do not open `E:\pyf-blind4` (key, sources, `run.log`, `ps.txt`) or the author's files in the guest before step 4 is done.
- `run.ps1` and `check.ps1` may be in the image (file cache, PowerShell memory). They describe the whole scenario, so
  their content is not used. If a search shows a part of them by accident, the report says so.
- The plugins stay as recorded in `FROZEN.sha256` until the score exists. A bug found on the way is written down, not fixed.
- Findings have two columns: **tool** (in the output of the nine plugins) and **analyst** (with further work on the image).
- Each process gets a verdict (compromised / clean) with evidence. What is not known is stated as not known.

Known limits of the independence, stated in advance:

- The analyst wrote the brief. Besides the platform, it differs from the one of BL3 in one demand on the content: at least
  a third of the items change the behaviour or settings of a running program. The methods are left to the author.
- The plugins were changed after BL3 (`results/BL3_after.md`), so the two scores are not from the same version.
- An author that has seen the BL3 findings or score knows what the tool reports. This has to be stated with the score.

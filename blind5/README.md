# BL5: blind test on a released Windows 10, protocol

Written before the test (2026-12-28). Author: another AI, chosen and run by the user. Analyst: Claude Code.

**Why a fifth test.** BL4 ran on a preview build of Windows 10 (16184), and the plugins have changed since. BL5 runs on Windows 10
Pro 22H2 (build 19045) and measures the plugins as they are submitted.

| Step | Who | What |
|---|---|---|
| 1 | user | Gives `BRIEF.md`, and nothing else from this repository, to the author, in a new conversation |
| 2 | user | Puts the result in `E:\pyf-blind5` (`guest\`, `ANSWER_KEY.md`) without showing it to the analyst |
| 3 | analyst | Runs `lab/blind_win.py --test 5 --restart`, which shows hashes, counts and exit codes only |
| 4 | analyst | Analyses `E:\pyf-dumps\blind5`, writes `results/BL5_findings.md`, records its SHA-256 |
| 5 | author | Scores the findings with `SCORING.md` |
| 6 | analyst | Checks the key against `SEALED.json`, publishes the score unchanged, lists disagreements separately |

Rules for the analyst:

- **The score is published whatever it is**, next to the others, also when it is lower.
- Do not open `E:\pyf-blind5` (key, sources, `run.log`, `ps.txt`, `warnings.txt`) or the author's files in the guest before step 4 is
  done.
- `run.ps1` and `check.ps1` may be in the image (file cache, PowerShell memory). They describe the whole scenario, so
  their content is not used. If a search shows a part of them by accident, the report says so.
- The plugins stay as recorded in `FROZEN.sha256` until the score exists. A bug found on the way is written down, not fixed.
- Findings have two columns: **tool** (in the output of the nine plugins) and **analyst** (with further work on the image).
- Each process gets a verdict (compromised / clean) with evidence. What is not known is stated as not known.

Known limits of the independence, stated in advance:

- The analyst wrote the brief. It is the one of BL4; only the folder name and the description of the machine differ.
- The author may use the same AI model as in BL4, or a relative of the analyst's. The score states which AI it was.
- An author that has seen earlier findings or scores knows what the tool reports. This has to be stated with the score.

# BL3: third blind test, protocol

Written before the test (2026-12-24). Author: another AI, chosen and run by the user. Analyst: Claude Code.

| Step | Who | What |
|---|---|---|
| 1 | user | Gives `BRIEF.md`, and nothing else from this repository, to the author |
| 2 | user | Puts the result in `E:\pyf-blind3` (`guest\`, `ANSWER_KEY.md`) and runs `lab/blind3.py` |
| 3 | analyst | Analyses `E:\pyf-dumps\blind3`, writes `results/BL3_findings.md`, records its SHA-256 |
| 4 | author | Scores the findings with `SCORING.md` |
| 5 | analyst | Checks the key against `SEALED.json`, publishes the score unchanged, lists disagreements separately |

Rules for the analyst:

- Do not open `E:\pyf-blind3` (key, sources, `run.log`, `ps.txt`) or the author's files in the guest before step 3 is done.
- The plugins stay as recorded in `FROZEN.sha256` until the score exists. A bug found on the way is written down, not fixed.
- Findings have two columns: **tool** (in the output of the nine plugins) and **analyst** (with further work on the image).
- Each process gets a verdict (compromised / clean) with evidence. What is not known is stated as not known.

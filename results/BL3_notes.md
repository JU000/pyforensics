# Blind test 3: notes of the analyst on the score

`BL3_score.md` is the grader's text, unchanged (SHA-256 `89509950faf0723d23c15722038e10ab08b9ce108f235914bdef7edac34475be`).
This file holds what the analyst checked afterwards. Written 2026-12-24, before any change to the plugins.

## Checks
- `ANSWER_KEY.md` has the SHA-256 recorded in `SEALED.json` before the dump (`3ee7f6d7...`): the key did not change.
- `BL3_findings.md` has the SHA-256 recorded before the key was opened (`e3caafb8...`).
- `blind3/FROZEN.sha256`: 0 mismatches at the time of grading, so the score is the score of the frozen plugins.
- The rows of the score table were counted again: tool 11 correct / 17 partial / 5 fail / 3 not applicable,
  analyst 30 / 3 / 0 / 3. Same as the grader's totals.

## Result in one line
Service verdicts 8 of 8 (4 compromised, 4 clean), made by the analyst. Analyst 30 of 33 correct and 3 partial;
the plugins' own output 11 correct, 17 partial, 5 fail; analyst false positives 0; plugin false flags on 7 benign objects.

## Disagreements
None. In particular:
- The two items the grader calls ambiguous (B5, D7) stay **partial**. The report did not state `inv`/`env` with
  arguments, nor three failed logins.
- The timeline row that puts the log wipe at 18:09:03 is the analyst's mistake: the wipe came after 18:09:18.

## What the numbers do not say
- The 8 verdicts are the analyst's. The plugins do not give a verdict, and flags alone would have been misleading:
  flagd (clean) has four `suspicious` rows in `hooks`, opsbot (compromised) has none.
- The scenario author is a different AI from the analyst, but worked from a brief written by the analyst, which names
  the general kinds of artefact. The set is independent in its content, not in its frame.
- One set of eight services is a small sample.

Changes made to the plugins after this point are described in `BL3_after.md`. Numbers there are **not** blind results.

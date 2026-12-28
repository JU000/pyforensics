# Blind test 4 (Windows): notes on the score

The score is in `BL4_score.md`, published as the author wrote it (SHA-256 in `BL4_score.sha256`). This file holds only our remarks.

| Checked after scoring | Result |
|---|---|
| Answer key against `SEALED.json` (sealed before the analysis) | equal, `2c7a7bb2...f72a` |
| `BL4_findings.md` against the hash recorded before scoring | equal, `36a6d12c...31e7` |
| Plugins against `blind4/FROZEN.sha256` (66 files) | 0 mismatches |
| Totals counted again from the item table | equal: tool 12 / 17 / 2, analyst 31 / 0 / 0, 4 expected-absent |

## Must be said wherever the score is quoted

- The **tool** column is the result for the plugins. The analyst column includes disassembly and raw memory searches with throw-away helpers, by an AI analyst.
- 11 of the 12 correct tool items were printed but not flagged. Flags alone point at three of the five compromised services, and at two clean ones. Under the stricter reading of the author ("borderline decision 3") the tool has 6 / 20 / 5.
- The analyst saw five scenario file names before the run (protocol notes of the findings).
- The author had read the BL3 findings, and the analyst wrote the brief. One scenario, one Windows build.
- BL3 and BL4 differ in platform, scenario and plugin version, so the two scores do not show an improvement.

No disagreement with any grade.

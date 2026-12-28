# Blind test 5 (Windows): notes on the score

The score is in `BL5_score.md`, published as the author wrote it (SHA-256 in `BL5_score.sha256`). This file holds only our remarks.

| Checked after scoring | Result |
|---|---|
| Answer key against `SEALED.json` (sealed before the analysis) | equal, `191e49d9...b0bc` |
| `BL5_findings.md` against the hash recorded before scoring | equal, `db756831...f2f9` |
| Plugins against `blind5/FROZEN.sha256` (67 files) | 0 mismatches |
| Totals counted again from the item table | equal: tool 5 / 17 / 4, analyst 26 / 0 / 0, 3 expected-absent |

`FROZEN.sha256` was taken on the Windows work folder, where 15 of the 67 files had Windows line ends. The repository stores all text with
Unix line ends, so these 15 hashes differ in a clone although the content is the same. `blind5/FROZEN_repo.sha256` lists the same 67 files as
stored in the repository. The lists of tests 3 and 4 do not match the current plugins, because these were changed after those tests.

## Must be said wherever the score is quoted

- This is the test of the **plugins as they are submitted**, on a released Windows build. The tool column is the lowest of the three blind tests.
- **No flag touched a true item.** Flags alone point at one process, `seatd`, and that one is clean. If an item counts only when the tool singles it out, the tool has 0 / 22 / 4 (author's "borderline decision 1").
- The analyst column includes disassembly, carving, the file table, network buffers and ten service logs from the file cache, by an AI analyst with throw-away helpers.
- By accident the analyst saw about 150 characters of the scenario script, and name, size and times of one of its files (protocol notes of the findings).
- The author had read the reports on tests 3 and 4, and the analyst wrote the brief. The whole scenario ran in a few seconds, which helps the recovery of freed data.

## Correction to the report

The report says that the author worked "in a new conversation". That is what the analyst had been told. The author states in the
key (section 4) and in the score that it was the **same continued session** that wrote and graded tests 3 and 4. Our documents use the
author's statement. The report itself is not changed, because its hash was recorded before scoring.

## Why both implants were only "info" (found after scoring, not fixed)

`structural` 1.12 lowers a row to "info" when the function belongs to library code. It takes as proof where the function is **stored** or
what its `__module__` **says**. Both can be set by an attacker:

- Worker 2: the implant's `writestr` sits in the class `zipfile.ZipFile`, so it counts as owned by the standard library. The other
  functions with the same globals (`_ship`, `_hush`, ...) take over that owner, so one replaced library method lowers the whole implant.
- Vault: the false file ran as module `csv`, so its functions carry `__module__='csv'`, the name of a standard library module.

The file of the code is printed in the same row and lies outside the library in both cases. A rule that compares the two would
be general, but the rules are frozen until submission. This is listed as a limit in the write-up (section 7).

No disagreement with any grade.

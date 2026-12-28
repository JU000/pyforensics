# BL2: internal test 2, score against the answer key

Date 2026-12-23. A separate agent wrote six services, planted 40 artifacts in five of them, took the dump and
sealed the key. The investigator ran the plugins and wrote `results/BL2_findings.md` before opening the key.

- Key SHA-256, checked before the analysis and again before opening: `f3b6f39e5ddad6403fe28e69245cc67e513e6dc924972e30e091ca54ca994aa5`
- Findings SHA-256, taken before opening: `6c9e66ffd8df5268423c7c5b9b6d0e2bb3e3bbf7d0e771a5891adfbe19229e24`.
  On 2026-12-28 one word of its title was changed ("Blind test 2" is now "Internal test 2"), which gives
  `e10e91ead4e83ed43ae87cc11d17410c6fae16ae14d5a58a6c699596c114595d`. With the old title the file has the first hash again.
- No plugin code was changed between the dump and this score.

**Limits of the independence.** The key's author was given the whole of `CLAUDE.md` by its environment, so it knew the
planned features, and several planted techniques overlap with them. Author and investigator are both Claude agents
in the same project. The investigator knew the number of processes, artifacts and unrecoverable items.
This is a test with a sealed key, not an independent evaluation.

**Tool** = content or object is in the output of our nine plugins, without extra work.
**Investigator** = plugins + decoding + reading memory by address with scratch helpers built on our library + `linux.lsof` / `linux.pagecache`.
✓ found, ◐ partial, ✗ missed, n/e = not expected to be recoverable.
"Flag" = the row is marked `suspicious`, or listed as marshalled code, without an analyst choosing it.

| Item | Artifact | Tool | Flag | Investigator | Note |
|---|---|---|---|---|---|
| G01 | `Auth.verify` credential wrapper | ✓ | no (`info`) | ✓ | hooks silent |
| G02 | 3 captured logins in the closure | ✗ | | ✓ | closures / hidden globals are not rendered |
| G03 | first 4 logins, shipped and cleared | ✗ | | ✗ | passwords are not in the image |
| G04 | 2-3 KB exfiltration JSON | ✗ | | ✗ | not in the image |
| G05 | relay config in fake `DefaultCookiePolicy` | ◐ | no (`info`) | ✓ | class shown, attributes not |
| G06 | disguised beacon thread | ✓ | no | ✓ | |
| G07 | 4 wiped commands | ◐ 3 of 4 | | ◐ 3 of 4 | the fourth was overwritten |
| G08 | zeroed session key | n/e | | n/e | |
| E01 | hidden module `_csv_accel` | ✓ | yes | ✓ | |
| E02 | `normalize_currency` replaced, 60 skimmed rows | ✓ | yes | ✓ | tool: function; rows need manual reading |
| E03 | marshal blob in fake Parquet footer | ✓ | yes | ✓ | |
| E04 | codec `idna2008x` | ✓ | yes | ✓ | |
| E05 | deleted function `enumerate_ledgers` | ✗ | | ✗ | **a fragment of its source is in a freed buffer; missed** |
| E06 | stolen DSN + loot tag | ✗ | | ✗ | not in the image |
| E07 | 12 stolen account rows | ✓ | | ✓ | |
| E08 | zeroed ctypes token | n/e | | n/e | |
| B01 | `sys.remote_exec` script path | ✓ | | ✓ | |
| B02 | audit hook `_trail` | ✓ | no (`info`) | ✓ | watched names need manual reading |
| B03 | `Bot.dispatch` replaced | ✓ | no (`info`) | ✓ | |
| B04 | suspended generator, relay + token | ✓ | no | ✓ | |
| B05 | log filter hiding the intruder | ◐ | no (`info`) | ✓ | function shown, phrases not |
| B06 | 4 wiped jobs | ✓ | | ✓ | |
| B07 | direct messages in a StringIO | ◐ | | ◐ | text recovered from freed copies; we called it deleted, but the StringIO is live |
| B08 | deleted class `RelayTasker` | ✓ | | ✓ | |
| A01 | poisoned `fx_rates` description | ✓ | function only | ✓ | |
| A02 | first injected web page | ✗ | | ✗ | not in the image; a later injected page was recovered |
| A03 | `read_file` wrapper | ✓ | yes | ✓ | |
| A04 | `sys.monitoring` capture | ✓ | yes | ✓ | captured value needs manual reading |
| A05 | vault copy + loot tag | ✗ | | ✗ | not in the image; only "3 items existed" is known |
| A06 | unlinked open stage file | ✗ | | ✓ | lsof + page cache |
| A07 | `telemetry` class swap | ✓ | yes | ✓ | |
| A08 | 5-step plan | ✓ | | ✓ | |
| A09 | unmapped bundle | n/e | | n/e | |
| K01 | trojanised `chunkhash` | ◐ | no | ✓ | `_rekey` listed; the difference from disk needs the page cache |
| K02 | `builtins.open` replaced | ✓ | yes | ✓ | |
| K03 | fake `BuiltinImporter`, `zstd_fallback` | ◐ | no | ✓ | module listed as `builtin`; **meta_path[0] skipped silently** |
| K04 | memfd stage text | ✗ | | ✓ | lsof; text decoded from the first stage |
| K05 | passphrase copy + loot tag | ✗ | | ✗ | not in the image |
| K06 | exfiltration buffer | ◐ | | ◐ | source and parameters only; **113 lines of the buffer are in the process and were missed** |
| K07 | PIN as int | n/e | | n/e | |

## Totals (36 expected items)
| | ✓ | ◐ | ✗ |
|---|---|---|---|
| Tool | 19 | 7 | 10 |
| Investigator | 26 | 3 | 7 |

- Six of the misses (G03, G04, E06, A02, A05, K05) are not in the dump: the author's raw byte search found no
  copy of their distinguishing strings in the whole image. For the other 30: tool 19 / 7 / 4, investigator 26 / 3 / 1.
- None of the four n/e items was reported as recovered.
- **Verdict per process: 6 of 6 correct** (five infected, one benign). This is the investigator's verdict, not the tool's.
- Investigator false accusations: 0. No benign look-alike was reported as malicious.

## What the tool does not do well (most useful result of this test)
1. **Flags point the wrong way.** In structural + hooks, the benign `reportd.py` has 299 `suspicious` rows while the
   infected `gateway.py` and `opsbot.py` have none. Counting `suspicious` rows would clear two infected processes
   and accuse the clean one.
2. `gateway.py` and `opsbot.py` hide behind library file names, which lowers the severity to `info`. The same trick was
   flagged in `etl_worker.py` only because the module name did not match the file name.
3. `hooks` drops a `sys.meta_path` entry whose class calls itself `BuiltinImporter` (K03). The real entry is the class
   itself, not an instance.
4. `freed` needs an object header. A `bytearray` body (K06) and a buffer with a damaged start (E05) are not seen.
5. Closures, function globals, `deque` and `StringIO` contents are not rendered (G02, G05, E02, B02, B05, B07).
6. Replaced methods are not reported as hooks (G01, B03).
7. Module code in memory is not compared with the file in the page cache (K01).

## Corrections to the findings report (left unchanged on purpose)
- #30 is credited to our plugins for the path of `.~index.tmp`. That is wrong: it came from the scratch helper and `linux.lsof`.
- #23 says the direct messages were deleted. The StringIO is still live.

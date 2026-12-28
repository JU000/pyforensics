#!/bin/bash
# Run every windows.python plugin on a dump of lab/guest/run_all.ps1 (73 processes, CPython 3.8-3.15) and score it.
#
#   tools/run_win_matrix.sh DUMP.vmem SYMBOLS TRUTH OUT     # TRUTH: the "truth" folder that run_all.ps1 wrote
#
# Run from the repository root. vol is taken from $VOL (default: vol). Two runs at a time.
set -u
F=${1:?dump}; S=${2:?symbols dir}; T=${3:?truth dir}; O=${4:?output dir}
VOL=${VOL:-vol}; PY=${PY:-python}
export PYTHONIOENCODING=utf-8
mkdir -p "$O"; cp "$T"/*.jsonl "$T"/e1_truth.txt "$T"/processes.csv "$T"/os.txt "$O/"
pids() { "$PY" - "$O/processes.csv" "$1" <<'P'
import csv, sys
print(*[r["pid"] for r in csv.DictReader(open(sys.argv[1], encoding="utf-8-sig")) if r["name"].startswith(sys.argv[2])])
P
}
E2=$(pids e2_); IN=$(pids insp_)
run() { local n=$1; shift; local t=$SECONDS
  "$VOL" --offline -q -r csv -s "$S" -p plugins -f "$F" "$@" > "$O/$n.csv" 2> "$O/.$n.err" || echo "FAILED $n"
  echo "$n $((SECONDS - t))s, $(wc -l < "$O/$n.csv") lines"; }
( run runtime windows.python.runtime; run code windows.python.code; run structural windows.python.structural
  run insp_stack windows.python.stack --pid $IN --locals --generators
  run insp_objects windows.python.objects --pid $IN --instances --depth 4 ) &
( run remotedebug windows.python.remotedebug --sources; run hooks windows.python.hooks
  run freed windows.python.freed --type str bytes
  run e2_freed windows.python.freed --pid $E2 --include-live
  run insp_modules windows.python.modules --pid $IN --hidden ) &
wait
{ echo "# runtime"; "$PY" tools/w10_runtime_score.py "$O/runtime.csv" "$O/processes.csv" "$O/base_truth.jsonl"
  echo "# T1"; "$PY" tools/t1_score.py "$O/tax_truth.jsonl" "$O/structural.csv" "$O/code.csv"
  echo "# H1"; "$PY" tools/h1_score.py "$O/hooks_truth.jsonl" "$O/hooks.csv"
  echo "# C1"; "$PY" tools/c1_score.py "$O/code_truth.jsonl" "$O/code.csv"
  echo "# E2"; "$PY" tools/e2_score.py "$O/e2_truth.jsonl" "$O/e2_freed.csv"
  echo "# inspect"; "$PY" tools/inspect_score.py "$O/insp_truth.jsonl" "$O/insp_stack.csv" "$O/insp_modules.csv" "$O/insp_objects.csv"
  echo "# NT heap"; "$PY" tools/w10_ntheap_score.py "$O/freed.csv" "$O"/*_truth.jsonl
} > "$O/scores.txt" 2>&1
echo "scores -> $O/scores.txt"

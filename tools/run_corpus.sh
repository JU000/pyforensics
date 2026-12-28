#!/bin/bash
# Run and score one of the three technique images of the sample package.
#
#   tools/run_corpus.sh hooks    SAMPLES OUT   # h1_hooks: planted interpreter hooks, CPython 3.10-3.14
#   tools/run_corpus.sh taxonomy SAMPLES OUT   # t1_taxonomy: seven hiding techniques, CPython 3.10-3.14
#   tools/run_corpus.sh realworld SAMPLES OUT  # rw_real: published loading chains and real applications, 3.8-3.14
#
# SAMPLES is the unpacked sample package (docs/SAMPLES.md). Run from the repository root.
# vol is taken from $VOL (default: vol), python from $PYTHON (default: python). The score is written to OUT/score.txt.
set -u
what=${1:?hooks|taxonomy|realworld}; S=${2:?samples dir}; O=${3:?output dir}
VOL=${VOL:-vol}; PYTHON=${PYTHON:-python}
export PYTHONIOENCODING=utf-8
case $what in
  hooks)     d=h1_hooks;    plugins="hooks" ;;
  taxonomy)  d=t1_taxonomy; plugins="structural code" ;;
  realworld) d=rw_real;     plugins="structural hooks code modules" ;;
  *) echo "first argument: hooks, taxonomy or realworld" >&2; exit 1 ;;
esac
F=$S/$d/$d.vmem; T=$S/$d
[ -f "$F" ] || { echo "missing $F (decompress the .zst first)" >&2; exit 1; }
mkdir -p "$O"
t0=$SECONDS
# As in run_ir.sh, a failed run is repeated once; a second failure ends the script with an error.
for p in $plugins; do
  extra=(); [ "$p" = modules ] && extra=(--hidden)
  echo "[$((SECONDS-t0))s] $p"
  for try in 1 2; do
    "$VOL" --offline -q -r csv -s "$S/symbols" -p plugins -f "$F" "linux.python.$p" "${extra[@]}" \
      > "$O/$p.csv" 2> "$O/.$p.err" && break
    [ $try = 2 ] && { echo "  vol FAILED: $p (see $O/.$p.err)" >&2; exit 1; }
    echo "  vol failed, trying again: $p" >&2
  done
done
case $what in
  hooks)     "$PYTHON" tools/h1_score.py "$T/truth.jsonl" "$O/hooks.csv" --md ;;
  taxonomy)  "$PYTHON" tools/t1_score.py "$T/truth.jsonl" "$O/structural.csv" "$O/code.csv" --md ;;
  realworld) "$PYTHON" tools/rw_score.py "$T/truth.jsonl" "$T/apps.txt" "$T/ps.txt" \
               "$O/code.csv" "$O/structural.csv" "$O/hooks.csv" ;;
esac > "$O/score.txt" || exit 1
cat "$O/score.txt"
echo "[$((SECONDS-t0))s] done"

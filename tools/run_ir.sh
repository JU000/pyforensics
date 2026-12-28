#!/bin/bash
# Run every pyforensics plugin on an IR sample dump and write the files tools/ir_score.py reads.
#
#   tools/run_ir.sh linux   SAMPLES OUT     # SAMPLES/ir_linux2/ir_linux2.vmem, kernel ISF in SAMPLES/symbols
#   tools/run_ir.sh final   SAMPLES OUT     # SAMPLES/final_linux/final_linux.vmem, the same symbols
#   tools/run_ir.sh final-win SAMPLES OUT   # SAMPLES/final_win/final_win.vmem, kernel ISF in SAMPLES/symbols
#   tools/run_ir.sh windows SAMPLES OUT     # SAMPLES/ir_win/ir_win.vmem + ir_win.volcfg.json; not in the sample package
#   python tools/ir_score.py OUT
#
# SAMPLES is the unpacked sample package (docs/SAMPLES.md). Run from the repository root.
# vol is taken from $VOL (default: vol). Runs are sequential; about 4 (linux) / 9 (final) / 8 (windows) / 12 (final-win) minutes.
set -u
os=${1:?linux|final|windows|final-win}; S=${2:?samples dir}; O=${3:?output dir}
VOL=${VOL:-vol}
export PYTHONIOENCODING=utf-8
case $os in
  linux)   D=$S/ir_linux2; F=$D/ir_linux2.vmem; ARGS=(-s "$S/symbols")
           CASE_LABELS="svc_a loader_b shell_c agent_d svc_f" ;;
  final)   os=linux; D=$S/final_linux; F=$D/final_linux.vmem; ARGS=(-s "$S/symbols")
           CASE_LABELS="svc_a loader_b shell_c agent_d svc_f login_g kernel_h sync_i" ;;
  windows) D=$S/ir_win; F=$D/ir_win.vmem; ARGS=(-c "$D/ir_win.volcfg.json")
           CASE_LABELS="svc_a loader_b stealer_e stealer_e2"
           [ -f "$D/ir_win.volcfg.json" ] || { echo "missing $D/ir_win.volcfg.json (results/IR_windows.md)" >&2; exit 1; } ;;
  final-win) os=windows; D=$S/final_win; F=$D/final_win.vmem; ARGS=(-s "$S/symbols")
           CASE_LABELS="svc_a loader_b stealer_e stealer_e2 svc_f login_g agent_h sync_i" ;;
  *) echo "first argument: linux, final, windows or final-win" >&2; exit 1 ;;
esac
[ -f "$F" ] || { echo "missing $F (decompress the .zst first)" >&2; exit 1; }
mkdir -p "$O"
cp "$D/truth.json" "$D/pids.txt" "$O/"
P() { awk -v l="$1" '$1==l{print $2}' "$O/pids.txt"; }
ALL=$(awk '{print $2}' "$O/pids.txt" | tr '\n' ' ')
CASES=$(for l in $CASE_LABELS; do P "$l"; done | tr '\n' ' ')
# One vol run. Seen once, with another vol running on the same machine: Volatility did not find the kernel. So a
# failed run is repeated once. A run that fails twice is reported, and the script ends with an error.
exec 3>&1
failed=0; out="$O/.vol.out"
V() {
  "$VOL" --offline -q -r csv "${ARGS[@]}" -p plugins -f "$F" "$@" > "$out" && { cat "$out"; return; }
  echo "  vol failed, trying again: $*" >&3
  "$VOL" --offline -q -r csv "${ARGS[@]}" -p plugins -f "$F" "$@" > "$out" && { cat "$out"; return; }
  echo "  vol FAILED: $* (see $O/.*.err)" >&3
  failed=1
}
t0=$SECONDS
step() { echo "[$((SECONDS-t0))s] $*"; }

for p in runtime structural freed hooks remotedebug modules; do
  extra=(); [ "$p" = modules ] && extra=(--hidden)
  step "$p"; V "$os.python.$p" --pid $ALL "${extra[@]}" > "$O/$p.csv" 2> "$O/.$p.err"
done
step stack; V "$os.python.stack" --pid $ALL --locals > "$O/stack.csv" 2> "$O/.stack.err"
step code;  V "$os.python.code" --pid $ALL > "$O/code.csv" 2> "$O/.code.err"

step "code --dump (case processes)"
rm -rf "${O:?}/pyc"; mkdir -p "$O/pyc"
V -o "$O/pyc" "$os.python.code" --pid $CASES --dump > "$O/code_dump.csv" 2> "$O/.code_dump.err"

# Case B: the deleted launcher's <module> code is attached to the bottom frame, so only --all lists it.
step "code --all --dump (case B launcher)"
tmp="$O/.code_all"; rm -rf "${tmp:?}"; mkdir -p "$tmp"
V -o "$tmp" "$os.python.code" --pid "$(P loader_b)" --all --dump > "$tmp/all.csv" 2>> "$O/.code_dump.err"
python - "$tmp" "$O" <<'EOF'
import csv, shutil, sys
from pathlib import Path
tmp, out = Path(sys.argv[1]), Path(sys.argv[2])
with open(tmp / "all.csv", newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f, escapechar="\\"))
keep = [r for r in rows if r["Name"] == "<module>" and r["File"].replace("\\", "/").endswith("app_b/update_helper.py")]
with open(out / "code_all_loader_b.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=rows[0].keys() if rows else ["Detail"], escapechar="\\", doublequote=False, lineterminator="\n")
    w.writeheader()
    w.writerows(keep)
for r in keep:
    name = r["Detail"].partition("dumped=")[2].split(";")[0].strip()
    if name and (tmp / name).exists():
        shutil.copy(tmp / name, out / "pyc" / name)
EOF
rm -rf "${tmp:?}"

step objects
V "$os.python.objects" --pid "$(P loader_b)" --module __main__ --depth 3 > "$O/objects_loader_b.csv" 2>> "$O/.objects.err"
if [ "$os" = linux ]; then
  V linux.python.objects --pid "$(P shell_c)" --module __main__ > "$O/objects_shell_c.csv" 2>> "$O/.objects.err"
  V linux.python.objects --pid "$(P agent_d)" --path __main__.HISTORY --depth 3 > "$O/objects_agent_d.csv" 2>> "$O/.objects.err"
else
  for l in stealer_e stealer_e2; do
    V windows.python.objects --pid "$(P $l)" --module __main__ --depth 3 > "$O/objects_$l.csv" 2>> "$O/.objects.err"
  done
fi
if [ -n "$(P svc_f)" ]; then
  V "$os.python.objects" --pid "$(P svc_f)" --path __main__._sess > "$O/objects_svc_f.csv" 2>> "$O/.objects.err"
fi
if [ -n "$(P login_g)" ]; then  # only in the final samples
  V "$os.python.objects" --pid "$(P login_g)" --module reqmetrics > "$O/objects_login_g.csv" 2>> "$O/.objects.err"
  V "$os.python.objects" --pid "$(P sync_i)" --path __main__.job --depth 2 > "$O/objects_sync_i.csv" 2>> "$O/.objects.err"
  h=kernel_h; [ -n "$(P $h)" ] || h=agent_h  # Windows: the agent runs the code itself
  step "freed --include-live ($h)"
  V "$os.python.freed" --pid "$(P $h)" --include-live --type str --max-text 0 > "$O/freed_$h.csv" 2>> "$O/.freed.err"
fi
rm -f "$out"
[ "$failed" = 0 ] || { step "finished with errors: $O is incomplete"; exit 1; }
step "done -> python tools/ir_score.py $O"

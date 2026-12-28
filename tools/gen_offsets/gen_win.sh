#!/bin/bash
# Generate offset tables for CPython Windows x64 release builds (default build).
# Runs on a Windows host in Git Bash with MSYS2 MinGW-w64 gcc (LLP64, the same struct layout
# as MSVC for these structures). Needs unpacked CPython source trees with Include/, PC/ and
# Objects/dict-common.h (the trees gen.sh downloads); nothing is built or linked into CPython,
# offsets.c is only compiled against the headers with the Windows PC/pyconfig.h. MS_WIN64 is
# defined by hand: PC/pyconfig.h sets it (and so SIZEOF_VOID_P/SIZEOF_SIZE_T = 8) only for MSVC.
#   bash gen_win.sh SRCDIR OUTDIR [VERSION ...]
set -u
SRC="${1:?srcdir with Python-X.Y.Z trees}"; OUT="${2:?outdir}"; shift 2
VERSIONS="${*:-3.8.20 3.9.25 3.10.22 3.11.14 3.12.3 3.12.16 3.13.18 3.14.10 3.15.2}"
HERE="$(cd "$(dirname "$0")" && pwd)"
CC="${CC:-/c/msys64/mingw64/bin/gcc}"
mkdir -p "$OUT"
for v in $VERSIONS; do
    t="$SRC/Python-$v"
    [ -d "$t" ] || { echo "[gen_win] $v: no source tree"; continue; }
    # 3.13 ships PC/pyconfig.h.in (Py_GIL_DISABLED left undefined = default build)
    [ -f "$t/PC/pyconfig.h" ] || cp "$t/PC/pyconfig.h.in" "$t/PC/pyconfig.h"
    magic=$(sed -n 's/^#define PYC_MAGIC_NUMBER \([0-9]*\).*/\1/p' "$t/Include/internal/pycore_magic_number.h" 2>/dev/null)
    [ -n "$magic" ] || magic=$(sed -n 's/^MAGIC_NUMBER = (\([0-9]*\)).*/\1/p' "$t/Lib/importlib/_bootstrap_external.py")
    exe="$OUT/.offsets-$v.exe"
    if "$CC" -w -DMS_WIN64 -DPy_BUILD_CORE ${magic:+-DPYF_MAGIC=$magic} -I"$t/PC" -I"$t" -I"$t/Include" -I"$t/Include/internal" \
            -o "$exe" "$HERE/offsets.c" && "$exe" > "$OUT/$v.json.tmp"; then
        mv "$OUT/$v.json.tmp" "$OUT/$v.json"
        echo "[gen_win] $v -> $OUT/$v.json"
    else
        rm -f "$OUT/$v.json.tmp" "$OUT/$v.json"
        echo "[gen_win] $v FAILED"
    fi
    rm -f "$exe"
done

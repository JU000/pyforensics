#!/bin/bash
# Generate offset tables for CPython 3.8-3.12 release builds (x86-64 Linux, default build).
# Runs on Linux (the lab guest): downloads python.org source tarballs, runs ./configure
# only (pyconfig.h), compiles offsets.c against the tree and stores <version>.json.
#   bash gen.sh OUTDIR [VERSION ...]
set -u
OUT="${1:?outdir}"; shift
VERSIONS="${*:-3.8.20 3.9.25 3.10.22 3.11.14 3.12.3 3.12.16}"
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${PYF_GEN_WORK:-/opt/src/gen_offsets}"
mkdir -p "$OUT" "$WORK"
for v in $VERSIONS; do
    cd "$WORK"
    [ -f "Python-$v.tgz" ] || curl -sSfLO "https://www.python.org/ftp/python/$v/Python-$v.tgz"
    [ -d "Python-$v" ] || tar xzf "Python-$v.tgz"
    cd "Python-$v"
    [ -f pyconfig.h ] || ./configure -q --without-ensurepip >/dev/null 2>&1
    # pyc magic: Include/internal/pycore_magic_number.h (3.13+) or importlib (older)
    magic=$(sed -n 's/^#define PYC_MAGIC_NUMBER \([0-9]*\).*/\1/p' Include/internal/pycore_magic_number.h 2>/dev/null)
    [ -n "$magic" ] || magic=$(sed -n 's/^MAGIC_NUMBER = (\([0-9]*\)).*/\1/p' Lib/importlib/_bootstrap_external.py)
    if cc -DPy_BUILD_CORE ${magic:+-DPYF_MAGIC=$magic} -I. -IInclude -IInclude/internal -o "$WORK/offsets-$v" "$HERE/offsets.c" \
        && "$WORK/offsets-$v" > "$OUT/$v.json.tmp"; then
        mv "$OUT/$v.json.tmp" "$OUT/$v.json"
        echo "[gen_offsets] $v -> $OUT/$v.json"
    else
        rm -f "$OUT/$v.json.tmp" "$OUT/$v.json"
        echo "[gen_offsets] $v FAILED"
    fi
done

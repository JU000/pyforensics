#!/bin/bash
# Build statically linked CPython interpreters (libpython inside the executable, no
# libpython*.so) from source: the configure default (no --enable-shared).
# Installs to /opt/pystatic/<ver>/bin/python3.X. Run as root by `vmlab.py run`.
set -eu
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
VERSIONS="${*:-3.12.3 3.14.10}"
apt-get install -y -q build-essential libssl-dev zlib1g-dev libffi-dev libbz2-dev liblzma-dev \
    libsqlite3-dev libreadline-dev >/dev/null
mkdir -p /opt/src && cd /opt/src
for v in $VERSIONS; do
    prefix="/opt/pystatic/$v"
    minor="${v%.*}"
    if [ -x "$prefix/bin/python$minor" ]; then echo "[static] $v already built"; continue; fi
    [ -f "Python-$v.tar.xz" ] || curl -sSfLO "https://www.python.org/ftp/python/$v/Python-$v.tar.xz"
    rm -rf "Python-$v" && tar xf "Python-$v.tar.xz" && cd "Python-$v"
    ./configure --prefix="$prefix" --without-ensurepip -q
    make -s -j"$(nproc)" >/dev/null 2>&1
    make -s install >/dev/null 2>&1
    cd /opt/src
    echo "[static] $v -> $prefix/bin/python$minor  $("$prefix/bin/python$minor" -c 'import sysconfig;print("shared=%s" % sysconfig.get_config_var("Py_ENABLE_SHARED"))')"
done

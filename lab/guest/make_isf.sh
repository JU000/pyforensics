#!/bin/bash
# Build a Volatility 3 ISF for the running guest kernel (run as root by `vmlab.py isf`).
# Output: /tmp/isf/<name>.json.xz and /tmp/isf/NAME (the file name).
set -eu
export DEBIAN_FRONTEND=noninteractive
K="$(uname -r)"
log() { echo "[isf] $*"; }
mkdir -p /tmp/isf

if [ ! -f /etc/apt/sources.list.d/ddebs.list ]; then
    apt-get install -y -q ubuntu-dbgsym-keyring >/dev/null
    . /etc/os-release
    printf 'deb http://ddebs.ubuntu.com %s main restricted universe multiverse\ndeb http://ddebs.ubuntu.com %s-updates main restricted universe multiverse\n' \
        "$VERSION_CODENAME" "$VERSION_CODENAME" > /etc/apt/sources.list.d/ddebs.list
    apt-get update -q
fi

VMLINUX="/usr/lib/debug/boot/vmlinux-$K"
if [ ! -f "$VMLINUX" ]; then
    log "installing kernel dbgsym for $K (large download)"
    apt-get install -y -q "linux-image-unsigned-$K-dbgsym" >/dev/null || apt-get install -y -q "linux-image-$K-dbgsym" >/dev/null
fi
[ -f "$VMLINUX" ] || { log "vmlinux with debug info not found"; exit 1; }

# dwarf2json needs several GB of RAM for an Ubuntu kernel; the lab VM is small.
if ! swapon --show | grep -q /swap-isf; then
    fallocate -l 8G /swap-isf && chmod 600 /swap-isf && mkswap /swap-isf >/dev/null && swapon /swap-isf
fi

D2J=/usr/local/bin/dwarf2json
if [ ! -x "$D2J" ]; then
    curl -sSfL -o "$D2J" https://github.com/volatilityfoundation/dwarf2json/releases/latest/download/dwarf2json-linux-amd64
    chmod +x "$D2J"
fi

NAME="ubuntu-$K.json.xz"
log "running dwarf2json"
"$D2J" linux --elf "$VMLINUX" --system-map "/boot/System.map-$K" | xz -T0 > "/tmp/isf/$NAME"
echo "$NAME" > /tmp/isf/NAME
chmod 644 /tmp/isf/*
swapoff /swap-isf && rm -f /swap-isf
log "done: /tmp/isf/$NAME ($(du -h "/tmp/isf/$NAME" | cut -f1))"

#!/bin/bash
# Guest provisioning (run as root by `vmlab.py provision`). Idempotent.
# Installs the Python test matrix:
#   - distro/deadsnakes builds (libpython shared):  3.8, 3.9 (static), 3.10, 3.11, 3.12 (system), 3.13, 3.14 (+3.13/3.14 nogil if available)
#   - uv python-build-standalone builds (static):    3.10, 3.12, 3.13, 3.14
set -u
export DEBIAN_FRONTEND=noninteractive
# needrestart would restart open-vm-tools mid-run; list-only mode.
export NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1
mkdir -p /etc/needrestart/conf.d && echo "\$nrconf{restart} = 'l';" > /etc/needrestart/conf.d/99-pyf.conf
log() { echo "[provision] $*"; }

# Keep the kernel fixed: the ISF must match the kernel in every dump.
systemctl disable --now unattended-upgrades apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
apt-mark hold "linux-image-$(uname -r)" "linux-modules-$(uname -r)" linux-image-virtual linux-virtual \
    linux-generic linux-image-generic >/dev/null 2>&1 || true

log "deadsnakes"
apt-get update -q
apt-get install -y -q software-properties-common gdb >/dev/null
add-apt-repository -y ppa:deadsnakes/ppa >/dev/null
apt-get update -q
for v in 3.8 3.9 3.10 3.11 3.13 3.14; do
    apt-get install -y -q "python$v" "python$v-venv" >/dev/null && log "python$v ok" || log "python$v FAILED"
done
for v in 3.13 3.14; do
    apt-get install -y -q "python$v-nogil" >/dev/null 2>&1 && log "python$v-nogil ok" || log "python$v-nogil not available"
done

log "uv standalone builds (user pyf)"
if [ ! -x /home/pyf/.local/bin/uv ]; then
    sudo -u pyf -H bash -c 'curl -LsSf https://astral.sh/uv/install.sh | sh' >/dev/null
fi
sudo -u pyf -H /home/pyf/.local/bin/uv python install 3.10 3.12 3.13 3.14 >/dev/null 2>&1 || log "uv python install had errors"

log "matrix:"
for exe in /usr/bin/python3.8 /usr/bin/python3.9 /usr/bin/python3.10 /usr/bin/python3.11 /usr/bin/python3.12 /usr/bin/python3.13 /usr/bin/python3.14 \
           /usr/bin/python3.13t /usr/bin/python3.14t; do
    [ -x "$exe" ] && echo "  distro  $exe  $($exe -c 'import sys,sysconfig;print(sys.version.split()[0], "shared=%s" % sysconfig.get_config_var("Py_ENABLE_SHARED"))')"
done
for exe in $(sudo -u pyf -H /home/pyf/.local/bin/uv python find --all 2>/dev/null; ls -d /home/pyf/.local/share/uv/python/*/bin/python3.?? 2>/dev/null); do
    [ -x "$exe" ] && echo "  uv      $exe  $($exe -c 'import sys,sysconfig;print(sys.version.split()[0], "shared=%s" % sysconfig.get_config_var("Py_ENABLE_SHARED"))')"
done | sort -u
log "kernel $(uname -r)"

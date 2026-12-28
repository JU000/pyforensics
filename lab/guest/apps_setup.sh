#!/bin/bash
# One-time: venvs with real applications for the false-positive corpus (run as root).
#   3.8 requests | 3.9 flask | 3.10 django | 3.11 aiohttp | 3.12 flask (clean + .pth-infected copy)
#   3.13 jupyter_server + ipykernel | 3.14 fastapi + uvicorn + requests
set -u
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -q python3.8-venv python3.9-venv python3.11-venv python3.12-venv >/dev/null || echo "venv packages: some failed"
A=/home/pyf/apps; mkdir -p $A
mk() {  # mk NAME PYTHON PKG...
    local name=$1 py=$2; shift 2
    [ -x "$A/$name/bin/python" ] || "$py" -m venv "$A/$name" || { echo "[apps] $name venv FAILED"; return; }
    "$A/$name/bin/python" -m pip install -q --disable-pip-version-check "$@" >/dev/null 2>&1 \
        && echo "[apps] $name ok: $("$A/$name/bin/python" -m pip freeze 2>/dev/null | grep -icE "^($(echo "$@" | tr ' ' '|'))=") pkgs" \
        || echo "[apps] $name pip FAILED"
}
mk v38 python3.8 requests
mk v39 python3.9 flask
mk v310 python3.10 django
mk v311 python3.11 aiohttp
mk v312 python3.12 flask
mk v312pth python3.12 flask
mk v313 python3.13 jupyter_server ipykernel
mk v314 python3.14 fastapi uvicorn requests
chown -R pyf:pyf $A
du -sh $A

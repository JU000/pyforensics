#!/usr/bin/env python3
"""vmlab - VMware Workstation lab for pyforensics (Windows host, no WSL/Hyper-V).

Only uses tools shipped with VMware Workstation (vmrun.exe, vmware-vdiskmanager.exe)
plus pycdlib (seed ISO). Usage (from the repo root):

    uv run --with pycdlib lab/vmlab.py create        # OVA -> VMDK, cloud-init seed ISO, .vmx
    uv run --with pycdlib lab/vmlab.py start
    uv run --with pycdlib lab/vmlab.py wait          # until VMware Tools answers guest ops
    uv run --with pycdlib lab/vmlab.py provision     # pythons 3.10/3.12/3.13/3.14 (+uv builds)
    uv run --with pycdlib lab/vmlab.py isf           # kernel dbgsym + dwarf2json -> %PYF_DATA%/symbols
    uv run --with pycdlib lab/vmlab.py put scenarios/x.py /home/pyf/x.py
    uv run --with pycdlib lab/vmlab.py run "python3.14 /home/pyf/x.py"
    uv run --with pycdlib lab/vmlab.py dump e1_pep768_314
    uv run --with pycdlib lab/vmlab.py stop

The guest account (pyf) exists only on this NAT-ed lab VM. Its password comes from
the environment variable PYF_LAB_PASSWORD or from the file lab/.lab_password (not in
the repository); ``create`` makes a random one when neither exists.
"""

from __future__ import annotations

import argparse
import io
import os
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import time
import urllib.request
from pathlib import Path

def _vmware_dir() -> Path:
    if os.environ.get("VMWARE_DIR"):
        return Path(os.environ["VMWARE_DIR"])
    for d in (r"C:\Program Files (x86)\VMware\VMware Workstation",
              r"C:\Program Files\VMware\VMware Workstation"):
        if (Path(d) / "vmrun.exe").exists():
            return Path(d)
    return Path(r"C:\Program Files (x86)\VMware\VMware Workstation")


VMWARE_DIR = _vmware_dir()
VMRUN = VMWARE_DIR / "vmrun.exe"
VDISKMANAGER = VMWARE_DIR / "vmware-vdiskmanager.exe"

VMDIR = Path(os.environ.get("PYF_VMDIR", r"E:\pyf-vms\pyf-guest"))
DUMPS = Path(os.environ.get("PYF_DUMPS", r"E:\pyf-dumps"))
DATA = Path(os.environ.get("PYF_DATA", Path.home() / "pyf-data"))
DOWNLOADS = Path(os.environ.get("PYF_VM_DOWNLOADS", r"E:\pyf-vms\downloads"))

VM_NAME = "pyf-guest"
VMX = VMDIR / f"{VM_NAME}.vmx"
DISK = VMDIR / f"{VM_NAME}.vmdk"
SEED = VMDIR / "seed.iso"

OVA_URL = "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.ova"
OVA = DOWNLOADS / "noble-server-cloudimg-amd64.ova"

GUEST_USER = "pyf"
PASSWORD_FILE = Path(__file__).resolve().parent / ".lab_password"
MEM_MB = int(os.environ.get("PYF_VM_MEM_MB", "2048"))  # small RAM -> small dumps
CPUS = int(os.environ.get("PYF_VM_CPUS", "2"))
DISK_GB = int(os.environ.get("PYF_VM_DISK_GB", "24"))

REPO = Path(__file__).resolve().parent.parent


def lab_password(create: bool = False) -> str:
    """The guest account's password; ``create`` makes and stores one if there is none."""
    if os.environ.get("PYF_LAB_PASSWORD"):
        return os.environ["PYF_LAB_PASSWORD"]
    if PASSWORD_FILE.exists():
        return PASSWORD_FILE.read_text(encoding="utf-8").strip()
    if not create:
        raise SystemExit(f"[vmlab] no guest password: set PYF_LAB_PASSWORD or write it to {PASSWORD_FILE}")
    password = secrets.token_hex(12)
    PASSWORD_FILE.write_text(password + "\n", encoding="utf-8")
    log(f"new guest password stored in {PASSWORD_FILE}")
    return password


def log(msg: str) -> None:
    print(f"[vmlab] {msg}", flush=True)


def sh(args, check=True, capture=False, timeout=None) -> subprocess.CompletedProcess:
    args = [str(a) for a in args]
    res = subprocess.run(args, capture_output=capture, text=True, timeout=timeout)
    if check and res.returncode != 0:
        detail = (res.stdout or "") + (res.stderr or "") if capture else ""
        shown = ["***" if prev == "-gp" else a for prev, a in zip([""] + args, args)]
        raise SystemExit(f"[vmlab] command failed ({res.returncode}): {' '.join(shown)}\n{detail}")
    return res


def vmrun(*args, check=True, capture=True, timeout=None) -> subprocess.CompletedProcess:
    return sh([VMRUN, "-T", "ws", *args], check=check, capture=capture, timeout=timeout)


def vmrun_guest(*args, check=True, timeout=None) -> subprocess.CompletedProcess:
    return sh([VMRUN, "-T", "ws", "-gu", GUEST_USER, "-gp", lab_password(), *args],
              check=check, capture=True, timeout=timeout)


# ----------------------------------------------------------------- create
USER_DATA = textwrap.dedent(f"""\
    #cloud-config
    hostname: {VM_NAME}
    users:
      - name: {GUEST_USER}
        groups: [sudo]
        shell: /bin/bash
        sudo: ALL=(ALL) NOPASSWD:ALL
        lock_passwd: false
        plain_text_passwd: @PASSWORD@
    ssh_pwauth: true
    package_update: true
    packages: [open-vm-tools, xz-utils, curl, build-essential]
    runcmd:
      - [systemctl, enable, --now, open-vm-tools]
      - [sh, -c, "echo kernel.yama.ptrace_scope=0 > /etc/sysctl.d/99-pyf.conf && sysctl --system"]
      - [touch, /var/lib/cloud/pyf-ready]
""")
META_DATA = f"instance-id: {VM_NAME}-001\nlocal-hostname: {VM_NAME}\n"

VMX_TEMPLATE = """\
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "18"
displayName = "{name}"
guestOS = "ubuntu-64"
memsize = "{mem}"
numvcpus = "{cpus}"
firmware = "bios"
pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
pciBridge5.present = "TRUE"
pciBridge5.virtualDev = "pcieRootPort"
pciBridge5.functions = "8"
pciBridge6.present = "TRUE"
pciBridge6.virtualDev = "pcieRootPort"
pciBridge6.functions = "8"
pciBridge7.present = "TRUE"
pciBridge7.virtualDev = "pcieRootPort"
pciBridge7.functions = "8"
scsi0.present = "TRUE"
scsi0.virtualDev = "pvscsi"
scsi0:0.present = "TRUE"
scsi0:0.fileName = "{disk}"
sata0.present = "TRUE"
sata0:1.present = "TRUE"
sata0:1.deviceType = "cdrom-image"
sata0:1.fileName = "{seed}"
ethernet0.present = "TRUE"
ethernet0.connectionType = "nat"
ethernet0.virtualDev = "vmxnet3"
ethernet0.addressType = "generated"
serial0.present = "TRUE"
serial0.fileType = "file"
serial0.fileName = "serial.log"
tools.syncTime = "TRUE"
mainMem.useNamedFile = "TRUE"
sched.mem.pshare.enable = "FALSE"
isolation.tools.copy.disable = "TRUE"
isolation.tools.paste.disable = "TRUE"
"""


def make_seed_iso(path: Path) -> None:
    import pycdlib

    user_data = USER_DATA.replace("@PASSWORD@", lab_password(create=True))
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident="cidata")
    for name, text in (("user-data", user_data), ("meta-data", META_DATA)):
        data = text.encode()
        iso_name = "/" + name.replace("-", "").upper()[:8] + ".;1"
        iso.add_fp(io.BytesIO(data), len(data), iso_name, rr_name=name, joliet_path="/" + name)
    iso.write(str(path))
    iso.close()


def download(url: str, dest: Path) -> None:
    if dest.exists() and dest.stat().st_size > 0:
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    log(f"downloading {url}")
    tmp = dest.with_suffix(dest.suffix + ".part")
    with urllib.request.urlopen(url) as r, open(tmp, "wb") as f:
        shutil.copyfileobj(r, f, 1 << 20)
    tmp.replace(dest)


def cmd_create(args) -> None:
    if VMX.exists() and not args.force:
        raise SystemExit(f"[vmlab] {VMX} exists (use --force to recreate)")
    VMDIR.mkdir(parents=True, exist_ok=True)
    if DISK.exists() and not args.force:
        log(f"reusing existing {DISK.name}")
    else:
        build_disk()
    make_seed_iso(SEED)
    VMX.write_text(
        VMX_TEMPLATE.format(name=VM_NAME, mem=MEM_MB, cpus=CPUS, disk=DISK.name, seed=SEED.name),
        encoding="utf-8",
    )
    log(f"created {VMX}")


def build_disk() -> None:
    download(OVA_URL, OVA)
    with tempfile.TemporaryDirectory(dir=VMDIR) as tmp:
        with tarfile.open(OVA) as tar:
            members = [m for m in tar.getmembers() if m.name.endswith(".vmdk")]
            if not members:
                raise SystemExit("[vmlab] no .vmdk inside the OVA")
            tar.extract(members[0], tmp, filter="data")
        src = Path(tmp) / members[0].name
        if DISK.exists():
            DISK.unlink()
        log(f"converting {src.name} (streamOptimized) -> monolithic sparse VMDK")
        sh([VDISKMANAGER, "-r", src, "-t", "0", DISK], capture=True)
    log(f"growing disk to {DISK_GB} GB (cloud-init growpart extends the root fs on boot)")
    sh([VDISKMANAGER, "-x", f"{DISK_GB}GB", DISK], capture=True)


# ------------------------------------------------------------ lifecycle
def cmd_start(args) -> None:
    vmrun("start", VMX, "gui" if args.gui else "nogui", capture=False)
    log("started")


def cmd_stop(args) -> None:
    vmrun("stop", VMX, "hard" if args.hard else "soft", check=False, capture=False)


def cmd_status(args) -> None:
    print(vmrun("list").stdout.strip())
    print("tools:", vmrun("checkToolsState", VMX, check=False).stdout.strip())
    print("ip:", vmrun("getGuestIPAddress", VMX, check=False).stdout.strip())


def guest_ok() -> bool:
    r = vmrun_guest("runProgramInGuest", VMX, "/usr/bin/test", "-f", "/var/lib/cloud/pyf-ready",
                    check=False, timeout=120)
    return r.returncode == 0


def cmd_wait(args) -> None:
    deadline = time.time() + args.timeout
    while time.time() < deadline:
        state = vmrun("checkToolsState", VMX, check=False).stdout.strip()
        # Workstation 16 reports open-vm-tools as "installed" even while running.
        if state in ("running", "installed") and guest_ok():
            log("guest ready (tools running, cloud-init finished)")
            return
        log(f"waiting... tools={state or '?'}")
        time.sleep(15)
    raise SystemExit("[vmlab] timeout waiting for guest; check serial.log in the VM directory")


# ------------------------------------------------------------ guest ops
def shquote(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


def run_in_guest(command: str, timeout: int = 3600, quiet: bool = False) -> int:
    """Run ``command`` with bash in the guest, print its output, return its exit code.

    The command is started detached (setsid) and polled for its exit-code file, so it
    survives a restart of vmtoolsd (e.g. needrestart during apt) and vmrun never hangs.
    """
    tag = f"vmlab_{int(time.time() * 1000)}"
    out_f, rc_f = f"/tmp/{tag}.out", f"/tmp/{tag}.rc"
    # Ship the command as a script file: no quoting through vmrun's command line.
    script = (
        f"cd /home/{GUEST_USER}\n"
        f"( {command}\n) > {out_f} 2>&1\n"
        f"echo $? > {rc_f}.tmp\n"
        f"mv {rc_f}.tmp {rc_f}\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        local = Path(tmp) / f"{tag}.sh"
        local.write_bytes(script.encode())
        vmrun_guest("CopyFileFromHostToGuest", VMX, local, f"/tmp/{tag}.sh", timeout=120)
    vmrun_guest("runProgramInGuest", VMX, "-noWait", "/usr/bin/setsid", "-f", "/bin/bash", f"/tmp/{tag}.sh",
                check=True, timeout=120)
    deadline = time.time() + timeout
    delay = 0.5
    while time.time() < deadline:
        r = vmrun_guest("fileExistsInGuest", VMX, rc_f, check=False, timeout=120)
        if r.returncode == 0 and "does not exist" not in (r.stdout or ""):
            break
        time.sleep(delay)
        delay = min(delay * 2, 10)
    else:
        log(f"timeout after {timeout}s; command keeps running in the guest ({out_f})")
        return 124
    with tempfile.TemporaryDirectory() as tmp:
        out, rc = Path(tmp) / "out", Path(tmp) / "rc"
        vmrun_guest("CopyFileFromGuestToHost", VMX, out_f, out, check=False)
        vmrun_guest("CopyFileFromGuestToHost", VMX, rc_f, rc, check=False)
        text = out.read_text(errors="replace") if out.exists() else ""
        code = int(rc.read_text().strip() or 255) if rc.exists() else 255
    vmrun_guest("runProgramInGuest", VMX, "/bin/rm", "-f", out_f, rc_f, f"/tmp/{tag}.sh", check=False)
    if text and not quiet:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    return code


def cmd_run(args) -> None:
    if args.background:
        tag = f"bg_{int(time.time() * 1000)}"
        script = f"cd /home/{GUEST_USER}\nexec > /tmp/{tag}.log 2>&1 < /dev/null\n{args.command}\n"
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp) / f"{tag}.sh"
            local.write_bytes(script.encode())
            vmrun_guest("CopyFileFromHostToGuest", VMX, local, f"/tmp/{tag}.sh", timeout=120)
        vmrun_guest("runProgramInGuest", VMX, "-noWait", "/usr/bin/setsid", "-f", "/bin/bash", f"/tmp/{tag}.sh",
                    timeout=120)
        log(f"started in background (log: /tmp/{tag}.log)")
        return
    sys.exit(run_in_guest(args.command, timeout=args.timeout))


def cmd_put(args) -> None:
    vmrun_guest("CopyFileFromHostToGuest", VMX, Path(args.src).resolve(), args.dst)
    log(f"put {args.src} -> {args.dst}")


def cmd_get(args) -> None:
    vmrun_guest("CopyFileFromGuestToHost", VMX, args.src, Path(args.dst).resolve())
    log(f"got {args.src} -> {args.dst}")


def put_and_run(local: Path, remote: str, sudo: bool = True, timeout: int = 7200) -> int:
    vmrun_guest("CopyFileFromHostToGuest", VMX, local, remote)
    return run_in_guest(f"{'sudo ' if sudo else ''}bash {remote}", timeout=timeout)


def cmd_provision(args) -> None:
    sys.exit(put_and_run(REPO / "lab" / "guest" / "provision.sh", "/tmp/provision.sh"))


def cmd_isf(args) -> None:
    rc = put_and_run(REPO / "lab" / "guest" / "make_isf.sh", "/tmp/make_isf.sh")
    if rc != 0:
        sys.exit(rc)
    with tempfile.TemporaryDirectory() as tmp:
        lst = Path(tmp) / "name"
        vmrun_guest("CopyFileFromGuestToHost", VMX, "/tmp/isf/NAME", lst)
        name = lst.read_text().strip()
    dest = DATA / "symbols" / "linux" / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    vmrun_guest("CopyFileFromGuestToHost", VMX, f"/tmp/isf/{name}", dest)
    log(f"ISF -> {dest}")


# ------------------------------------------------------------------ dump
def cmd_dump(args) -> None:
    out = DUMPS / args.name
    out.mkdir(parents=True, exist_ok=True)
    if args.sync:
        run_in_guest("sync", quiet=True)
    log("suspending")
    vmrun("suspend", VMX, "hard" if args.hard else "soft", capture=False)
    try:
        vmems = sorted(VMDIR.glob("*.vmem"), key=lambda p: p.stat().st_mtime)
        vmsss = sorted(VMDIR.glob("*.vmss"), key=lambda p: p.stat().st_mtime)
        if not vmems or not vmsss:
            raise SystemExit("[vmlab] no .vmem/.vmss after suspend")
        for src, ext in ((vmems[-1], ".vmem"), (vmsss[-1], ".vmss")):
            dst = out / f"{args.name}{ext}"
            log(f"copy {src.name} -> {dst}")
            shutil.copyfile(src, dst)
    finally:
        if not args.no_resume:
            log("resuming")
            vmrun("start", VMX, "nogui", capture=False)
    log(f"dump ready: {out / (args.name + '.vmem')}")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create"); c.add_argument("--force", action="store_true"); c.set_defaults(fn=cmd_create)
    c = sub.add_parser("start"); c.add_argument("--gui", action="store_true"); c.set_defaults(fn=cmd_start)
    c = sub.add_parser("stop"); c.add_argument("--hard", action="store_true"); c.set_defaults(fn=cmd_stop)
    sub.add_parser("status").set_defaults(fn=cmd_status)
    c = sub.add_parser("wait"); c.add_argument("--timeout", type=int, default=1200); c.set_defaults(fn=cmd_wait)
    c = sub.add_parser("run"); c.add_argument("command"); c.add_argument("--background", "-b", action="store_true")
    c.add_argument("--timeout", type=int, default=3600); c.set_defaults(fn=cmd_run)
    c = sub.add_parser("put"); c.add_argument("src"); c.add_argument("dst"); c.set_defaults(fn=cmd_put)
    c = sub.add_parser("get"); c.add_argument("src"); c.add_argument("dst"); c.set_defaults(fn=cmd_get)
    sub.add_parser("provision").set_defaults(fn=cmd_provision)
    sub.add_parser("isf").set_defaults(fn=cmd_isf)
    c = sub.add_parser("dump"); c.add_argument("name"); c.add_argument("--hard", action="store_true")
    c.add_argument("--no-resume", action="store_true"); c.add_argument("--sync", action="store_true")
    c.set_defaults(fn=cmd_dump)
    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()

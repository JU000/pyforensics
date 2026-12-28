#!/usr/bin/env python3
"""Run a sealed blind test in the lab VM and take the dump, without showing its content.

    python lab/blind3.py [--dir E:\\pyf-blind3] [--name blind3] [--no-dump]

DIR holds ``guest/`` (with run.sh, check.sh) and ``ANSWER_KEY.md``. The key is only hashed. Everything the scenario
prints goes to DIR/run.log and the process list to DIR/ps.txt; the screen and DUMPS/NAME/SEALED.json get hashes and
exit codes only. The guest is rebooted first, so that nothing of earlier experiments is in memory.
"""

import argparse
import contextlib
import hashlib
import io
import json
import re
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vmlab  # noqa: E402

HOME = "/home/pyf/b3"
TEXT = {".sh", ".py", ".txt", ".json", ".cfg", ".ini", ".toml", ".csv", ".md", ".c", ".pth", ".yaml", ".yml", ""}
RISKY = re.compile(rb"\b(sudo|apt|apt-get|pip3?|curl|wget|insmod|modprobe|crontab|systemctl|mkfs|shutdown)\b"
                   rb"|\brm\s+-\w+\s+(/|~|\$HOME)(?!home/pyf/b3|tmp/b3_)")
IPV4 = re.compile(rb"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pack(guest: Path):
    """The tar for the guest (LF line ends in text files) and warnings as (file, line number, reason)."""
    buf, warnings = io.BytesIO(), []
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for p in sorted(x for x in guest.rglob("*") if x.is_file()):
            rel, data = p.relative_to(guest).as_posix(), p.read_bytes()
            if re.search(r"answer|key\.md$", rel, re.I):
                raise SystemExit(f"[blind3] the answer key must not be in guest/: {rel}")
            if p.suffix.lower() in TEXT and b"\0" not in data:
                data = data.replace(b"\r\n", b"\n")
                for n, line in enumerate(data.split(b"\n"), 1):
                    if RISKY.search(line):
                        warnings.append((rel, n, "system command"))
                    if any(not a.startswith((b"127.", b"0.0.0.0")) for a in IPV4.findall(line)):
                        warnings.append((rel, n, "address outside 127.0.0.1"))
            info = tarfile.TarInfo(rel)
            info.size, info.mode, info.mtime = len(data), 0o755 if p.suffix == ".sh" else 0o644, int(time.time())
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue(), warnings


def guest(command: str, log: Path, timeout: int) -> int:
    """Run in the guest; its output goes to the log file, not to the screen."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = vmlab.run_in_guest(command, timeout=timeout)
    with log.open("a", encoding="utf-8") as f:
        f.write(f"$ {command}\n{out.getvalue()}\n[exit {rc}]\n")
    return rc


def boot_id(tmp: Path) -> str:
    f = tmp / "boot"
    f.unlink(missing_ok=True)
    # /proc files report size 0, so copy it to a normal file first
    vmlab.run_in_guest("cat /proc/sys/kernel/random/boot_id > /tmp/b3_boot", quiet=True, timeout=60)
    vmlab.vmrun_guest("CopyFileFromGuestToHost", vmlab.VMX, "/tmp/b3_boot", f)
    return f.read_text().strip()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", type=Path, default=Path(r"E:\pyf-blind3"))
    ap.add_argument("--name", default="blind3")
    ap.add_argument("--no-dump", action="store_true", help="rehearsal: everything except the dump")
    ap.add_argument("--accept-warnings", action="store_true", help="go on although lines were flagged")
    a = ap.parse_args()
    src, key, log = a.dir / "guest", a.dir / "ANSWER_KEY.md", a.dir / "run.log"
    for need in (src / "run.sh", src / "check.sh", key):
        if not need.is_file():
            raise SystemExit(f"[blind3] missing: {need}")
    if not a.no_dump and (vmlab.DUMPS / a.name).exists():
        raise SystemExit(f"[blind3] {vmlab.DUMPS / a.name} exists already; choose another --name")
    data, warnings = pack(src)
    if warnings and not a.accept_warnings:
        print("[blind3] please look at these lines yourself (do not paste them to the analyst):")
        for rel, n, why in warnings[:30]:
            print(f"  {rel}:{n}  {why}")
        raise SystemExit("[blind3] stopped. If they are harmless, run again with --accept-warnings")
    sealed = {"key_sha256": sha(key.read_bytes()), "guest_sha256": sha("".join(
        f"{p.relative_to(src).as_posix()} {sha(p.read_bytes())}\n" for p in sorted(src.rglob("*")) if p.is_file()).encode())}
    log.write_text("", encoding="utf-8")
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        vmlab.log("rebooting the guest")
        old = boot_id(tmp)
        vmlab.run_in_guest("(sleep 3; sudo -n systemctl reboot) > /dev/null 2>&1 &", quiet=True, timeout=60)
        time.sleep(20)
        with contextlib.redirect_stdout(io.StringIO()):
            vmlab.cmd_wait(SimpleNamespace(timeout=600))
        if boot_id(tmp) == old:
            raise SystemExit("[blind3] the guest did not reboot")
        (tmp / "b3.tar").write_bytes(data)
        vmlab.vmrun_guest("CopyFileFromHostToGuest", vmlab.VMX, tmp / "b3.tar", "/tmp/b3.tar")
        if guest(f"rm -rf {HOME} && mkdir {HOME} && tar -xf /tmp/b3.tar -C {HOME} && rm /tmp/b3.tar", log, 120):
            raise SystemExit("[blind3] unpacking failed, see run.log")
        for script, limit in (("run.sh", 900), ("check.sh", 300)):
            vmlab.log(f"{script} ...")
            rc = guest(f"cd {HOME} && bash ./{script}", log, limit)
            sealed[script] = rc
            if rc:
                raise SystemExit(f"[blind3] {script} ended with {rc}. Give {log} to the author, not to the analyst")
        guest("ps -eo pid,ppid,lstart,args > /tmp/b3_ps", log, 60)
        vmlab.vmrun_guest("CopyFileFromGuestToHost", vmlab.VMX, "/tmp/b3_ps", a.dir / "ps.txt")
    sealed["time"] = time.strftime("%Y-%m-%d %H:%M:%S")
    if not a.no_dump:
        vmlab.cmd_dump(SimpleNamespace(name=a.name, sync=True, hard=False, no_resume=False))
        (vmlab.DUMPS / a.name / "SEALED.json").write_text(json.dumps(sealed, indent=1), encoding="utf-8")
    print(json.dumps(sealed, indent=1))
    print("[blind3] done. Tell the analyst: \"blind3 ready\". Do not send the key, run.log or ps.txt.")


if __name__ == "__main__":
    main()

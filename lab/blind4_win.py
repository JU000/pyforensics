#!/usr/bin/env python3
"""Run a sealed blind test in the Windows lab VM and take the dump, without showing its content.

    python lab/blind4_win.py [--dir E:\\pyf-blind4] [--name blind4] [--no-dump]

DIR holds ``guest/`` (with run.ps1, check.ps1) and ``ANSWER_KEY.md``. The key is only hashed. The guest work is one job
for ``winshare\\agent.ps1``, which the user starts in the VM after a restart. Everything the scenario prints goes to
DIR/run.log and the process list to DIR/ps.txt; the screen and DUMPS/NAME/SEALED.json get hashes and exit codes only.
"""

import argparse
import io
import json
import os
import re
import shutil
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import vmlab
from blind3 import IPV4, TEXT, sha

VMDIR = Path(os.environ.get("PYF_WIN_VMDIR", r"E:\pyf-vms\pyf-win10"))
SHARE = Path(os.environ.get("PYF_WIN_SHARE", r"E:\pyf-vms\winshare"))
JOB = "b4_run"
FREE_GB = 6  # a dump is 4 GB
RISKY = re.compile(
    rb"\\\\vmware-host|Shared Folders|MpPreference|\bschtasks\b|ScheduledTask|New-Service|\bsc(\.exe)?\s+create\b"
    rb"|\breg(\.exe)?\s+(add|delete|import)\b|\bHK(LM|CU|EY_)|\bwinreg\b|\bbcdedit\b|\bnetsh\b|\bvssadmin\b|\bformat\s+\w:"
    rb"|\bshutdown\b|Restart-Computer|Stop-Computer|\bRunAs\b|\bpip3?\s+(install|download)\b|\b(curl|wget|bitsadmin|certutil)\b"
    rb"|Start Menu|\bStartup\b", re.I)

# @SHARE@ and @WORK@ are filled in by job(); nothing is written to the job's own output
GUEST_JOB = r"""
$share = "@SHARE@"; $work = "@WORK@"
$log = "$env:TEMP\b4_out.txt"
$res = @{ boot_minutes = [int]((Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalMinutes }
function Invoke-Step([string]$name, [int]$limit) {
    # Start-Process, not a pipe: background children inherit a pipe and would keep it open
    $p = Start-Process powershell.exe -ArgumentList "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "$work\$name" `
        -WorkingDirectory $work -RedirectStandardOutput $log -RedirectStandardError "$log.err" -WindowStyle Hidden -PassThru
    $null = $p.Handle   # without this ExitCode stays empty in PowerShell 5.1
    if ($p.WaitForExit($limit * 1000)) { $rc = $p.ExitCode } else { $rc = "timeout" }
    "### $name -> $rc", (Get-Content $log -Raw), (Get-Content "$log.err" -Raw) | Add-Content "$share\run.log" -Encoding UTF8
    return $rc
}
try {
    if (Test-Path $work) { throw "work folder exists" }
    New-Item -ItemType Directory -Force $work | Out-Null
    Expand-Archive "$share\guest.zip" $work -ErrorAction Stop
    $res["run.ps1"] = Invoke-Step "run.ps1" 900
    if ($res["run.ps1"] -eq 0) { $res["check.ps1"] = Invoke-Step "check.ps1" 300 }
    Get-CimInstance Win32_Process | Sort-Object ProcessId | ForEach-Object {
        "{0,6} {1,6} {2:yyyy-MM-dd HH:mm:ss} {3} | {4}" -f $_.ProcessId, $_.ParentProcessId, $_.CreationDate, $_.Name, $_.CommandLine
    } | Set-Content "$share\ps.txt" -Encoding UTF8
} catch { $res["error"] = "$($_.Exception.GetType().Name)"; "$_" | Add-Content "$share\run.log" -Encoding UTF8 }
$res | ConvertTo-Json | Set-Content "$share\result.tmp" -Encoding ASCII
Move-Item "$share\result.tmp" "$share\result.json"
"""


def job(share: str, work: str) -> str:
    return GUEST_JOB.replace("@SHARE@", share).replace("@WORK@", work)


def pack(guest: Path):
    """The zip for the guest and warnings as (file, line number, reason)."""
    buf, warnings = io.BytesIO(), []
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(x for x in guest.rglob("*") if x.is_file()):
            rel, data = p.relative_to(guest).as_posix(), p.read_bytes()
            if re.search(r"answer|key\.md$", rel, re.I):
                raise SystemExit(f"[blind4] the answer key must not be in guest/: {rel}")
            if p.suffix.lower() in TEXT | {".ps1", ".bat", ".cmd", ".pyw", ".psm1"} and b"\0" not in data:
                for n, line in enumerate(data.split(b"\n"), 1):
                    if RISKY.search(line):
                        warnings.append((rel, n, "system command or path"))
                    if any(not a.startswith((b"127.", b"0.0.0.0")) for a in IPV4.findall(line)):
                        warnings.append((rel, n, "address outside 127.0.0.1"))
                if p.suffix.lower() == ".ps1" and not data.isascii() and not data.startswith(b"\xef\xbb\xbf"):
                    warnings.append((rel, 1, "not ASCII and no BOM: PowerShell 5.1 misreads it"))
            z.writestr(rel, data)
    return buf.getvalue(), warnings


def agent_alive() -> bool:
    try:
        seen = datetime.fromisoformat((SHARE / "outbox" / "agent_alive.txt").read_text("ascii", "ignore").strip())
    except (OSError, ValueError):
        return False
    return abs((datetime.now(timezone.utc).replace(tzinfo=None) - seen).total_seconds()) < 60


def remove(p: Path) -> None:
    for _ in range(20):  # the guest may keep a shared file open for a moment
        try:
            return p.unlink(missing_ok=True)
        except PermissionError:
            time.sleep(1)
    p.unlink(missing_ok=True)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", type=Path, default=Path(r"E:\pyf-blind4"))
    ap.add_argument("--name", default="blind4")
    ap.add_argument("--no-dump", action="store_true", help="rehearsal: everything except the dump")
    ap.add_argument("--accept-warnings", action="store_true", help="go on although lines were flagged")
    ap.add_argument("--max-uptime", type=int, default=60, help="minutes since the restart of the guest")
    a = ap.parse_args()
    src, key, out = a.dir / "guest", a.dir / "ANSWER_KEY.md", vmlab.DUMPS / a.name
    for need in (src / "run.ps1", src / "check.ps1", key):
        if not need.is_file():
            raise SystemExit(f"[blind4] missing: {need}")
    if not a.no_dump and out.exists():
        raise SystemExit(f"[blind4] {out} exists already; choose another --name")
    if not a.no_dump and shutil.disk_usage(vmlab.DUMPS).free < FREE_GB << 30:
        raise SystemExit(f"[blind4] less than {FREE_GB} GB free on the dump disk")
    data, warnings = pack(src)
    if warnings and not a.accept_warnings:
        print("[blind4] please look at these lines yourself (do not paste them to the analyst):")
        for rel, n, why in warnings[:30]:
            print(f"  {rel}:{n}  {why}")
        raise SystemExit("[blind4] stopped. If they are harmless, run again with --accept-warnings")
    if not agent_alive():
        raise SystemExit("[blind4] agent.ps1 is not running in the VM")
    sealed = {"key_sha256": sha(key.read_bytes()), "guest_sha256": sha("".join(
        f"{p.relative_to(src).as_posix()} {sha(p.read_bytes())}\n" for p in sorted(src.rglob("*")) if p.is_file()).encode())}

    drop = SHARE / "b4"
    drop.mkdir()  # fails if an earlier run was not cleaned up
    try:
        (drop / "guest.zip").write_bytes(data)
        tmp = SHARE / f"{JOB}.tmp"
        tmp.write_text(job(r"\\vmware-host\Shared Folders\pyf\b4", r"C:\pyf\b4"), encoding="ascii")
        tmp.replace(SHARE / "inbox" / f"{JOB}.ps1")
        vmlab.log("run.ps1 and check.ps1 in the guest ...")
        end = time.time() + 1500
        while not (drop / "result.json").exists():
            if time.time() > end:
                raise SystemExit("[blind4] no answer from the guest after 25 minutes")
            time.sleep(3)
        result = json.loads((drop / "result.json").read_text("ascii"))
    finally:
        for name in ("run.log", "ps.txt"):
            if (drop / name).exists():
                shutil.copyfile(drop / name, a.dir / name)
        for name in ("guest.zip", "run.log", "ps.txt", "result.json", "result.tmp"):
            remove(drop / name)
        drop.rmdir()
    sealed.update(result)
    if result.get("run.ps1") != 0 or result.get("check.ps1") != 0:
        print(json.dumps(sealed, indent=1))
        raise SystemExit(f"[blind4] the scenario failed. Give {a.dir / 'run.log'} to the author, not to the analyst")
    if result["boot_minutes"] > a.max_uptime and not a.no_dump:
        raise SystemExit(f"[blind4] the guest was started {result['boot_minutes']} minutes ago: restart it and run again")
    sealed["time"] = time.strftime("%Y-%m-%d %H:%M:%S")
    if not a.no_dump:
        time.sleep(60)
        vmlab.VMDIR, vmlab.VMX = VMDIR, VMDIR / "pyf-win10.vmx"
        vmlab.cmd_dump(SimpleNamespace(name=a.name, sync=False, hard=True, no_resume=False))
        (out / "SEALED.json").write_text(json.dumps(sealed, indent=1), encoding="utf-8")
    print(json.dumps(sealed, indent=1))
    print("[blind4] done.")


if __name__ == "__main__":
    main()

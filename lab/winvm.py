"""Create the Windows lab VM: an unattended, offline install of a released Windows 10 from Microsoft's ISO.

    python lab/winvm.py create ISO SHARE     (ISO: Win10_22H2_English_x64v1.iso, SHARE: folder shared as "pyf")

The VM has no network card: Python installers come in through the shared folder (SHARE/dl), and no update can
change the build under test. No product key is entered, so Windows stays unactivated. The account is a throwaway
local one with a random password, kept next to the VM and not in the repository. Setup accepts Microsoft's
licence terms; read them before you use this. VMware Workstation is needed.
"""
import io
import secrets
import subprocess
import sys
from pathlib import Path

import pycdlib

VMDIR = Path("E:/pyf-vms/pyf-win22h2")
NAME = "pyf-win22h2"
WS = Path("C:/Program Files/VMware/VMware Workstation")
HERE = Path(__file__).resolve().parent / "winvm"

VMX = r"""
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "19"
displayName = "{name}"
guestOS = "windows9-64"
firmware = "bios"
numvcpus = "2"
memsize = "4096"
nvram = "{name}.nvram"
pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
pciBridge5.present = "TRUE"
pciBridge5.virtualDev = "pcieRootPort"
pciBridge5.functions = "8"
hpet0.present = "TRUE"
vmci0.present = "TRUE"
usb.present = "TRUE"
ehci.present = "TRUE"
usb_xhci.present = "TRUE"
sata0.present = "TRUE"
sata0:0.present = "TRUE"
sata0:0.fileName = "{name}.vmdk"
sata0:1.present = "TRUE"
sata0:1.deviceType = "cdrom-image"
sata0:1.fileName = "{iso}"
sata0:2.present = "TRUE"
sata0:2.deviceType = "cdrom-image"
sata0:2.fileName = "answer.iso"
sata0:3.present = "TRUE"
sata0:3.deviceType = "cdrom-image"
sata0:3.fileName = "{tools}"
svga.autodetect = "TRUE"
mks.enable3d = "FALSE"
floppy0.present = "FALSE"
ethernet0.present = "FALSE"
sound.present = "FALSE"
tools.syncTime = "FALSE"
tools.upgrade.policy = "manual"
isolation.tools.hgfs.disable = "FALSE"
sharedFolder.maxNum = "1"
sharedFolder0.present = "TRUE"
sharedFolder0.enabled = "TRUE"
sharedFolder0.readAccess = "TRUE"
sharedFolder0.writeAccess = "TRUE"
sharedFolder0.hostPath = "{share}"
sharedFolder0.guestName = "pyf"
sharedFolder0.expiration = "never"
"""


def create(iso: Path, share: Path) -> None:
    vmx = VMDIR / f"{NAME}.vmx"
    if vmx.exists():
        sys.exit(f"{vmx} exists")
    VMDIR.mkdir(parents=True, exist_ok=True)
    pwfile = VMDIR / ".lab_password"
    if not pwfile.exists():
        pwfile.write_text(secrets.token_hex(8))
    answer = (HERE / "autounattend.xml").read_text(encoding="utf-8").replace("@PASSWORD@", pwfile.read_text().strip())
    cd = pycdlib.PyCdlib()
    cd.new(interchange_level=3, joliet=3, vol_ident="ANSWER")
    for name, data in (("autounattend.xml", answer.encode()), ("first.ps1", (HERE / "first.ps1").read_bytes())):
        cd.add_fp(io.BytesIO(data), len(data), "/" + name.upper().replace("AUTOUNATTEND", "AUTOUNAT") + ";1",
                  joliet_path="/" + name)
    cd.write(str(VMDIR / "answer.iso"))
    cd.close()
    subprocess.run([str(WS / "vmware-vdiskmanager.exe"), "-c", "-s", "40GB", "-a", "lsilogic", "-t", "0",
                    str(VMDIR / f"{NAME}.vmdk")], check=True, stdout=subprocess.DEVNULL)
    vmx.write_text(VMX.lstrip().format(name=NAME, iso=str(iso.resolve()), tools=str(WS / "windows.iso"),
                                       share=str(share.resolve())), encoding="utf-8")
    print("created", vmx)


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "create":
        sys.exit(__doc__)
    create(Path(sys.argv[2]), Path(sys.argv[3]))

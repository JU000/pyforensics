# pyforensics Windows lab: install python.org CPython 3.8-3.15 per-user under C:\pyf (no PATH, no launcher).
# Installers are taken from .\dl next to this script; a missing one is downloaded from python.org.
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$dl = Join-Path $here "dl"
$vers = "3.8.10", "3.9.13", "3.10.11", "3.11.9", "3.12.10", "3.13.17", "3.14.10", "3.15.2"
New-Item -ItemType Directory -Force C:\pyf | Out-Null
foreach ($v in $vers) {
    $p = $v.Split(".")
    $tag = "py" + $p[0] + $p[1]
    $dir = "C:\pyf\$tag"
    if (Test-Path "$dir\python.exe") { Write-Host "$tag already installed"; continue }
    # for a guest without a network, .\dl\<version> holds the installer and its freethreaded.msi (3.13+), which
    # the installer otherwise downloads from https://www.python.org/ftp/python/<version>/amd64/
    $exe = Join-Path $dl "$v\python-$v-amd64.exe"
    if (-not (Test-Path $exe)) { $exe = Join-Path $dl "python-$v-amd64.exe" }
    if (-not (Test-Path $exe)) {
        $exe = "C:\pyf\python-$v-amd64.exe"
        Write-Host "downloading $v"
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest "https://www.python.org/ftp/python/$v/python-$v-amd64.exe" -OutFile $exe -UseBasicParsing
    }
    $iargs = @("/quiet", "InstallAllUsers=0", "TargetDir=$dir", "Include_launcher=0", "InstallLauncherAllUsers=0",
              "PrependPath=0", "Shortcuts=0", "AssociateFiles=0", "Include_doc=0", "Include_test=0", "Include_tcltk=0")
    if ([int]$p[1] -ge 13) { $iargs += "Include_freethreaded=1" }
    Write-Host "installing $v -> $dir"
    $r = Start-Process -FilePath $exe -ArgumentList $iargs -Wait -PassThru
    if ($r.ExitCode -ne 0) { Write-Host "  installer exit code $($r.ExitCode)" -ForegroundColor Red }
}
Get-ChildItem C:\pyf\py3*\python3*.exe, C:\pyf\py3*\python.exe | ForEach-Object {
    $o = & $_.FullName -c "import sys,sysconfig; print(sys.version.split()[0], bool(sysconfig.get_config_var('Py_GIL_DISABLED')))"
    Write-Host ("{0,-32} {1}" -f $_.FullName, $o)
}
Write-Host "setup done"

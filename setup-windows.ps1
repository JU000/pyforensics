# pyforensics - one-time Windows host setup (no admin needed).
# Sets user env vars, creates data dirs, installs uv + a Volatility 3 venv.
#   powershell -ExecutionPolicy Bypass -File setup-windows.ps1
$ErrorActionPreference = 'Stop'

$proj  = $PSScriptRoot
$data  = Join-Path $env:USERPROFILE 'pyf-data'
$vmdir = 'E:\pyf-vms\pyf-guest'
$dumps = 'E:\pyf-dumps'
$volVersion = '2.28.2'

foreach ($d in @($data, "$data\symbols", "$data\downloads", $vmdir, $dumps, 'E:\pyf-vms\downloads')) {
    New-Item -ItemType Directory -Force $d | Out-Null
}

$uv = (Get-Command uv -ErrorAction SilentlyContinue).Source
if (-not $uv) {
    py -3 -m pip install --user --upgrade uv | Out-Null
    $uv = Get-ChildItem "$env:APPDATA\Python\Python3*\Scripts\uv.exe" | Select-Object -First 1 -ExpandProperty FullName
}
if (-not (Test-Path "$data\venv\Scripts\python.exe")) { & $uv venv "$data\venv" }
& $uv pip install --python "$data\venv\Scripts\python.exe" "volatility3==$volVersion" pytest pycdlib pefile

$vol = "$data\venv\Scripts\vol.exe"
$vars = @{ PYF_PROJ = $proj; PYF_DATA = $data; PYF_VMDIR = $vmdir; PYF_DUMPS = $dumps; PYF_VOL = $vol }
foreach ($k in $vars.Keys) {
    [Environment]::SetEnvironmentVariable($k, $vars[$k], 'User')
    Set-Item "env:$k" $vars[$k]
}
git config --global --add safe.directory ($proj -replace '\\', '/')   # E: is exFAT (no ownership info)

$vmware = 'C:\Program Files (x86)\VMware\VMware Workstation'
if (-not (Test-Path "$vmware\vmrun.exe")) { Write-Warning "vmrun.exe not found under $vmware" }
Write-Host "OK. uv=$uv  vol=$vol  (open a new shell to pick up PYF_* variables)"

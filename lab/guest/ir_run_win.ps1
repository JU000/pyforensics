# IR case dump (Windows "workstation"): cases A (.pth stealer in a 3.14 venv service), B (layered marshal
# loader under pythonw 3.11), E (stealer on a bundled 3.13 embeddable runtime renamed svchost.exe),
# E2 (the same stealer packed with PyInstaller onefile, 3.12), each with a clean control where one exists.
# Runs in the pyf-win10 guest through winshare\agent.ps1. Harmless simulations only (fake secrets, .invalid
# names, loopback only). Scenario files come from <share>\ir_src; truth, pids and logs go to <share>\ir_win.
$ErrorActionPreference = "Continue"   # PS 5.1: "Stop" turns native stderr lines into terminating errors
$share = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not (Test-Path "$share\ir_src")) { $share = "\\vmware-host\Shared Folders\pyf" }
$S = "C:\pyf\ir_src"; $W = "C:\pyf\ir"; $out = "$share\ir_win"
$py = "C:\pyf\py312\python.exe"

# stop an earlier run's processes (interpreters under C:\pyf, the bundled runtimes in %TEMP%\cab_*, the drop)
Get-CimInstance Win32_Process | Where-Object {
    $_.ExecutablePath -and ($_.ExecutablePath -like "C:\pyf\*" -or $_.ExecutablePath -like "$env:TEMP\cab_*" -or
                            $_.ExecutablePath -like "$env:TEMP\_MEI*" -or $_.Name -eq "MicrosoftEdgeUpdateCore.exe")
} | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep 1
Remove-Item -Recurse -Force $S, $out -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $S, $out | Out-Null
Copy-Item "$share\ir_src\*.py" $S

& $py "$S\ir_setup_win.py" $S $W "$share\dl" 2>&1 | ForEach-Object { "$_" }
if ($LASTEXITCODE -ne 0) { "SETUP FAILED"; exit 1 }
& $py "$S\ir_launch_win.py" $W 2>&1 | ForEach-Object { "$_" }
Start-Sleep 8

# map each launcher to the interpreter it runs: venv\Scripts\python.exe and the PyInstaller bootloader
# start the real interpreter as a child process
$all = Get-CimInstance Win32_Process
$pids = foreach ($line in Get-Content "$W\pids_launch.txt") {
    $label, $id = $line.Split(" ")
    $kids = @($all | Where-Object { $_.ParentProcessId -eq [int]$id -and $_.Name -ne "conhost.exe" })
    if ($kids.Count -eq 1) { "$label $($kids[0].ProcessId)"; "${label}_launcher $id" } else { "$label $id" }
}
$pids | Set-Content "$W\pids.txt"

# traffic: health checks on the services
foreach ($port in 8090, 8091, 8092, 8093) {
    try { $r = Invoke-WebRequest "http://127.0.0.1:$port/health" -UseBasicParsing -TimeoutSec 5; "${port}:$($r.StatusCode)" }
    catch { "${port}:FAIL $($_.Exception.Message)" }
}
Start-Sleep 15   # A's payload sleeps 3 s; let everything settle

"--- pids"; Get-Content "$W\pids.txt"
$truth = Get-Content "$W\truth.json" -Raw | ConvertFrom-Json
"--- .pth still on disk?"; if (Test-Path $truth.A.pth_path) { "PRESENT" } else { "removed" }
"--- B launcher still on disk?"; if (Test-Path $truth.B.launcher) { "PRESENT" } else { "removed" }
"--- E payload source anywhere?"; @(Get-ChildItem $W, (Split-Path $truth.E.host_exe) -Recurse -Filter *.py -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -notlike "$W\venv_a*" -and $_.FullName -notlike "$W\embed_ctl*" }).FullName
"--- processes"
$all = Get-CimInstance Win32_Process
foreach ($line in Get-Content "$W\pids.txt") {
    $label, $id = $line.Split(" ")
    $p = $all | Where-Object { $_.ProcessId -eq [int]$id }
    if ($p) { "{0,-22} {1,6} {2,6} MB  {3}" -f $label, $id, [int]($p.WorkingSetSize / 1MB), $p.ExecutablePath }
    else { "{0,-22} {1,6} EXITED" -f $label, $id }
}
"--- output of case processes (errors)"
Get-ChildItem "$W\*.out" | Where-Object Length -gt 0 | ForEach-Object { "### $($_.Name)"; Get-Content $_.FullName -TotalCount 15 }
Copy-Item "$W\truth.json", "$W\pids.txt", "$W\launch.json" $out
Get-ChildItem "$W\*.out" | Copy-Item -Destination $out
$os = Get-CimInstance Win32_OperatingSystem
"$($os.Caption) $($os.Version) build $($os.BuildNumber); free RAM $([int]($os.FreePhysicalMemory/1024)) MB" |
    Tee-Object -FilePath "$out\os.txt"
(Get-Date).ToUniversalTime().ToString("s") | Set-Content "$out\READY"
"READY"

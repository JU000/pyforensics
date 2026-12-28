# Final sample image, Windows. Cases A, B, E, E2 as in ir_run_win.ps1, then F (sys.remote_exec), G (hooks in a login
# service), H (agent that exec()s generated code) and I (interpreter with a renamed DLL, hidden module), with a clean control for
# F, G and I. Runs in the pyf-win10 guest through winshare\agent.ps1. Harmless simulations only.
# Scenario files come from <share>\ir_src; truth, pids and logs go to <share>\final_win.
$ErrorActionPreference = "Continue"
$share = "\\vmware-host\Shared Folders\pyf"
$S = "C:\pyf\ir_src"; $W = "C:\pyf\ir"; $out = "$share\final_win"
$py = "C:\pyf\py312\python.exe"
New-Item -ItemType Directory -Force $out | Out-Null
# ir_run_win.ps1 first stops every program under C:\pyf, so nothing of an earlier experiment keeps running
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$share\ir_run_win.ps1" 2>&1 | ForEach-Object { "$_" }
if (-not (Test-Path "$W\pids.txt")) { "ir_run_win FAILED"; exit 1 }

& $py "$S\final_setup_win.py" files $S $W 2>&1 | ForEach-Object { "$_" }
if ($LASTEXITCODE -ne 0) { "SETUP FAILED"; exit 1 }
& $py "$S\ir_launch_win.py" "$W\f" 2>&1 | ForEach-Object { "$_" }
Start-Sleep 4
$new = Get-Content "$W\f\pids_launch.txt"
$new | Add-Content "$W\pids.txt"
$truth = Get-Content "$W\truth.json" -Raw | ConvertFrom-Json
$fpid = ($new | Where-Object { $_ -like "svc_f *" }).Split(" ")[1]
& "C:\pyf\py314\python.exe" "$S\ir_inject.py" $fpid $truth.F.tag 2>&1 | ForEach-Object { "$_" } | Set-Content "$W\inject_f.txt"
Get-Content "$W\inject_f.txt" -TotalCount 1
& $py "$S\final_traffic.py" "$W\truth.json" 2>&1 | ForEach-Object { "$_" }
& $py "$S\final_setup_win.py" notebook $S $W 2>&1 | ForEach-Object { "$_" }
Start-Sleep 5

"--- still on disk?"
$truth.F.script, $truth.G.package, $truth.I.script | ForEach-Object { "$(Test-Path $_)  $_" }
"--- processes"
$all = Get-CimInstance Win32_Process
foreach ($line in Get-Content "$W\pids.txt") {
    $label, $id = $line.Split(" ")
    $p = $all | Where-Object { $_.ProcessId -eq [int]$id }
    if ($p) { "{0,-22} {1,6} {2,6} MB  {3}" -f $label, $id, [int]($p.WorkingSetSize / 1MB), $p.ExecutablePath }
    else { "{0,-22} {1,6} EXITED" -f $label, $id }
}
"--- output of the new processes (errors)"
Get-ChildItem "$W\f\*.out" | Where-Object { $_.Name -ne "agent_h.out" -and $_.Length -gt 0 } |
    ForEach-Object { "### $($_.Name)"; Get-Content $_.FullName -TotalCount 15 }
Copy-Item "$W\truth.json", "$W\pids.txt", "$W\inject_f.txt" $out
Copy-Item "$W\launch.json" "$out\launch.json"; Copy-Item "$W\f\launch.json" "$out\launch_f.json"
$os = Get-CimInstance Win32_OperatingSystem
"$($os.Caption) $($os.Version) build $($os.BuildNumber); free RAM $([int]($os.FreePhysicalMemory/1024)) MB"
"READY"

# RNW: interpreters under other file names (scenarios/renamed_win.py). Runs in the pyf-win10 guest through
# winshare\agent.ps1. Files come from <share>\rnw; truth and process list go back there. Harmless.
$share = "\\vmware-host\Shared Folders\pyf\rnw"
Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -like "C:\pyf\*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }   # earlier test programs
Start-Sleep 1
Copy-Item "$share\inspect_target.py" "C:\pyf\rn_target.py" -Force
Copy-Item "$share\renamed_win.py" "C:\pyf\renamed_win.py" -Force
& "C:\pyf\py312\python.exe" "C:\pyf\renamed_win.py" $share 2>&1 | ForEach-Object { "$_" }
"py exit $LASTEXITCODE"

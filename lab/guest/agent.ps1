# pyforensics lab agent (runs inside the lab VM only, while this window is open).
# Runs each .ps1 that the host drops into .\inbox, one at a time, oldest first;
# output goes to .\outbox\<name>.log, then the job is moved to .\done. Close the window to stop.
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$inbox = Join-Path $here "inbox"; $outbox = Join-Path $here "outbox"; $done = Join-Path $here "done"
New-Item -ItemType Directory -Force $inbox, $outbox, $done | Out-Null
$Host.UI.RawUI.WindowTitle = "pyf agent - close to stop"
Write-Host "pyf agent watching $inbox (close this window to stop)" -ForegroundColor Green
(Get-Date).ToUniversalTime().ToString("s") | Set-Content (Join-Path $outbox "agent_alive.txt")
while ($true) {
    $job = Get-ChildItem $inbox -Filter "*.ps1" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -First 1
    if (-not $job) {
        (Get-Date).ToUniversalTime().ToString("s") | Set-Content (Join-Path $outbox "agent_alive.txt")
        Start-Sleep 2; continue
    }
    Start-Sleep 1   # let the host finish writing the file
    $local = Join-Path $env:TEMP ("pyfjob_" + $job.Name)
    Copy-Item $job.FullName $local -Force
    Move-Item $job.FullName (Join-Path $done $job.Name) -Force
    $log = Join-Path $outbox ($job.BaseName + ".log")
    Write-Host "$(Get-Date -Format T) running $($job.Name)"
    # WaitForExit on the job process only: background processes it starts may keep running
    $p = Start-Process powershell.exe -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$local`"") `
        -RedirectStandardOutput $log -RedirectStandardError "$log.err" -WindowStyle Hidden -PassThru
    $p.WaitForExit()
    "exit=$($p.ExitCode)" | Set-Content "$log.exit"
    Write-Host "$(Get-Date -Format T) finished $($job.Name) exit=$($p.ExitCode)"
}

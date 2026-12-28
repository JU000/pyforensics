# First logon of the lab VM: no sleep, start the lab agent at every logon, install VMware Tools, restart.
New-Item -ItemType Directory -Force C:\pyf | Out-Null
Start-Transcript C:\pyf\first.log | Out-Null
powercfg /change standby-timeout-ac 0
powercfg /change monitor-timeout-ac 0
powercfg /hibernate off
@'
$a = "\\vmware-host\Shared Folders\pyf\agent.ps1"
Set-Location C:\pyf   # not System32: PyInstaller refuses to run there
while (-not (Test-Path $a)) { Start-Sleep 2 }
& $a
'@ | Set-Content C:\pyf\start_agent.ps1
$run = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
Set-ItemProperty $run pyf-agent 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\pyf\start_agent.ps1'
# the Windows CD has a setup.exe too, so look for a file that only the VMware Tools CD holds
$cd = Get-PSDrive -PSProvider FileSystem | Where-Object { Test-Path (Join-Path $_.Root "VMwareToolsUpgrader.exe") } | Select-Object -First 1
$setup = Join-Path $cd.Root "setup.exe"
"tools: $setup"
$p = Start-Process $setup -ArgumentList '/S /v"/qn REBOOT=R"' -Wait -PassThru
"tools installer exit code $($p.ExitCode)"
Stop-Transcript | Out-Null
Restart-Computer -Force

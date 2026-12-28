# pyforensics Windows lab: start every scenario under every installed CPython, collect ground truth.
# Harmless simulations only (fake keys, fake C2 strings); processes idle until the VM is dumped.
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$truth = Join-Path $here "truth"
$root = if ($env:PYF_ROOT) { $env:PYF_ROOT } else { "C:\pyf" }   # interpreters in <root>\py3XX
$scen = "$root\scen"
$run = "$root\run"
Get-Process python* -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$root\*" } | Stop-Process -Force
Start-Sleep 1
Remove-Item -Recurse -Force $run, $scen -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $run, $scen, $truth | Out-Null
Copy-Item (Join-Path $here "scenarios\*.py") $scen
$env:PYF_RUN = $run
$env:PYTHONUTF8 = "1"

$pys = [ordered]@{}
foreach ($d in Get-ChildItem $root -Directory -Filter "py3*") {
    $pys[$d.Name] = Join-Path $d.FullName "python.exe"
    $t = Get-ChildItem $d.FullName -Filter "python3.*t.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($t) { $pys[$d.Name + "t"] = $t.FullName }
}
Write-Host ("interpreters: " + ($pys.Keys -join " "))

$jobs = @()
function Start-Scenario([string]$out, [string]$exe, [string[]]$argv, [hashtable]$envs = @{}) {
    foreach ($k in $envs.Keys) { Set-Item "env:$k" $envs[$k] }
    $p = Start-Process -FilePath $exe -ArgumentList $argv -WorkingDirectory $scen -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput "$run\$out.out" -RedirectStandardError "$run\$out.err"
    foreach ($k in $envs.Keys) { Remove-Item "env:$k" }
    $script:jobs += [pscustomobject]@{ out = $out; pid = $p.Id; exe = $exe }
}

foreach ($n in $pys.Keys) {
    $exe = $pys[$n]
    Start-Scenario "base_$n" $exe @("baseline_target.py")
    if ($n.EndsWith("t")) { continue }   # free-threaded: runtime / thread checks only
    Start-Scenario "e2_$n" $exe @("e2_target.py", $n, "100")
    Start-Scenario "code_$n" $exe @("code_target.py", $n)
    foreach ($m in "poc", "control") {
        Start-Scenario "tax_${n}_$m" $exe @("taxonomy_target.py", $n, $m)
        Start-Scenario "hooks_${n}_$m" $exe @("hooks_target.py", $n, $m)
    }
    Start-Scenario "insp_$n" $exe @("inspect_target.py", $n)
    $minor = [int]$n.Substring(3)
    if ($minor -ge 14) {   # PEP 768 targets
        Start-Scenario "e1_${n}_idle" $exe @("e1_target.py", "${n}_idle")
        Start-Scenario "e1_${n}_churnlow" $exe @("e1_target.py", "${n}_churnlow", "--churn") @{ E1_CHURN_RATE = "20" }
        Start-Scenario "e1_${n}_churnhigh" $exe @("e1_target.py", "${n}_churnhigh", "--churn") @{ E1_CHURN_RATE = "2000" }
    }
}

Write-Host "started $($jobs.Count) processes; waiting for ground truth"
$deadline = (Get-Date).AddSeconds(120)
do {
    Start-Sleep 1
    $pending = @($jobs | Where-Object { (Get-Item "$run\$($_.out).out").Length -eq 0 })
} while ($pending.Count -gt 0 -and (Get-Date) -lt $deadline)
if ($pending.Count) { Write-Host ("no output yet: " + ($pending.out -join " ")) -ForegroundColor Red }
Start-Sleep 3

# PEP 768 injection (3.14+), then the script files are deleted by e1_inject.py
$e1 = Join-Path $truth "e1_truth.txt"
"date=$((Get-Date).ToUniversalTime().ToString('s'))Z" | Set-Content $e1
foreach ($j in $jobs | Where-Object { $_.out -like "e1_*" }) {
    "== target $($j.out) pid=$($j.pid) tids=$((Get-Process -Id $j.pid).Threads.Id -join ' ')" | Add-Content $e1
    & $j.exe "$scen\e1_inject.py" $j.pid 2>&1 | ForEach-Object { "$_" } | Add-Content $e1
}
if (Get-ChildItem "$run\inj_*" -ErrorAction SilentlyContinue) { "WARNING: script files still on disk" | Add-Content $e1 }
else { "scripts deleted: yes" | Add-Content $e1 }

# ground truth: one file per scenario family, plus pid -> exe / threads
foreach ($fam in "base", "e2", "code", "tax", "hooks", "insp", "e1") {
    $files = Get-ChildItem "$run\${fam}_*.out" | Sort-Object Name
    $files | ForEach-Object { Get-Content $_.FullName } | Set-Content (Join-Path $truth "${fam}_truth.jsonl")
}
Get-ChildItem "$run\*.err" | Where-Object Length -gt 0 | ForEach-Object {
    "### $($_.Name)"; Get-Content $_.FullName -TotalCount 20 } | Set-Content (Join-Path $truth "stderr.txt")
$jobs | ForEach-Object {
    $p = Get-Process -Id $_.pid -ErrorAction SilentlyContinue
    [pscustomobject]@{ name = $_.out; pid = $_.pid; alive = [bool]$p; exe = $_.exe
                       tids = if ($p) { ($p.Threads.Id | Sort-Object) -join " " } else { "" } }
} | Export-Csv (Join-Path $truth "processes.csv") -NoTypeInformation
$os = Get-CimInstance Win32_OperatingSystem
"$($os.Caption) $($os.Version) build $($os.BuildNumber); free RAM $([int]($os.FreePhysicalMemory/1024)) MB" |
    Set-Content (Join-Path $truth "os.txt")
$dead = @($jobs | Where-Object { -not (Get-Process -Id $_.pid -ErrorAction SilentlyContinue) })
Write-Host "alive: $($jobs.Count - $dead.Count)/$($jobs.Count)"
if ($dead.Count) { Write-Host ("exited: " + ($dead.out -join " ")) -ForegroundColor Red }
(Get-Date).ToUniversalTime().ToString("s") | Set-Content (Join-Path $truth "READY")
Write-Host "READY - leave this VM running; the host will take the memory dump." -ForegroundColor Green

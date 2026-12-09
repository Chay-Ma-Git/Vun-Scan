<#
.SYNOPSIS
  Installs VunScan on Windows Server as two Scheduled Tasks (no extra software needed):
    "VunScan Web"  - the web UI, starts at boot, restarts if it stops
    "VunScan Scan" - the scan job, runs at each time in -ScanTimes
  Run from an elevated PowerShell in the unpacked repository folder:
    .\scripts\install-windows.ps1 -InstallDir C:\VunScan -Port 8080 -ScanTimes 06:30,14:30
  Offline server? Run "pip download -r requirements.txt -d wheels" on a connected PC, copy the
  wheels folder next to this repo and add -WheelDir .\wheels
#>
[CmdletBinding()]
param(
  [string]$InstallDir = "C:\VunScan",
  [int]$Port = 8080,
  [string[]]$ScanTimes = @("06:30", "14:30"),
  [string]$WheelDir = "",
  [switch]$NoFirewall
)
$ErrorActionPreference = "Stop"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this from an elevated (Administrator) PowerShell."
}
$src = Split-Path -Parent $PSScriptRoot

# 1. Python 3.11+
$py = (Get-Command py -ErrorAction SilentlyContinue)
$pyArgs = @("-3")
if (-not $py) { $py = Get-Command python -ErrorAction SilentlyContinue; $pyArgs = @() }
if (-not $py) { throw "Python 3.11+ not found. Install it for all users from python.org (tick 'Add to PATH')." }
$ver = & $py.Source @pyArgs -c "import sys;print('%d.%d'%sys.version_info[:2])"
if ([version]$ver -lt [version]"3.11") { throw "Python $ver found; 3.11 or newer is required." }
Write-Host "Using Python $ver" -ForegroundColor Cyan

# 2. Copy app
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
foreach ($dir in "vunscan", "scripts") {   # copy contents so re-running upgrades in place
  New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir $dir) | Out-Null
  Copy-Item -Recurse -Force (Join-Path $src "$dir\*") (Join-Path $InstallDir $dir)
}
foreach ($file in "requirements.txt", "config.example.toml", "inventory-sample.csv", "README.md") {
  Copy-Item -Force (Join-Path $src $file) $InstallDir
}
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "data"), (Join-Path $InstallDir "logs") | Out-Null

# 3. Virtual environment
$venvPy = Join-Path $InstallDir ".venv\Scripts\python.exe"
if (-not (Test-Path $venvPy)) { & $py.Source @pyArgs -m venv (Join-Path $InstallDir ".venv") }
if ($WheelDir) { & $venvPy -m pip install --no-index --find-links $WheelDir -r (Join-Path $InstallDir "requirements.txt") }
else { & $venvPy -m pip install --upgrade -r (Join-Path $InstallDir "requirements.txt") }
if ($LASTEXITCODE -ne 0) { throw "pip install failed" }

# 4. Config (never overwrite an existing one)
$cfg = Join-Path $InstallDir "config.toml"
if (-not (Test-Path $cfg)) {
  $secret = -join ((48..57) + (97..122) | Get-Random -Count 40 | ForEach-Object { [char]$_ })
  (Get-Content (Join-Path $InstallDir "config.example.toml") -Raw) `
    -replace 'CHANGE-ME-to-a-long-random-string', $secret `
    -replace 'port = 8080', "port = $Port" `
    -replace 'vunscan.corp.local:8080', "$($env:COMPUTERNAME.ToLower()):$Port" `
    -replace 'times = \["06:30", "14:30"\]', ('times = [' + (($ScanTimes | ForEach-Object { '"' + $_ + '"' }) -join ', ') + ']') |
    Set-Content -Encoding UTF8 $cfg
  Write-Host "Created $cfg - edit the [email] section, then restart the 'VunScan Web' task." -ForegroundColor Yellow
}
# Lock the folder down: config.toml can hold an SMTP password.
icacls $InstallDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null

# 5. Scheduled tasks
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Limited
$webAction = New-ScheduledTaskAction -Execute $venvPy -Argument "-m vunscan serve" -WorkingDirectory $InstallDir
$webTrigger = New-ScheduledTaskTrigger -AtStartup
$webSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 `
  -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName "VunScan Web" -TaskPath "\VunScan\" -Action $webAction -Trigger $webTrigger `
  -Principal $principal -Settings $webSettings -Description "VunScan web UI on port $Port" -Force | Out-Null

$scanAction = New-ScheduledTaskAction -Execute $venvPy -Argument "-m vunscan scan" -WorkingDirectory $InstallDir
$scanTriggers = $ScanTimes | ForEach-Object { New-ScheduledTaskTrigger -Daily -At $_ }
$scanSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 2) -MultipleInstances IgnoreNew `
  -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName "VunScan Scan" -TaskPath "\VunScan\" -Action $scanAction -Trigger $scanTriggers `
  -Principal $principal -Settings $scanSettings `
  -Description "Vulnerability scan. Last Run Result 0x1 = scan failed (see web UI > Scans); 0x3 = email failed." -Force | Out-Null

# 6. Firewall (domain profile only)
if (-not $NoFirewall) {
  Get-NetFirewallRule -DisplayName "VunScan Web" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  New-NetFirewallRule -DisplayName "VunScan Web" -Direction Inbound -Protocol TCP -LocalPort $Port -Profile Domain -Action Allow | Out-Null
}

Start-ScheduledTask -TaskPath "\VunScan\" -TaskName "VunScan Web"
Start-Sleep 4
Write-Host ""
Write-Host "Installed. Next steps:" -ForegroundColor Green
Write-Host "  1. Edit $cfg (email relay + recipients, NVD API key, proxy)"
Write-Host "  2. Check connectivity:   & '$venvPy' -m vunscan check"
Write-Host "  3. Load inventory:       & '$venvPy' -m vunscan import your-inventory.csv   (or use the web UI)"
Write-Host "  4. Restart the web task: Restart via Task Scheduler > VunScan > VunScan Web (End, then Run)"
Write-Host "  5. Open http://$($env:COMPUTERNAME.ToLower()):$Port and click 'Scan now' for the first run"

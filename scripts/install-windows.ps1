<#
.SYNOPSIS
  Installs VunScan on Windows Server as two Scheduled Tasks (no extra software needed):
    "VunScan Web"  - the web UI, starts at boot, restarts if it stops
    "VunScan Scan" - the scan job, runs at each time in -ScanTimes
  Run from an elevated PowerShell in the unpacked repository folder:
    .\scripts\install-windows.ps1 -InstallDir C:\VunScan -Port 8080 -ScanTimes 06:30,14:30
  The tasks run as the built-in low-privilege NETWORK SERVICE account (not SYSTEM). It can read the
  app folder and write only to data\ and logs\.
  Offline server? Run "pip download --require-hashes -r requirements.txt -d wheels --platform win_amd64 --python-version 3.11 --only-binary=:all:"
  on a connected PC (match the server's Python version), copy the
  wheels folder next to this repo and add -WheelDir .\wheels
#>
[CmdletBinding()]
param(
  [string]$InstallDir = "C:\VunScan",
  [int]$Port = 8080,
  [string[]]$ScanTimes = @("06:30", "14:30"),
  [string]$WheelDir = "",
  [string]$UiPassword = "",          # first password of the 'admin' account; generated and printed once if omitted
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

# Well-known SIDs, so this works on non-English Windows too.
$SidSystem = "*S-1-5-18"; $SidAdmins = "*S-1-5-32-544"; $SidNetSvc = "*S-1-5-20"
# Windows PowerShell 5.1's UTF8 encoding adds a byte-order mark; write plain UTF-8 instead.
function Write-Utf8([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding $false)) }
function New-RandomString([int]$Bytes) {
  $buf = New-Object byte[] $Bytes
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($buf); $rng.Dispose()
  return ([Convert]::ToBase64String($buf)).TrimEnd("=").Replace("+", "-").Replace("/", "_")
}

# 2. Folder: lock it down BEFORE copying anything in, so nobody else can plant code that the tasks run.
if (Test-Path $InstallDir) {
  $owner = (Get-Acl $InstallDir).GetOwner([Security.Principal.SecurityIdentifier]).Value
  $okOwners = @("S-1-5-32-544", "S-1-5-18", [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
  if ($okOwners -notcontains $owner) {
    throw "$InstallDir already exists and is owned by '$owner'. Remove it (or pick another -InstallDir) and re-run."
  }
} else {
  New-Item -ItemType Directory -Path $InstallDir | Out-Null
}
icacls $InstallDir /setowner $SidAdmins /T /C /Q | Out-Null
icacls $InstallDir /inheritance:r /grant:r "${SidSystem}:(OI)(CI)F" "${SidAdmins}:(OI)(CI)F" "${SidNetSvc}:(OI)(CI)RX" | Out-Null
if (Get-ChildItem $InstallDir -Force) { icacls "$InstallDir\*" /reset /T /C /Q | Out-Null }   # drop any planted explicit ACEs
if ($LASTEXITCODE -ne 0) { throw "Could not set permissions on $InstallDir" }
# Upgrade: stop the running tasks first, so python.exe releases its files before they are replaced.
foreach ($t in "VunScan Web", "VunScan Scan") {
  $task = Get-ScheduledTask -TaskPath "\VunScan\" -TaskName $t -ErrorAction SilentlyContinue
  if ($task -and $task.State -eq "Running") {
    Stop-ScheduledTask -TaskPath "\VunScan\" -TaskName $t
    for ($i = 0; $i -lt 30 -and (Get-ScheduledTask -TaskPath "\VunScan\" -TaskName $t).State -eq "Running"; $i++) { Start-Sleep 1 }
  }
}
# Copy contents so re-running upgrades in place (skipped when run from the install folder itself).
$sameFolder = (Resolve-Path $src).Path.TrimEnd("\") -ieq (Resolve-Path $InstallDir).Path.TrimEnd("\")
if (-not $sameFolder) {
foreach ($dir in "vunscan", "scripts") {
  New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir $dir) | Out-Null
  Copy-Item -Recurse -Force (Join-Path $src "$dir\*") (Join-Path $InstallDir $dir)
}
foreach ($file in "requirements.txt", "config.example.toml", "inventory-sample.csv", "README.md", "vunscan.cmd") {
  Copy-Item -Force (Join-Path $src $file) $InstallDir
}
}
foreach ($w in "data", "logs") {   # the only folders the service account may write to
  $d = Join-Path $InstallDir $w
  New-Item -ItemType Directory -Force -Path $d | Out-Null
  icacls $d /grant "${SidNetSvc}:(OI)(CI)M" | Out-Null
}

# 3. Virtual environment
$venvPy = Join-Path $InstallDir ".venv\Scripts\python.exe"
if (-not (Test-Path $venvPy)) { & $py.Source @pyArgs -m venv (Join-Path $InstallDir ".venv") }
if ($WheelDir) { & $venvPy -m pip install --no-index --find-links $WheelDir --require-hashes -r (Join-Path $InstallDir "requirements.txt") }
else { & $venvPy -m pip install --require-hashes -r (Join-Path $InstallDir "requirements.txt") }
if ($LASTEXITCODE -ne 0) { throw "pip install failed" }

# 4. Config (never overwrite an existing one)
$cfg = Join-Path $InstallDir "config.toml"
$newPassword = $null
if (-not (Test-Path $cfg)) {
  $secret = New-RandomString 48          # cryptographic RNG (Get-Random is not suitable for keys)
  $newPassword = if ($UiPassword) { $UiPassword } else { New-RandomString 15 }
  if ($newPassword -match '["\\]') { throw "-UiPassword must not contain quotes or backslashes." }
  (Get-Content (Join-Path $InstallDir "config.example.toml") -Raw) `
    -replace 'CHANGE-ME-to-a-long-random-string', $secret `
    -replace 'password = ""(\s+# first sign-in)', ('password = "' + $newPassword.Replace('$', '$$') + '"$1') `
    -replace 'port = 8080', "port = $Port" `
    -replace 'vunscan.corp.local:8080', "$($env:COMPUTERNAME.ToLower()):$Port" `
    -replace 'times = \["06:30", "14:30"\]', ('times = [' + (($ScanTimes | ForEach-Object { '"' + $_ + '"' }) -join ', ') + ']') |
    ForEach-Object { Write-Utf8 $cfg $_ }
  Write-Host "Created $cfg - edit the [email] section, then restart the 'VunScan Web' task." -ForegroundColor Yellow
} elseif ((Get-Content $cfg -Raw -Encoding UTF8) -match 'CHANGE-ME-to-a-long-random-string') {
  Write-Utf8 $cfg ((Get-Content $cfg -Raw -Encoding UTF8) -replace 'CHANGE-ME-to-a-long-random-string', (New-RandomString 48))
  Write-Host "Replaced the placeholder secret_key in $cfg." -ForegroundColor Yellow
}
# Upgrades from versions that allowed no password: the first start needs one to create the 'admin' account.
# (Harmless once accounts exist: the app then ignores this line.) A shared password from an older version
# becomes the 'admin' account's password on the first start.
$raw = Get-Content $cfg -Raw -Encoding UTF8
if ($raw -match '(?m)^password = ""(\s+# ((optional )?shared team password|first sign-in))') {
  $newPassword = if ($UiPassword) { $UiPassword } else { New-RandomString 15 }
  Write-Utf8 $cfg ($raw -replace '(?m)^password = ""(\s+# ((optional )?shared team password|first sign-in))', ('password = "' + $newPassword.Replace('$', '$$') + '"$1'))
}

# 5. Scheduled tasks
# NETWORK SERVICE: built-in, no password, no admin rights; uses the computer account for an authenticating proxy.
$netSvcName = ([Security.Principal.SecurityIdentifier]"S-1-5-20").Translate([Security.Principal.NTAccount]).Value   # localized name
$principal = New-ScheduledTaskPrincipal -UserId $netSvcName -LogonType ServiceAccount -RunLevel Limited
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
  -Description "Vulnerability scan. Last Run Result 0x1 = scan failed (see web UI > Scans); 0x2 = another scan was running; 0x3 = email failed." -Force | Out-Null

# 6. Firewall (domain profile only)
if (-not $NoFirewall) {
  Get-NetFirewallRule -DisplayName "VunScan Web" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  New-NetFirewallRule -DisplayName "VunScan Web" -Direction Inbound -Protocol TCP -LocalPort $Port -Profile Domain -Action Allow | Out-Null
}

Start-ScheduledTask -TaskPath "\VunScan\" -TaskName "VunScan Web"
Start-Sleep 4
Write-Host ""
Write-Host "Installed. Next steps:" -ForegroundColor Green
if ($newPassword) { Write-Host "  First sign-in: name 'admin', password $newPassword  (then add people under People, and change it under your name)" -ForegroundColor Yellow }
Write-Host "  Locked out? On this server, as an administrator:  $InstallDir\vunscan.cmd user reset-password admin" -ForegroundColor Yellow
Write-Host "  1. Edit $cfg (email relay + recipients, NVD API key, proxy)"
Write-Host "  2. Check connectivity:   & '$venvPy' -m vunscan check"
Write-Host "  3. Load inventory:       & '$venvPy' -m vunscan import your-inventory.csv   (or use the web UI)"
Write-Host "  4. Restart the web task: Restart via Task Scheduler > VunScan > VunScan Web (End, then Run)"
Write-Host "  5. Open http://$($env:COMPUTERNAME.ToLower()):$Port and click 'Scan now' for the first run"

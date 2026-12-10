<#
.SYNOPSIS
  Installs or upgrades VunScan on Windows Server as two Scheduled Tasks (no extra software needed):
    "VunScan Web"  - the web UI, starts at boot; a watchdog trigger starts it again if it stops
    "VunScan Scan" - the scan job, runs at each time in -ScanTimes
  Run from an elevated PowerShell in the unpacked release folder:
    .\scripts\install-windows.ps1
    .\scripts\install-windows.ps1 -Port 8443 -ScanTimes 06:30,14:30 -AllowFrom 10.20.0.0/16
  Blocked by the execution policy? In the same elevated window:
    Get-ChildItem -Recurse | Unblock-File ; Set-ExecutionPolicy -Scope Process Bypass
  The tasks run as the built-in low-privilege NETWORK SERVICE account (not SYSTEM). It can read the
  app folder and write only to data\ and logs\.
  Re-running it upgrades in place: it backs up the database, keeps the previous version in
  previous\ for a rollback, and changes config.toml only where -Port / -ScanTimes are given.
  Offline server? On a connected PC, for the server's Python version:
    pip download --require-hashes -r requirements.txt -d wheels --platform win_amd64 --python-version 3.15 --only-binary=:all:
  copy the wheels folder to the server and add -WheelDir .\wheels
#>
[CmdletBinding()]
param(
  [string]$InstallDir = "C:\VunScan",
  [int]$Port = 0,                     # 0 = keep the port in config.toml (8080 on a new install)
  [string[]]$ScanTimes = @(),         # empty = keep the times in config.toml (06:30 and 14:30 on a new install)
  [string]$WheelDir = "",
  [string]$UiPassword = "",           # first password of the 'admin' account; generated and printed once if omitted
  [string[]]$AllowFrom = @(),         # firewall: only these addresses/ranges may connect, e.g. 10.20.0.0/16
  [ValidateSet("Domain", "Private", "Public", "Any")]
  [string[]]$FirewallProfile = @("Domain"),
  [switch]$NoFirewall
)
$ErrorActionPreference = "Stop"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this from an elevated (Run as administrator) PowerShell."
}
$src = Split-Path -Parent $PSScriptRoot
# A relative -InstallDir would otherwise mean different folders to PowerShell, .NET and the tasks.
$InstallDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallDir).TrimEnd("\")
# Installed somewhere else already? Two copies would share the task names, and the old folder's code would keep running.
$webTask = Get-ScheduledTask -TaskPath "\VunScan\" -TaskName "VunScan Web" -ErrorAction SilentlyContinue
if ($webTask) {
  $there = "$($webTask.Actions[0].WorkingDirectory)".TrimEnd("\")
  if ($there -and $there -ine $InstallDir) {
    throw "VunScan is already installed in $there. Re-run with -InstallDir $there to upgrade it, or remove it first with $there\scripts\uninstall-windows.ps1."
  }
}
$cfg = Join-Path $InstallDir "config.toml"
$venvPy = Join-Path $InstallDir ".venv\Scripts\python.exe"
$logs = Join-Path $InstallDir "logs"

# Well-known SIDs, so this works on non-English Windows too.
$SidSystem = "*S-1-5-18"; $SidAdmins = "*S-1-5-32-544"; $SidNetSvc = "*S-1-5-20"
# Windows PowerShell 5.1's UTF8 encoding adds a byte-order mark; write plain UTF-8 instead.
function Write-Utf8([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding $false)) }
function Read-Utf8([string]$Path) { [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8) }
function New-RandomString([int]$Bytes) {
  $buf = New-Object byte[] $Bytes
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($buf); $rng.Dispose()
  return ([Convert]::ToBase64String($buf)).TrimEnd("=").Replace("+", "-").Replace("/", "_")
}
function Invoke-Icacls {
  & icacls @args | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls $($args -join ' ') failed (exit $LASTEXITCODE)" }
}
# Runs the installed copy from its own folder (its config.toml and database). Prints what it says and
# returns its exit code. (Windows PowerShell stops on any native stderr line under "Stop", hence Continue.)
function Invoke-VunScan([string[]]$CmdArgs) {
  $ErrorActionPreference = "Continue"
  Push-Location $InstallDir
  try {
    & $venvPy -m vunscan @CmdArgs 2>&1 | ForEach-Object { $line = "$_"; $script:VsOutput += @($line); Write-Host $line }
    return [int]$LASTEXITCODE
  } finally { Pop-Location }
}

# 1. Settings: what was given, else what config.toml already says, else the defaults.
$old = if (Test-Path $cfg) { Read-Utf8 $cfg } else { "" }
if ($Port -eq 0) { $Port = if ($old -match '(?m)^port\s*=\s*(\d+)') { [int]$Matches[1] } else { 8080 } }
if ($Port -lt 1 -or $Port -gt 65535) { throw "-Port must be between 1 and 65535." }
$ScanTimes = @($ScanTimes | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$timesGiven = $ScanTimes.Count -gt 0
if (-not $timesGiven) {
  if ($old -match '(?m)^times\s*=\s*\[([^\]]*)\]') { $ScanTimes = @([regex]::Matches($Matches[1], '\d{1,2}:\d{2}') | ForEach-Object { $_.Value }) }
  if (-not $ScanTimes) { $ScanTimes = @("06:30", "14:30") }
}
foreach ($t in $ScanTimes) {
  $parsed = [datetime]::MinValue
  if (-not [datetime]::TryParseExact($t, "H:mm", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)) {
    throw "-ScanTimes: '$t' is not a time like 06:30."
  }
}
$https = $old -match '(?m)^tls_cert\s*=\s*["''][^"'']+["'']'   # either TOML quote style
# data_dir may point elsewhere in config.toml: back it up and let the service write there too.
$dataDir = Join-Path $InstallDir "data"
if ($old -match '(?m)^data_dir\s*=\s*["'']([^"'']+)["'']') {
  $dataDir = if ([IO.Path]::IsPathRooted($Matches[1])) { $Matches[1] } else { Join-Path $InstallDir $Matches[1] }
}
$backupDir = Join-Path $dataDir "backups"
if ($old -match '(?m)^backup_dir\s*=\s*["'']([^"'']+)["'']') {
  $backupDir = if ([IO.Path]::IsPathRooted($Matches[1])) { $Matches[1] } else { Join-Path $InstallDir $Matches[1] }
}
# Firewall addresses: checked now, before anything changes, so a typo cannot leave the server half-upgraded.
$AllowFrom = @($AllowFrom | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
function Test-Address([string]$Text, [bool]$PrefixAllowed) {
  # "10" or "10.20" parse as addresses too (0.0.0.10): an IPv4 address must have all four parts
  $addr, $prefix = $Text -split '/', 2
  $ip = $null
  if (-not [Net.IPAddress]::TryParse($addr, [ref]$ip)) { return $false }
  $v6 = $ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6
  if (-not $v6 -and $addr -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return $false }
  if ($null -eq $prefix) { return $true }
  if (-not $PrefixAllowed -or $prefix -notmatch '^\d{1,3}$') { return $false }
  return [int]$prefix -le $(if ($v6) { 128 } else { 32 })
}
foreach ($a in $AllowFrom) {
  $parts = @($a -split '-')
  $okAddr = $a -in @("LocalSubnet", "Intranet", "Internet", "DNS", "DHCP", "WINS", "DefaultGateway") -or
    ($parts.Count -eq 1 -and (Test-Address $parts[0] $true)) -or
    ($parts.Count -eq 2 -and (Test-Address $parts[0] $false) -and (Test-Address $parts[1] $false))
  if (-not $okAddr) { throw "-AllowFrom: '$a' is not an address, a range like 10.20.0.0/16 or 10.20.0.1-10.20.0.9, or LocalSubnet." }
}
$hostName = $env:COMPUTERNAME.ToLowerInvariant()   # not ToLower(): the Turkish 'I' would break the URL

# 2. Python 3.11+ (the latest release recommended), installed for all users (NETWORK SERVICE cannot run a per-user or Microsoft Store Python).
$py = Get-Command py -ErrorAction SilentlyContinue
$pyArgs = @("-3")
if (-not $py) { $py = Get-Command python -ErrorAction SilentlyContinue; $pyArgs = @() }
$noPython = "Python 3.11 or newer was not found. Install it from python.org with 'Install for all users' and 'Add python.exe to PATH', then open a new PowerShell."
if (-not $py) { throw $noPython }
$info = ""
try { $ErrorActionPreference = "Continue"; $info = "$(& $py.Source @pyArgs -c "import sys;print('%d.%d|%s' % (sys.version_info[0], sys.version_info[1], sys.base_prefix))" 2>$null)" }
catch { $info = "" } finally { $ErrorActionPreference = "Stop" }
if ($info -notmatch '^(\d+\.\d+)\|(.+)$') { throw $noPython }
$ver, $pyHome = $Matches[1], $Matches[2]
if ([version]$ver -lt [version]"3.11") { throw "Python $ver found; 3.11 or newer is required." }
if ($pyHome -match '\\Users\\|WindowsApps') {
  throw "Python at $pyHome is installed for one user (or from the Microsoft Store); the NETWORK SERVICE account cannot run it. Reinstall Python from python.org with 'Install for all users' (it goes to C:\Program Files)."
}
Write-Host "Using Python $ver from $pyHome" -ForegroundColor Cyan
# 3.13 and older get security fixes as source code only: python.org has no new Windows installers for them.
$oldPython = [version]$ver -lt [version]"3.14"
if ($oldPython) { Write-Host "Python $ver no longer gets Windows installers with security fixes. Install the latest Python 3 from python.org (for all users) and re-run this script; it moves VunScan onto it." -ForegroundColor Yellow }

# 3. Folder: lock it down BEFORE copying anything in, so nobody else can plant code that the tasks run.
if (Test-Path $InstallDir) {
  # Every file and folder in it, not only the folder: taking ownership below would otherwise adopt code
  # that someone else left there. NETWORK SERVICE owns what the app itself wrote, but only in data\ and logs\.
  $okOwners = @("S-1-5-32-544", "S-1-5-18", [Security.Principal.WindowsIdentity]::GetCurrent().User.Value,
                "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")   # TrustedInstaller
  $writable = @((Join-Path $InstallDir "data"), $dataDir, $logs, $backupDir) | ForEach-Object { $_.TrimEnd("\") + "\" }
  $items = @(Get-Item -Force $InstallDir) + @(Get-ChildItem -Force -Recurse $InstallDir -ErrorAction Stop)
  foreach ($item in $items) {
    try { $owner = (Get-Acl -LiteralPath $item.FullName).GetOwner([Security.Principal.SecurityIdentifier]).Value }
    catch { throw "Cannot read who owns $($item.FullName), so it cannot be trusted. Remove $InstallDir (or pick another -InstallDir) and re-run." }
    $inWritable = $writable | Where-Object { $item.FullName.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }
    if ($okOwners -notcontains $owner -and -not ($owner -eq "S-1-5-20" -and $inWritable)) {
      throw "$($item.FullName) is owned by '$owner', not by an administrator. Someone else may have put it there: remove $InstallDir (or pick another -InstallDir) and re-run."
    }
  }
} else {
  New-Item -ItemType Directory -Path $InstallDir | Out-Null
}
Invoke-Icacls $InstallDir /setowner $SidAdmins /T /C /Q
# The folder's whole access list in one write: protected (nothing inherited from C:\, where every user may
# create folders) and only these three entries. Resetting it first and protecting it after would leave a
# moment in which it inherits those rights.
function Set-OnlyAccess([string]$Path, [string]$ServiceRights) {
  $acl = New-Object Security.AccessControl.DirectorySecurity
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($e in @(@("S-1-5-18", "FullControl"), @("S-1-5-32-544", "FullControl"), @("S-1-5-20", $ServiceRights))) {
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
      ([Security.Principal.SecurityIdentifier]$e[0]), $e[1], "ContainerInherit,ObjectInherit", "None", "Allow")))
  }
  (Get-Item -LiteralPath $Path).SetAccessControl($acl)   # writes the access list only; the owner stays
}
Set-OnlyAccess $InstallDir "ReadAndExecute"
if (Get-ChildItem $InstallDir -Force) { Invoke-Icacls "$InstallDir\*" /reset /T /C /Q }   # everything inside inherits it
foreach ($d in @((Join-Path $InstallDir "data"), $dataDir, $logs, $backupDir) | Select-Object -Unique) {   # the only folders the service account may write to
  New-Item -ItemType Directory -Force -Path $d | Out-Null
  if (-not $d.StartsWith($InstallDir + "\", [StringComparison]::OrdinalIgnoreCase)) {
    # Outside the install folder (data_dir / backup_dir in config.toml): it holds the database, its password
    # hashes and backups of it, so it gets the same protected access list, not whatever its parent allows.
    Invoke-Icacls $d /setowner $SidAdmins /T /C /Q
    Set-OnlyAccess $d "Modify"
    if (Get-ChildItem $d -Force) { Invoke-Icacls "$d\*" /reset /T /C /Q }
    Write-Host "Locked down $d (outside $InstallDir): only administrators, SYSTEM and the service can open it." -ForegroundColor Cyan
  } else {
    Invoke-Icacls $d /grant "${SidNetSvc}:(OI)(CI)M"
  }
}

# 4. The new Python environment, built next to the running one: if pip fails, nothing has changed yet.
$newVenv = Join-Path $InstallDir ".venv-new"
if (Test-Path $newVenv) { Remove-Item -Recurse -Force $newVenv }
& $py.Source @pyArgs -m venv $newVenv
if ($LASTEXITCODE -ne 0) { throw "Could not create the Python environment in $newVenv" }
$pipArgs = @("-m", "pip", "install", "--disable-pip-version-check", "--require-hashes", "--only-binary=:all:",
             "-r", (Join-Path $src "requirements.txt"))
if ($WheelDir) { $pipArgs += @("--no-index", "--find-links", (Resolve-Path $WheelDir).Path) }
$ErrorActionPreference = "Continue"; & (Join-Path $newVenv "Scripts\python.exe") @pipArgs; $pipExit = $LASTEXITCODE; $ErrorActionPreference = "Stop"
if ($pipExit -ne 0) {
  Remove-Item -Recurse -Force $newVenv -ErrorAction SilentlyContinue
  throw "pip install failed; the installed version (if any) is unchanged. Behind a proxy? Run `$env:HTTPS_PROXY = 'http://proxy:8080' in this window and re-run. Offline? See -WheelDir at the top of this script."
}

# 5. Upgrade: back up the database, stop the tasks, keep the previous version for a rollback.
$upgrade = Test-Path $venvPy
if ($upgrade -and (Test-Path (Join-Path $dataDir "vunscan.db"))) {
  Write-Host "Backing up the database before upgrading..." -ForegroundColor Cyan
  if ((Invoke-VunScan @("backup")) -ne 0) { throw "The pre-upgrade backup failed (see above); nothing was changed." }
}
# Disabled first: the web task's 5-minute trigger would otherwise start the old version again mid-upgrade.
# Registering the tasks again in step 8 turns them back on. If this script stops before then (port in use,
# a copy or a step failing, or Ctrl+C), the finally block below puts the previous version back, turns the
# tasks back on and starts the web UI, so a failed upgrade never leaves VunScan switched off or half-replaced.
$script:tasksOff = @(); $script:codeMoved = $false; $script:venvMoved = $false; $finished = $false
$prev = Join-Path $InstallDir "previous"
$oldVenv = Join-Path $InstallDir ".venv"; $keptVenv = Join-Path $InstallDir ".venv-old"
try {
  foreach ($t in "VunScan Web", "VunScan Scan") {
    $task = Get-ScheduledTask -TaskPath "\VunScan\" -TaskName $t -ErrorAction SilentlyContinue
    if ($task -and $task.State -ne "Disabled") { Disable-ScheduledTask -TaskPath "\VunScan\" -TaskName $t | Out-Null; $script:tasksOff += $t }
    if ($task -and $task.State -eq "Running") {
      if ($t -eq "VunScan Scan") { Write-Host "A scheduled scan is running; stopping it. It will show as failed; the next scan picks up from there." -ForegroundColor Yellow }
      Stop-ScheduledTask -TaskPath "\VunScan\" -TaskName $t
      for ($i = 0; $i -lt 30 -and (Get-ScheduledTask -TaskPath "\VunScan\" -TaskName $t).State -eq "Running"; $i++) { Start-Sleep 1 }
    }
  }
  $listener = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($listener) {
    $proc = (Get-Process -Id $listener.OwningProcess -ErrorAction SilentlyContinue).ProcessName
    throw "Port $Port is already used by '$proc' (process $($listener.OwningProcess)). Re-run with another port, e.g. -Port 8443."
  }
  $sameFolder = (Resolve-Path $src).Path.TrimEnd("\") -ieq (Resolve-Path $InstallDir).Path.TrimEnd("\")
  if (-not $sameFolder) {
    $prev = Join-Path $InstallDir "previous"
    if (Test-Path (Join-Path $InstallDir "vunscan")) {
      if (Test-Path $prev) { Remove-Item -Recurse -Force $prev }
      New-Item -ItemType Directory -Path $prev | Out-Null
      Move-Item (Join-Path $InstallDir "vunscan") $prev                  # the whole folder: no stale files survive
      $script:codeMoved = $true
      foreach ($f in "requirements.txt", "vunscan.cmd") { if (Test-Path (Join-Path $InstallDir $f)) { Copy-Item (Join-Path $InstallDir $f) $prev } }
    }
    foreach ($dir in "vunscan", "scripts", "docs") {
      $target = Join-Path $InstallDir $dir
      if (Test-Path $target) { Remove-Item -Recurse -Force $target }
      Copy-Item -Recurse (Join-Path $src $dir) $target
    }
    foreach ($file in "requirements.txt", "config.example.toml", "inventory-sample.csv", "README.md", "THIRD_PARTY_NOTICES.md", "vunscan.cmd") {
      if (Test-Path (Join-Path $src $file)) { Copy-Item -Force (Join-Path $src $file) $InstallDir }
    }
    # Files from a downloaded zip carry "Mark of the Web"; clear it so the copied scripts are not blocked later.
    foreach ($dir in "vunscan", "scripts", "docs") { Get-ChildItem (Join-Path $InstallDir $dir) -Recurse -File | Unblock-File }
    Get-ChildItem $InstallDir -File | Unblock-File
  }
  # The old environment is renamed, not deleted: a rename either happens or not (a delete stopped halfway,
  # say by a file in use, would leave neither version able to run), and it is what a rollback needs.
  if (Test-Path $keptVenv) { Remove-Item -Recurse -Force $keptVenv }
  if (Test-Path $oldVenv) { Rename-Item $oldVenv ".venv-old"; $script:venvMoved = $true }
  Rename-Item $newVenv ".venv"

  # 6. Config: created once; afterwards only -Port / -ScanTimes change it. No password is ever stored in it.
  if (-not (Test-Path $cfg)) {
    $text = (Read-Utf8 (Join-Path $InstallDir "config.example.toml")) `
      -replace 'CHANGE-ME-to-a-long-random-string', (New-RandomString 48) `
      -replace '(?m)^port = 8080', "port = $Port" `
      -replace 'vunscan.corp.local:8080', "${hostName}:$Port" `
      -replace 'times = \["06:30", "14:30"\]', ('times = [' + (($ScanTimes | ForEach-Object { '"' + $_ + '"' }) -join ', ') + ']')
    Write-Utf8 $cfg $text
    Write-Host "Created $cfg - edit the [email] section, then restart the 'VunScan Web' task." -ForegroundColor Yellow
  } else {
    $text = Read-Utf8 $cfg
    if ($text -match 'CHANGE-ME-to-a-long-random-string') {
      $text = $text -replace 'CHANGE-ME-to-a-long-random-string', (New-RandomString 48)
      Write-Host "Replaced the placeholder secret_key in $cfg." -ForegroundColor Yellow
    }
    if ($PSBoundParameters.ContainsKey("Port")) {   # and the port in the links that emails carry
      $text = $text -replace '(?m)^port\s*=\s*\d+', "port = $Port"
      $text = $text -replace '(?m)^(base_url\s*=\s*["'']https?://[^/:"'']+)(:\d+)?', "`${1}:$Port"
    }
    if ($timesGiven) { $text = $text -replace '(?m)^times\s*=\s*\[[^\]]*\]', ('times = [' + (($ScanTimes | ForEach-Object { '"' + $_ + '"' }) -join ', ') + ']') }
    Write-Utf8 $cfg $text
  }

  # 7. The first account, straight into the database (never into a file). Does nothing once accounts exist.
  $script:VsOutput = @()
  if ($upgrade -and (Invoke-VunScan @("end-stopped-scans")) -ne 0) { throw "Could not tidy up scans stopped by the upgrade (see above)." }
  if ($UiPassword) { $env:VUNSCAN_NEW_PASSWORD = $UiPassword }
  try { $initExit = Invoke-VunScan @("user", "init") } finally { Remove-Item Env:\VUNSCAN_NEW_PASSWORD -ErrorAction SilentlyContinue }
  if ($initExit -ne 0) { throw "Could not create the first account (see above)." }
  $runtimeOld = (Invoke-VunScan @("runtime")) -ne 0   # Python, SQLite and OpenSSL as the tasks will run them
  $firstSignIn = ($script:VsOutput | Where-Object { $_ -like "FIRST SIGN-IN*" }) -join ""

  # 8. Scheduled tasks. Their output goes to logs\web.log and logs\scan.log (Task Scheduler keeps none).
  $netSvcName = ([Security.Principal.SecurityIdentifier]"S-1-5-20").Translate([Security.Principal.NTAccount]).Value   # localized name
  $principal = New-ScheduledTaskPrincipal -UserId $netSvcName -LogonType ServiceAccount -RunLevel Limited
  $webAction = New-ScheduledTaskAction -Execute $venvPy -Argument "-m vunscan --log `"$logs\web.log`" serve" -WorkingDirectory $InstallDir
  # At boot, plus every 5 minutes: if the web UI has stopped (a crash, or End in Task Scheduler) it starts
  # again; while it runs, IgnoreNew makes those extra starts do nothing.
  $webTriggers = @(
    (New-ScheduledTaskTrigger -AtStartup),
    (New-ScheduledTaskTrigger -Once -At (Get-Date).Date -RepetitionInterval (New-TimeSpan -Minutes 5))
  )
  $webSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew `
    -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  Register-ScheduledTask -TaskName "VunScan Web" -TaskPath "\VunScan\" -Action $webAction -Trigger $webTriggers `
    -Principal $principal -Settings $webSettings -Description "VunScan web UI on port $Port. Output: $logs\web.log" -Force | Out-Null

  $scanAction = New-ScheduledTaskAction -Execute $venvPy -Argument "-m vunscan --log `"$logs\scan.log`" scan" -WorkingDirectory $InstallDir
  $scanTriggers = @($ScanTimes | ForEach-Object { New-ScheduledTaskTrigger -Daily -At $_ })
  $scanSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 4) -MultipleInstances IgnoreNew `
    -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  Register-ScheduledTask -TaskName "VunScan Scan" -TaskPath "\VunScan\" -Action $scanAction -Trigger $scanTriggers `
    -Principal $principal -Settings $scanSettings `
    -Description "Vulnerability scan. Last Run Result 0x1 = scan failed (see web UI > Scans); 0x2 = another scan was running; 0x3 = email failed. Output: $logs\scan.log" -Force | Out-Null
  $finished = $true
} finally {
  if (-not $finished) {
    if ($script:venvMoved -and (Test-Path $keptVenv)) {
      if (Test-Path $oldVenv) { Remove-Item -Recurse -Force $oldVenv -ErrorAction SilentlyContinue }
      Rename-Item $keptVenv ".venv" -ErrorAction SilentlyContinue
    }
    if ($script:codeMoved -and (Test-Path (Join-Path $prev "vunscan"))) {
      $codeDir = Join-Path $InstallDir "vunscan"
      if (Test-Path $codeDir) { Remove-Item -Recurse -Force $codeDir -ErrorAction SilentlyContinue }
      Move-Item (Join-Path $prev "vunscan") $InstallDir -ErrorAction SilentlyContinue
      foreach ($f in "requirements.txt", "vunscan.cmd") {
        if (Test-Path (Join-Path $prev $f)) { Copy-Item -Force (Join-Path $prev $f) $InstallDir -ErrorAction SilentlyContinue }
      }
    }
    foreach ($t in $script:tasksOff) {
      Enable-ScheduledTask -TaskPath "\VunScan\" -TaskName $t -ErrorAction SilentlyContinue | Out-Null
    }
    if ($script:tasksOff -contains "VunScan Web") {
      Start-ScheduledTask -TaskPath "\VunScan\" -TaskName "VunScan Web" -ErrorAction SilentlyContinue
    }
    if ($script:codeMoved -or $script:venvMoved) {
      Write-Host "The upgrade stopped; the previous version was put back and its tasks switched on again. If it does not start, restore the database backup made at the start of this run (README > Upgrade and roll back)." -ForegroundColor Yellow
    } elseif ($script:tasksOff) {
      Write-Host "The upgrade stopped; the scheduled tasks were switched back on." -ForegroundColor Yellow
    }
  }
}
if (Test-Path $keptVenv) { Remove-Item -Recurse -Force $keptVenv -ErrorAction SilentlyContinue }   # upgraded: no longer needed

# 9. Firewall: only the given network profile(s), and only the -AllowFrom addresses when given.
if (-not $NoFirewall) {
  $existing = Get-NetFirewallRule -DisplayName "VunScan Web" -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($existing) {   # an upgrade keeps the earlier limits unless new ones are given: never widen access silently
    if (-not $PSBoundParameters.ContainsKey("AllowFrom")) {
      $AllowFrom = @(($existing | Get-NetFirewallAddressFilter).RemoteAddress | Where-Object { $_ -and $_ -ne "Any" })
    }
    if (-not $PSBoundParameters.ContainsKey("FirewallProfile")) {
      $FirewallProfile = @("$($existing.Profile)" -split ',\s*' | Where-Object { $_ -and $_ -ne "Any" })
      if (-not $FirewallProfile) { $FirewallProfile = @("Any") }
    }
  }
  # The new rule goes in before the old one comes out, so a failure never leaves the port unreachable.
  $oldRules = @(Get-NetFirewallRule -DisplayName "VunScan Web" -ErrorAction SilentlyContinue)
  $rule = @{ Name = "VunScan-Web-" + [guid]::NewGuid().ToString("N"); DisplayName = "VunScan Web"; Direction = "Inbound"; Protocol = "TCP"; LocalPort = $Port; Action = "Allow"; Profile = $FirewallProfile }
  if ($AllowFrom) { $rule.RemoteAddress = $AllowFrom }
  New-NetFirewallRule @rule | Out-Null
  $oldRules | Remove-NetFirewallRule
  $current = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object { "$($_.NetworkCategory)" -replace 'DomainAuthenticated', 'Domain' })
  if ($current.Count -gt 0 -and $FirewallProfile -notcontains "Any" -and -not ($current | Where-Object { $FirewallProfile -contains $_ })) {
    Write-Host "Note: this server's network is '$($current -join ', ')', but the firewall rule is for '$($FirewallProfile -join ', ')'. Other computers cannot connect until you re-run with -FirewallProfile $($current[0])." -ForegroundColor Yellow
  }
}

# 10. Start, and check that VunScan itself answers (not just that something accepts connections) before
# saying it worked: /healthz answers 200, or 503 until the first scan; anything else is not VunScan.
Start-ScheduledTask -TaskPath "\VunScan\" -TaskName "VunScan Web"
$up = $false
for ($i = 0; $i -lt 90 -and -not $up; $i++) {
  Start-Sleep 1
  $tcp = New-Object Net.Sockets.TcpClient
  try { $up = $tcp.ConnectAsync("127.0.0.1", $Port).Wait(1000) -and $tcp.Connected } catch { $up = $false } finally { $tcp.Dispose() }
}
if ($up -and -not $https) {   # with HTTPS the server's own certificate may not be trusted here yet: the port check stands
  $code = 0
  for ($i = 0; $i -lt 10 -and $code -notin 200, 503; $i++) {
    try { $code = [int](Invoke-WebRequest -UseBasicParsing -TimeoutSec 10 "http://127.0.0.1:$Port/healthz").StatusCode }
    catch { $code = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 } }
    if ($code -notin 200, 503) { Start-Sleep 2 }
  }
  if ($code -notin 200, 503) {
    Write-Host "Port $Port answers, but not like VunScan (/healthz gave $code)." -ForegroundColor Red
    $up = $false
  }
}
if (-not $up) {
  Write-Host "The web UI did not start. Last lines of $logs\web.log:" -ForegroundColor Red
  if (Test-Path "$logs\web.log") { Get-Content "$logs\web.log" -Tail 25 | Write-Host }
  throw "VunScan Web is not answering on port $Port. Fix the error above (often config.toml), then run: Start-ScheduledTask -TaskPath \VunScan\ -TaskName 'VunScan Web'"
}

$scheme = if ($https) { "https" } else { "http" }
$cmd = Join-Path $InstallDir "vunscan.cmd"
Write-Host ""
Write-Host ($(if ($upgrade) { "Upgraded" } else { "Installed" }) + " and running on port $Port. Next steps:") -ForegroundColor Green
if ($firstSignIn) { Write-Host "  $firstSignIn   (shown once: note it, then change it under your name)" -ForegroundColor Yellow }
Write-Host "  Locked out later? In an elevated prompt on this server:  $cmd user reset-password admin" -ForegroundColor Yellow
Write-Host "  1. Edit $cfg (email relay + recipients, NVD API key, proxy), then restart the web task:"
Write-Host "       Stop-ScheduledTask -TaskPath \VunScan\ -TaskName 'VunScan Web'; Start-ScheduledTask -TaskPath \VunScan\ -TaskName 'VunScan Web'"
Write-Host "  2. Check connectivity:   $cmd check"
Write-Host "  3. Load inventory:       $cmd import C:\path\to\inventory.xlsx   (or use the web UI)"
Write-Host "  4. Open $scheme`://${hostName}:$Port and click Scan Now for the first run"
if ($runtimeOld -or $oldPython) { Write-Host "  Update Python (see the warning above): install the latest Python 3 for all users, then re-run this script." -ForegroundColor Yellow }
if (-not $https) { Write-Host "  Before people sign in from other computers, turn on HTTPS (README > HTTPS): without it, passwords cross the network unencrypted." -ForegroundColor Yellow }
if ($upgrade -and -not $sameFolder) { Write-Host "  Rollback: README > Upgrade and roll back (the previous version is in $InstallDir\previous)." }

# Removes the VunScan scheduled tasks, their \VunScan\ folder in Task Scheduler and the firewall rule.
# Leaves the install folder in place: it holds the database and config.toml (with secrets such as the
# SMTP password). Delete it yourself, or keep it for a reinstall. Python itself is not removed.
$ErrorActionPreference = "Stop"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this from an elevated (Run as administrator) PowerShell."
}
foreach ($t in "VunScan Web", "VunScan Scan") {
  if (Get-ScheduledTask -TaskPath "\VunScan\" -TaskName $t -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskPath "\VunScan\" -TaskName $t
    Unregister-ScheduledTask -TaskPath "\VunScan\" -TaskName $t -Confirm:$false
    Write-Host "Removed scheduled task '$t'."
  }
}
if (Get-ScheduledTask -TaskPath "\VunScan\" -ErrorAction SilentlyContinue) { throw "Some VunScan tasks are still registered." }
try {   # the now-empty \VunScan\ folder in Task Scheduler
  $sched = New-Object -ComObject Schedule.Service; $sched.Connect()
  $sched.GetFolder("\").DeleteFolder("VunScan", 0)
} catch { }
$rule = Get-NetFirewallRule -DisplayName "VunScan Web" -ErrorAction SilentlyContinue
if ($rule) { $rule | Remove-NetFirewallRule; Write-Host "Removed firewall rule 'VunScan Web'." }
Write-Host "Done. The install folder (database, config.toml with its secrets, backups) is left in place; delete it yourself if you no longer need it."

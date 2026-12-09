# Removes the VunScan scheduled tasks and firewall rule. Leaves the install folder (and its database) in place.
$ErrorActionPreference = "Stop"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this from an elevated (Administrator) PowerShell."
}
foreach ($t in "VunScan Web", "VunScan Scan") {
  if (Get-ScheduledTask -TaskPath "\VunScan\" -TaskName $t -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskPath "\VunScan\" -TaskName $t
    Unregister-ScheduledTask -TaskPath "\VunScan\" -TaskName $t -Confirm:$false
    Write-Host "Removed scheduled task '$t'."
  }
}
$rule = Get-NetFirewallRule -DisplayName "VunScan Web" -ErrorAction SilentlyContinue
if ($rule) { $rule | Remove-NetFirewallRule; Write-Host "Removed firewall rule 'VunScan Web'." }
if (Get-ScheduledTask -TaskPath "\VunScan\" -ErrorAction SilentlyContinue) { throw "Some VunScan tasks are still registered." }
Write-Host "Done. The install folder (and its database) is left in place; delete it yourself if you no longer need the data."

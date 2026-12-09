# Removes the VunScan scheduled tasks and firewall rule. Leaves the install folder (and its database) in place.
$ErrorActionPreference = "Continue"
foreach ($t in "VunScan Web", "VunScan Scan") {
  Stop-ScheduledTask -TaskPath "\VunScan\" -TaskName $t -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskPath "\VunScan\" -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue
}
Get-NetFirewallRule -DisplayName "VunScan Web" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
Write-Host "Scheduled tasks and firewall rule removed. Delete the install folder yourself if you no longer need the data."

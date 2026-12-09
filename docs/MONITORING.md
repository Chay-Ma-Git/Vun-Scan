# Knowing when VunScan is down

VunScan can't report its own death: if the server is off, nothing on it can send an email. So an outside monitor watches one URL, and VunScan makes that URL tell the truth.

## What `/healthz` answers

`GET http://<server>:<port>/healthz` needs no login. It returns:

| HTTP | Body `status` | Meaning |
|---|---|---|
| **200** | `VUNSCAN_OK` | The web service is up, the last scan succeeded and sent its email, and there has been a successful scan in the last 26 hours. |
| **503** | `VUNSCAN_PROBLEM` | Something needs attention. `problems` lists what (codes below). |
| no answer | | The web service or the whole server is down. A monitor treats this as down too. |

| Problem code | What it means | Where to look |
|---|---|---|
| `never_scanned` | Installed, but no scan has run yet. | Choose **Scan Now** on the Scans page. |
| `last_scan_failed` | The last scan failed (a source unreachable, an empty inventory, a bad feed). You also get a failure email, if email works. | **Scans** page: the log says why. Also `C:\VunScan\logs\scan.log`. |
| `scan_overdue` | No successful scan in 26 hours. Usually the **VunScan Scan** scheduled task is disabled, failing to start, or the server was off at scan time. | Task Scheduler > `\VunScan\` > *Last Run Result*. |
| `scan_stuck` | A scan has been "running" for over 5 hours (the task is stopped after 4, so the process died mid-scan). | Task Scheduler, and `C:\VunScan\logs\scan.log`. |
| `email_failing` | The scan worked but its email could not be sent, so digests are silently not arriving. | **Scans** page log, then **Settings > Send Test Email**. |
| `backup_missing` | Scans work, but no database backup has been written in 26 hours (the first scan each day writes one). Usually the backup folder is full or not writable. | Run `C:\VunScan\vunscan backup` on the server: it prints the reason. |
| `source_failing` | An optional source (an advisory feed, Cisco openVuln or EPSS) failed on each of the last 3 scans. Scans still complete, but nothing new comes from that source. | **Scans** page: the warning names the source and the error. |
| `cert_expiring` | HTTPS is on and the certificate expires within 30 days. | Renew it ([HTTPS](../README.md#https)) and restart **VunScan Web**. |
| `database_unavailable` | The database file cannot be read (disk full, permissions, or a deleted file). | The server's disk and `data\` folder. |

Example:

```json
{"status": "VUNSCAN_PROBLEM", "problems": ["email_failing"], "last_success": "2026-12-09T06:31:12+00:00", "version": "0.1.0"}
```

The same check drives the status line at the bottom of the sidebar and the banner at the top of each page. So what the monitor sees is what the team sees.

## Setting it up in Site24x7

VunScan is on the internal network, and Site24x7's cloud locations can't reach it. Use an **On-Premise Poller**, a small Site24x7 component inside your network that connects outward over HTTPS only ([Site24x7: On-Premise Poller](https://www.site24x7.com/help-oldclient/admin/adding-a-monitor/on-premise-poller.html), [for Windows](https://app.site24x7.com/help/admin/adding-a-monitor/on-premise-poller-for-windows.html)).

1. **Install an On-Premise Poller** on any Windows machine that can open `http://<vunscan-server>:<port>/healthz`. If your team already has one, reuse it.
2. **Check that the poller can reach it.** On the poller machine, run:
   ```powershell
   Invoke-WebRequest http://<vunscan-server>:<port>/healthz -UseBasicParsing | Select-Object StatusCode, Content
   ```
   A 503 here throws an error that shows the body: that is expected while a problem exists, and still proves the poller can reach VunScan. If the connection itself fails, check the firewall rule. The installer opens the port for the **Domain** profile only.
3. **Add a Website monitor** ([Site24x7: Website monitor](https://www.site24x7.com/help/admin/adding-a-monitor/website-monitoring.html)):
   - **URL:** `http://<vunscan-server>:<port>/healthz`
   - **Monitoring location:** the On-Premise Poller (not the global locations)
   - **Check frequency:** 5 or 15 minutes is plenty. Scans run twice a day.
   - **Accepted HTTP status codes:** `200` only. A 503 then raises an alert ([status-code alerts](https://www.site24x7.com/solutions/configure-http-status-code-alerts-website-monitoring.html)).
   - **Content check (optional, belt and braces):** "should contain" `VUNSCAN_OK`.
   - **Alert after:** 2 consecutive failures, so a restart of the web task doesn't page anyone.
4. **Point the alerts** at the team's usual Site24x7 user group.

Screen and field names in Site24x7 change between versions. If a name above doesn't match what you see, the setting is the same idea: accepted status codes, and a keyword to find in the response.

## Optional: also watch the server

If the Site24x7 **server agent** is installed on the VunScan server, it already alerts when the server is unreachable or the disk fills up. VunScan needs nothing extra for that.

Site24x7 also has a [Windows scheduled tasks plugin](https://www.site24x7.com/plugins/windows-scheduled-tasks-monitoring.html). You don't need it: `scan_overdue` and `last_scan_failed` already cover a task that stops running or fails, and community reports show that plugin can be awkward to set up.

## Testing the alert

You can make VunScan report a problem on purpose. Simple safe tests:

- **Email failing:** in `config.toml`, set `smtp_port` to a closed port, restart the **VunScan Web** task, and choose **Scan Now**. Within one check interval, Site24x7 should alert on `email_failing`. Put the port back and run a scan: the alert clears.
- **Service down:** end the **VunScan Web** task in Task Scheduler. Site24x7 should alert that the URL is unreachable. Run the task again.

# Windows sign-in (IIS in front of VunScan)

By default VunScan asks for a name and a shared team password. That keeps outsiders out, but the name is whatever people type: someone could record a risk acceptance under a colleague's name. With Windows sign-in, **IIS** on the same server signs people in with their Windows (Active Directory) account, and VunScan records that account, for example `CORP\jdoe`, on every change. Nobody types a name or a password, and IIS can also serve HTTPS with your certificate.

```
browser ──HTTPS──▶ IIS (Windows Authentication, port 443)
                     │  sets X-Remote-User = the signed-in Windows account
                     ▼
                   VunScan on 127.0.0.1:8080 (not reachable from the network)
```

The whole design rests on one rule: **only IIS can talk to VunScan.** VunScan believes the `X-Remote-User` header. If anyone could reach port 8080 directly, they could send that header themselves with any name. So in this mode VunScan refuses to start unless it listens on `127.0.0.1`, and the test at the end checks that IIS replaces a header the browser sends.

## What's verified and what isn't

- **In VunScan (tested):** the header mode, the refusal to start on a network-reachable address, and rejecting a missing, empty or malformed header (`tests/test_security.py`).
- **In IIS (to verify on your server):** I could not check Microsoft's pages from the environment this was written in. The setup below is the standard ARR + URL Rewrite reverse-proxy pattern. The step to confirm is whether IIS fills in the user name at the moment the rewrite rule runs. **Run the test in step 5 before anyone relies on it.** If it fails, nothing is exposed: VunScan answers 401 to every page and you can switch back to password mode.

## 1. Install the IIS pieces

On the VunScan server, as Administrator:

```powershell
Install-WindowsFeature Web-Server, Web-Windows-Auth -IncludeManagementTools
```

Then install, from Microsoft's IIS downloads, **URL Rewrite 2.1** first, then **Application Request Routing (ARR) 3.0**.

In **IIS Manager**:

1. Click the server name, open **Application Request Routing Cache › Server Proxy Settings**, tick **Enable proxy**, untick **Reverse rewrite host in response headers**, and click **Apply**.
2. Keep the original host name for VunScan's cross-site check. Run this, as Administrator:
   ```powershell
   & "$env:windir\system32\inetsrv\appcmd.exe" set config -section:system.webServer/proxy /preserveHostHeader:"True" /commit:apphost
   ```

## 2. Create the site

1. Create a folder, for example `C:\inetpub\vunscan`, and an IIS site that points to it, with an **https** binding and your certificate. Use a host name such as `vunscan.corp.example`.
2. Select the site, open **Authentication**, **disable Anonymous Authentication** and **enable Windows Authentication**.
3. Open **URL Rewrite › View Server Variables › Add**, and add `HTTP_X_REMOTE_USER`.
4. Put this `web.config` in the site's folder:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.webServer>
    <rewrite>
      <rules>
        <rule name="VunScan" stopProcessing="true">
          <match url="(.*)" />
          <serverVariables>
            <!-- always overwrite: whatever the browser sent in X-Remote-User is replaced -->
            <set name="HTTP_X_REMOTE_USER" value="{LOGON_USER}" replace="true" />
          </serverVariables>
          <action type="Rewrite" url="http://127.0.0.1:8080/{R:1}" />
        </rule>
      </rules>
    </rewrite>
  </system.webServer>
</configuration>
```

To let only some people in, add an **Authorization Rules** entry for an AD group (for example `CORP\VunScan-Users`) on the site.

## 3. Switch VunScan to Windows sign-in

In `C:\VunScan\config.toml`, under `[app]`:

```toml
host = "127.0.0.1"                              # only IIS on this server can reach it
base_url = "https://vunscan.corp.example"       # the address people use (links in emails, cross-site check)
trusted_user_header = "X-Remote-User"
password = ""                                   # not used in this mode
```

Then end and run the **VunScan Web** scheduled task. Remove the installer's firewall rule, since port 8080 no longer needs to be open: `Remove-NetFirewallRule -DisplayName "VunScan Web"`. When upgrading, add `-NoFirewall` to the installer command so it doesn't add the rule back.

## 4. Point the monitor at IIS, or at the server itself

`/healthz` needs no sign-in, but IIS now asks for Windows credentials on every path. Either run the Site24x7 check from the VunScan server itself (`http://127.0.0.1:8080/healthz`), or allow anonymous access to just that path in IIS (**Authentication** on a `healthz` location). See [MONITORING.md](MONITORING.md).

## 5. Test it (do this before relying on it)

From **another** computer on the domain, signed in as yourself, in PowerShell:

```powershell
# 1. Signed in as you?
Invoke-RestMethod https://vunscan.corp.example/api/whoami -UseDefaultCredentials
#    expected: user = CORP\<your account>, via = windows

# 2. Can a browser claim to be someone else?  (must still show YOUR account)
Invoke-RestMethod https://vunscan.corp.example/api/whoami -UseDefaultCredentials -Headers @{ "X-Remote-User" = "CORP\someone-else" }

# 3. Is VunScan unreachable directly?  (must fail to connect)
Invoke-WebRequest http://<server>:8080/healthz -UseBasicParsing -TimeoutSec 5
```

| Result | Meaning |
|---|---|
| 1 and 2 show your account, 3 cannot connect | Working. People see their own account in the sidebar. |
| 1 or 2 returns 401 "Windows sign-in did not reach VunScan" | IIS sent an empty header: the user name wasn't known yet when the rule ran. Check that Anonymous Authentication is off for the site. If it still happens, this setup won't work on this server; switch back to password mode (step 6). |
| 2 shows `someone-else` | **Stop.** IIS is not replacing the header. Switch back to password mode until that is fixed. |
| 3 connects | VunScan is still listening on the network. Check `host = "127.0.0.1"` and restart the task. |

## 6. Switching back

Set `host = "0.0.0.0"` and a `password`, remove `trusted_user_header`, add the firewall rule back (or re-run the installer), and restart **VunScan Web**.

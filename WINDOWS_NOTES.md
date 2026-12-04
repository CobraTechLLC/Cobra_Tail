# CobraTail on Windows — notes

## How the Windows install works
- `CobraTail.exe` is built by `build_windows_exe.py` and **contains its own copies** of
  `client.py`, `cobra_launcher.py` and `identity_manager.py`.
- It installs them to `C:\Program Files\CobraTail\bin`. Data lives next to it:
  `config\` (enrollment, device key), `data\`, `logs\client.log`.
- Open the menu from **Start Menu → CobraTail**, right-click → *Run as administrator*.
  The device key (`config\device_secret`) is readable by Administrators only.

## Rule: rebuild the exe whenever client.py / cobra_launcher.py / installer.py change
Before 1.1.3, opening an **old exe** (e.g. `Downloads\CobraTail.exe`) silently copied its
old bundled files over the installed ones — undoing updates. On Dec 4 2026 that put back a
client from before device keys: it never sent its key, the Lighthouse answered 401, and
10 of those in 10 min locked the PC out (429). Since 1.1.3 the exe only replaces files
when it is newer than what's installed, but still: **change code → bump `version.txt` →
rebuild the exe → push.**

Release checklist:
1. Edit files in `Desktop\CobraTail\Cobra_Tail`.
2. Bump `version.txt` (1.1.3 → 1.1.4 …). Clients compare it on *Check for updates*.
3. `python build_windows_exe.py` → new exe in `dist\`.
4. `python push_repo.py`.
5. Delete old exes lying around (Downloads, Desktop) so they can't be run by mistake.

## Clean reinstall (start over from scratch)
Since 1.1.3 the uninstaller stops everything itself. If it still can't remove the folder:
1. Control Panel → Programs → uninstall **CobraTail VPN**.
2. Anything still holding the folder — admin PowerShell:
   ```powershell
   Get-CimInstance Win32_Process | ? { "$($_.ExecutablePath) $($_.CommandLine)" -match 'CobraTail' } | select ProcessId,Name
   Get-CimInstance Win32_Process | ? { "$($_.ExecutablePath) $($_.CommandLine)" -match 'CobraTail' } | % { Stop-Process -Id $_.ProcessId -Force }
   Unregister-ScheduledTask -TaskName CobraTailClient,CobraTailIdentity -Confirm:$false -ErrorAction SilentlyContinue
   ```
   (Usually `python.exe … client.py service` and/or `wstunnel.exe`.)
3. Delete `C:\Program Files\CobraTail`.
4. Run the new exe, then enroll with a fresh key from the Lighthouse:
   `sudo python3 /opt/lighthouse/lighthouse.py --config /etc/lighthouse/config.yaml add-node <name> --reissue`
   (the `lighthouse` menu command ignores extra words).

## When it won't connect — what each message means
| Message (client log / menu) | Meaning | Fix |
|---|---|---|
| `LIGHTHOUSE 401 … sent NO key` | Client has no key or can't read it | Run as Administrator, or re-enroll |
| `LIGHTHOUSE 401 … sent key #xxxx` | Lighthouse rejects that key | Re-enroll with `--reissue` key |
| `locked out after too many rejected logins` (HTTP 429) | 10 bad logins in 10 min from this PC | Fix the cause above, then wait 10 min or `sudo systemctl restart lighthouse` |
| `72.131.49.60:9443 … connection refused` at home | Router won't loop the public address back inside | Normal at home; the LAN line (`192.168.1.152:8443`) is the one that matters |

Check from the Lighthouse what it sees from the PC:
```bash
journalctl -u lighthouse --since "-10min" --no-pager | grep 192.168.1.141 | grep -v " 200 " | tail
```

Compare the PC's key with the Lighthouse's record (prints hashes, not keys):
```powershell
$s=(Get-Content "C:\Program Files\CobraTail\config\device_secret" -Raw).Trim()
[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($s))).Replace("-","").ToLower().Substring(0,16)
```
```bash
sudo python3 -c "import sqlite3;print(sqlite3.connect('/var/lib/lighthouse/lighthouse.db').execute(\"select substr(secret_hash,1,16) from device_secrets d join enrollment_tokens e on e.device_id=d.device_id where e.node_name='cobra2' and e.status='used'\").fetchall())"
```

## Other gotchas
- **Home IP changes** break remote access: update `server_url` with `sudo lighthouse` → 8 Edit Config
  (never regenerate the certificate — that knocks every device off). A DuckDNS name avoids this.
- **A running program keeps its old code.** After copying files or updating, restart the
  client and close/reopen the `cobra` menu.
- **Stop / Reset all data** now also stop the start-at-logon task; turn startup back on in
  Settings after re-enrolling.

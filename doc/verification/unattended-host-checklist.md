# Unattended Windows host: manual checklist

Run this on the host PC (the one that is controlled) from its **physical
console**, not over Remote Desktop: the management commands accept only the
user signed in at the console. Use a second PC with the LanPilot Viewer as the
controller. Record every time as local time (`HH:MM:SS`).

Each section lists what to do, what passes, and what to record. Do not change
any step. If a step fails, stop and record what you saw.

## 0. Before you start

- An administrator PowerShell window on the host, opened in the folder that
  holds `rwn-desktop-agent.exe` (for example the per-user install,
  `%LOCALAPPDATA%\Programs\LanPilot`). `--install-service` copies the agent
  (and any DLL it loads from beside itself) to
  `%ProgramFiles%\LanPilot\host` and registers that copy: the service runs
  as LocalSystem, so it never runs from a folder a standard user can change.
- No `%ProgramFiles%\LanPilot\host` folder yet, or one left by an earlier
  install of this checklist.
- The controller paired with this host, with keyboard and mouse allowed.

Record:

```text
Host Windows version (winver):
Agent build / commit:
Controller PC and Viewer version:
```

## 1. Install

```powershell
.\rwn-desktop-agent.exe --install-service
Get-Service LanPilotHost | Format-List Name,Status,StartType
sc.exe qc LanPilotHost
sc.exe qfailure LanPilotHost
icacls "$env:ProgramFiles\LanPilot\host"
icacls "$env:ProgramFiles\LanPilot\host\rwn-desktop-agent.exe"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v SoftwareSASGeneration
.\rwn-desktop-agent.exe --install-service
```

Passes when:

- `Status` is `Running` and `StartType` is `Automatic`.
- `sc qc` shows `AUTO_START (DELAYED)`, `LocalSystem` and
  `BINARY_PATH_NAME` exactly
  `"C:\Program Files\LanPilot\host\rwn-desktop-agent.exe" --service`
  (not the folder the command ran from).
- Both `icacls` lists show exactly `NT AUTHORITY\SYSTEM:(F)` and
  `BUILTIN\Administrators:(F)` (with `(OI)(CI)` on the folder) and
  `BUILTIN\Users:(RX)`, none of them `(I)` inherited, and nothing else.
- `sc qfailure` shows `RESTART -- Delay = 5000`, `30000` and `60000`
  milliseconds.
- `SoftwareSASGeneration` is `0x1` or `0x3`.
- The second install prints `LanPilotHost service installed` again and
  changes nothing.

### 1b. A weakened program folder is refused

```powershell
icacls "$env:ProgramFiles\LanPilot\host" /grant "*S-1-5-32-545:(OI)(CI)M"
Restart-Service LanPilotHost
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='LanPilot'; Id=130} -MaxEvents 1 |
  Format-List TimeCreated, LevelDisplayName, Message
.\rwn-desktop-agent.exe --install-service
Remove-Item -Recurse -Force "$env:ProgramFiles\LanPilot\host"
.\rwn-desktop-agent.exe --install-service
Get-Service LanPilotHost | Format-List Name,Status
```

Passes when:

- `Restart-Service` fails: the service stops at once instead of running.
- The newest event 130 is an `Error`, `Host refused to run: the service's
  program folder is not protected (someone else may change the image
  directory); reinstall with --install-service`, with no path in it.
- The first `--install-service` fails with `the existing host program
  directory is not protected (...); remove it and install again`.
- After `Remove-Item`, the second `--install-service` succeeds and the
  service is `Running`.

## 2. Firewall rules (R9.4)

```powershell
netsh advfirewall firewall show rule name=all | Select-String -Context 0,14 "LanPilot Host"
```

Paste the whole output here. Passes when the output shows:

- `LanPilot Host 45443/45444`: Enabled Yes, Direction In, Profiles Private,
  Protocol TCP, LocalPort `45443,45444`, Action Allow.
- If Tailscale is installed, also `LanPilot Host 45443/45444 (Tailscale)`:
  the same ports and protocol, with InterfaceTypes/Interfaces naming only the
  Tailscale adapter.
- No other LanPilot Host rule, and no rule for any other port.

## 3. Management

```powershell
.\rwn-desktop-agent.exe --host-admin list
.\rwn-desktop-agent.exe --host-admin hosting
```

Passes when `list` prints a JSON array with the paired controller, and
`hosting` prints `1`.

From a Remote Desktop session, or from a SYSTEM scheduled task, the same
command must print `error: only the user signed in at this computer's
console may manage it` (R9.2):

```powershell
schtasks /create /tn LanPilotAdminProbe /ru SYSTEM /sc once /st 00:00 /f `
  /tr "cmd /c \"`"$PWD\rwn-desktop-agent.exe`" --host-admin list > C:\ProgramData\LanPilot\admin-probe.txt 2>&1\""
schtasks /run /tn LanPilotAdminProbe
Start-Sleep 5
Get-Content C:\ProgramData\LanPilot\admin-probe.txt
schtasks /delete /tn LanPilotAdminProbe /f
Remove-Item C:\ProgramData\LanPilot\admin-probe.txt
```

## 4. Discovery from a second PC (R9.6)

On a second PC on the same Private network, browse with Bonjour's `dns-sd`
(on a Mac it is built in; on Windows it comes with Bonjour), or use any mDNS
browser:

```text
dns-sd -B _lanpilot._tcp local
dns-sd -L "<COMPUTERNAME>" _lanpilot._tcp local
```

Passes when the host appears as
`<COMPUTERNAME>._lanpilot._tcp.local`, port `45443`, with TXT exactly
`v=2`, `id=<32 hex>`, `os=windows` and nothing else.

Then on the host run `.\rwn-desktop-agent.exe --host-admin hosting 0`.
Within 30 s the entry must disappear from the second PC. Run
`.\rwn-desktop-agent.exe --host-admin hosting 1` and check that it comes
back. Stop the service (`Stop-Service LanPilotHost`): the entry must
disappear. Start it again (`Start-Service LanPilotHost`).

Record:

```text
Seen as:
TXT:
Gone after hosting 0 at:
Back after hosting 1 at:
Gone after Stop-Service at:
```

## 5. Desktop following: Default → Winlogon → Default (R9.7)

Connect from the controller with keyboard and mouse. Then:

| Step | Action | Pass when | Time |
| --- | --- | --- | --- |
| 1 | Watch the host desktop in the Viewer | the desktop is shown | |
| 2 | Press Win+L on the host keyboard | within 5 s the Viewer shows the lock screen | |
| 3 | In the Viewer, click the lock screen and type the password | characters appear in the password box | |
| 4 | Press Enter in the Viewer | within 5 s the Viewer shows the desktop again | |
| 5 | In the Viewer, start `notepad` as administrator (right-click, Run as administrator) | the UAC prompt is visible in the Viewer | |
| 6 | Click **Yes** in the Viewer | Notepad opens; the Viewer shows it | |
| 7 | In the Viewer menu, choose **Send Ctrl+Alt+Del** (added in Task 10) | the Ctrl+Alt+Del screen is visible in the Viewer | |
| 8 | Click **Cancel** in the Viewer | the desktop is shown again | |

The session must not end at any step. Record the time of each step.

## 6. Logoff and logon (reconnect without a prompt)

| Step | Action | Pass when | Time |
| --- | --- | --- | --- |
| 1 | With the Viewer connected, sign out of Windows from the Viewer | the Viewer shows the logon screen within 2 min, with no consent prompt on the host | |
| 2 | Sign in from the Viewer | the Viewer shows the desktop within 2 min, with no consent prompt | |

## 7. Event log (R9.8)

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='LanPilot'} -MaxEvents 30 |
  Format-Table TimeCreated, Id, LevelDisplayName, Message -AutoSize -Wrap
```

Passes when, for the connections above, the log has exactly one entry for each
request (100), accept (101), reject (102), session start (110) and session end
(111), and one entry for each trust change (120) and pairing (121). The
only error entries are the event 130 entries from step 1b. Each entry
names the device and holds no key, certificate, pairing code, password or
path. Paste the output here.

## 8. Uninstall

```powershell
.\rwn-desktop-agent.exe --uninstall-service
.\rwn-desktop-agent.exe --uninstall-service
Get-Service LanPilotHost
netsh advfirewall firewall show rule name=all | Select-String "LanPilot Host"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v SoftwareSASGeneration
reg query "HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\LanPilot"
Test-Path "$env:ProgramFiles\LanPilot\host"
Test-Path C:\ProgramData\LanPilot\host\trusted-devices.json
```

Passes when:

- Both uninstalls print `LanPilotHost service removed`.
- `Get-Service` reports that the service does not exist.
- No LanPilot Host firewall rule is left.
- `SoftwareSASGeneration` is back to its value before step 1.
- The event source key is gone.
- `Test-Path "$env:ProgramFiles\LanPilot\host"` prints `False` (run it
  too).
- The data is kept: `Test-Path` prints `True`.

## 9. Automated elevated checks

From the same administrator window, in the build folder:

```powershell
ctest -R "lanpilot-host-service-elevated|lanpilot-machine-scope-stores" --output-on-failure
```

Passes when both tests pass, not skip. The first one installs, runs and removes
the separate `LanPilotHostTest` service. It skips when the production
`LanPilotHost` service is installed, so run it after step 8 or before step 1.

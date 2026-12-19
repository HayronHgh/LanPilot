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

While the folder stays weakened, the Service Control Manager keeps
restarting the refused service by its recovery actions: after 5 s, then
30 s, then about once a minute (until 24 h pass without a failure). Each
start is refused again and logs one more event 130, so several 130 entries
within a few minutes are expected here, not a fault (N5). They stop once
the folder is reinstalled. Count them in step 7.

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

Another account's process in the console session is refused too (fix M8:
the caller must be the user signed in at the console, not only someone in
its session). If the PC has a second local account, run this from the
console and type that account's password yourself:

```powershell
runas /user:$env:COMPUTERNAME\<other local account> "cmd /k `"`"$PWD\rwn-desktop-agent.exe`" --host-admin list`""
```

Passes when the new window prints `error: only the user signed in at this
computer's console may manage it`. Record `skipped: no second account` if
there is none.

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

Then, with the controller connected, run
`.\rwn-desktop-agent.exe --host-admin hosting 0` on the host. The Viewer's
session must end at once (fix M1: as a disconnect on this computer), and
within 30 s the entry must disappear from the second PC. Run
`.\rwn-desktop-agent.exe --host-admin hosting 1` and check that it comes
back. Connect again from the controller within 2 minutes: the host must
show the consent prompt (no grace survives `hosting 0`). Stop the service (`Stop-Service LanPilotHost`): the entry must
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

On the secure desktops (the lock screen, UAC and Ctrl+Alt+Del: Winlogon),
the host captures with GDI, not DXGI desktop duplication, which cannot
capture them reliably (a documented deviation, fix M5). Expect a lower
frame rate there; record it if it is below 5 frames per second. The
desktop returns to DXGI capture after step 4, 6 and 8.

## 6. Logoff and logon (reconnect without a prompt)

| Step | Action | Pass when | Time |
| --- | --- | --- | --- |
| 1 | With the Viewer connected, sign out of Windows from the Viewer | the Viewer shows the logon screen within 2 min, with no consent prompt on the host | |
| 2 | Sign in from the Viewer | the Viewer shows the desktop within 2 min, with no consent prompt | |
| 3 | On the host, note the LanPilot tray icon; sign out and sign in again at the host keyboard as a different user (or the same user if there is only one) | within 30 s of the sign-in the LanPilot tray icon is in that user's notification area (fix I1: the helper restarted for the new user) | |
| 4 | Connect from the controller (more than 2 min after step 2, so no grace) | the consent prompt appears in that user's tray | |

## 7. Event log (R9.8)

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='LanPilot'} -MaxEvents 30 |
  Format-Table TimeCreated, Id, LevelDisplayName, Message -AutoSize -Wrap
```

Passes when, for the connections above, the log has exactly one entry for each
request (100), accept (101), reject (102), session start (110) and session end
(111), and one entry for each trust change (120) and pairing (121). The
only error entries are the event 130 entries from step 1b (one per refused
start, see there), and there is no
warning 131 ("Host service problem"). A rejected request names why (fix
M7): `declined at the prompt`, `no answer at the prompt in time`,
`the prompt closed without an answer`, `nobody signed in to answer` or
`rate-limited: rejected less than 10 seconds ago`. Each entry
names the device and holds no key, certificate, pairing code, password or
path. Paste the output here.

## 7b. Removing a device forgets its pairing (fix M9)

Do this last, before step 8: it removes the controller's pairing. From the
administrator window:

```powershell
.\rwn-desktop-agent.exe --host-admin list
$id = '<the controller id from the list>'
$before = (Get-ChildItem Cert:\LocalMachine\My).Count
.\rwn-desktop-agent.exe --host-admin remove $id
Test-Path "C:\ProgramData\LanPilot\host\pairings\$id"
(Get-ChildItem Cert:\LocalMachine\My).Count - $before
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='LanPilot'} -MaxEvents 3 |
  Format-Table TimeCreated, Id, LevelDisplayName, Message -AutoSize -Wrap
```

Passes when `remove` prints `ok`, `Test-Path` prints `False`, the
certificate count went down by at least 1, the newest events show 120
`Trusted devices changed: "<name>", removed` and no 131 after it, and the
controller can no longer connect (closed with no prompt). Its keys are
checked by `lanpilot-host-session-loopback`.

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
- The program folder is gone: the first `Test-Path` prints `False`.
- The data is kept: the second `Test-Path` prints `True`.

If the uninstall ran from the program folder itself, its files are only
deleted at the next restart. Until then `--install-service` refuses with
`an earlier uninstall left the program folder to be deleted at the next
restart; restart Windows, then install again` (N3); after the restart it
succeeds.

## 9. Automated elevated checks

From the same administrator window, in the build folder:

```powershell
ctest -V -R "lanpilot-host-service-elevated|lanpilot-machine-scope-stores"
```

Passes when both tests pass, not skip. The first prints (with `-V`)
`host_service_elevated=PASS rollback=5 install_idempotent=1
running_within_10s=1 protected_program_folder=1 admin_list_empty=1
uninstall_idempotent=1`. It installs the separate `LanPilotHostTest`
service from a protected copy in `%ProgramFiles%\LanPilot\host-test`, runs
it and removes both. It skips when the production
`LanPilotHost` service is installed, so run it after step 8 or before step 1.

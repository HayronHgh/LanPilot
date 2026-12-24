# Unattended Windows host: manual checklist

Run this on the host PC (the one that is controlled) from its **physical
console**, not over Remote Desktop: the management commands accept only the
user signed in at the console. Use a second PC with the LanPilot Viewer as the
controller. Record every time as local time (`HH:MM:SS`).

Each section lists what to do, what passes, and what to record. Do not change
any step. If a step fails, stop and record what you saw.

Every check has a **Result** cell (`pass`, `fail` or `skipped: <why>`, plus
what you saw when it is not a pass) and a **Time** cell. Fill both.

Run the sections in this order (the numbers are kept from earlier versions
of this checklist):

`0 → 1 → 1b → 2 → 10 → 3 → 4 → 5 → 6 → 11 → 12 → 13 → 14 → 15 → 7 → 7b → 8 → 9`

Placeholders used below:

- `<host IP>`: the host's LAN IPv4 (`ipconfig` on the host).
- `<id>`: the controller's pairing id, 24 lowercase hex. On the host it is the
  `id` in `--host-admin list`; on the controller it is the `pairing_id` in
  `rwn-viewer.exe --list-hosts`. They are the same value.
- On the controller, run the Viewer commands in PowerShell from the folder
  that holds `rwn-viewer.exe` (the per-user install,
  `%LOCALAPPDATA%\Programs\LanPilot`, or a build folder).
- `rwn-viewer.exe` is a Windows (not console) program: pipe the commands
  that print a result to `Out-String` (`.\rwn-viewer.exe --list-hosts |
  Out-String`), so PowerShell waits for them and shows what they print.

## 0. Before you start

- An administrator PowerShell window on the host, opened in the folder that
  holds `rwn-desktop-agent.exe` (for example the per-user install,
  `%LOCALAPPDATA%\Programs\LanPilot`). `--install-service` copies the agent
  (and any DLL it loads from beside itself) to
  `%ProgramFiles%\LanPilot\host` and registers that copy: the service runs
  as LocalSystem, so it never runs from a folder a standard user can change.
- A second, **non-elevated** PowerShell window on the host, in the same
  folder, for the tray (the tray runs as the signed-in user, never elevated
  and never as SYSTEM).
- No `%ProgramFiles%\LanPilot\host` folder yet, or one left by an earlier
  install of this checklist.
- The controller PC has the LanPilot Viewer. It is paired with this host in
  section 10, after the install.

### 0a. Start the tray

The tray shows the consent prompts, the pairing comparison and the "being
controlled" bar. Plan 1's tray has **no notification-area icon**: it is a
background process that shows its windows only when needed. Without it,
every prompt counts as "nobody signed in to answer" and pairing is refused.
Start it before any pairing or consent step. In the non-elevated window:

```powershell
Start-Process .\rwn-viewer.exe -ArgumentList '--tray'
Start-Sleep 2
Get-Process rwn-viewer -IncludeUserName | Format-Table Id, SessionId, UserName, Path -AutoSize
(Get-Process -Id $PID).SessionId
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v LanPilot
```

(`-IncludeUserName` needs the administrator window; run that one line there
if the non-elevated window refuses it.)

| Check | Pass when | Result | Time |
| --- | --- | --- | --- |
| Tray process | exactly one `rwn-viewer` row, `UserName` is you (`<PC>\<you>`), `SessionId` equals the number `(Get-Process -Id $PID).SessionId` printed | | |
| Run key | `LanPilot    REG_SZ    "<full path>\rwn-viewer.exe" --tray` (the tray registers itself, so it starts at every sign-in) | | |
| Second start | `Start-Process .\rwn-viewer.exe -ArgumentList '--tray'` again leaves exactly one `rwn-viewer` row | | |

Record:

```text
Host Windows version (winver):
Host Windows display language (Chinese or not):
Agent build / commit:
Controller PC, its Windows display language and Viewer version:
Second controller PC (for section 12), if any:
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

| Check | Pass when | Result | Time |
| --- | --- | --- | --- |
| Service | `Status` is `Running` and `StartType` is `Automatic` | | |
| `sc qc` | `AUTO_START (DELAYED)`, `LocalSystem` and `BINARY_PATH_NAME` exactly `"C:\Program Files\LanPilot\host\rwn-desktop-agent.exe" --service` (not the folder the command ran from) | | |
| `icacls` (both) | exactly `NT AUTHORITY\SYSTEM:(F)` and `BUILTIN\Administrators:(F)` (with `(OI)(CI)` on the folder) and `BUILTIN\Users:(RX)`, none of them `(I)` inherited, and nothing else | | |
| `sc qfailure` | `RESTART -- Delay = 5000`, `30000` and `60000` milliseconds | | |
| `SoftwareSASGeneration` | `0x1` or `0x3` (record the value before the install too, for section 8) | | |
| Second install | prints `LanPilotHost service installed` again and changes nothing | | |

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

| Check | Pass when | Result | Time |
| --- | --- | --- | --- |
| `Restart-Service` | fails: the service stops at once instead of running | | |
| Event 130 | the newest is an `Error`, `Host refused to run: the service's program folder is not protected (someone else may change the image directory); reinstall with --install-service`, with no path in it | | |
| First `--install-service` | fails with `the existing host program directory is not protected (...); remove it and install again` | | |
| After `Remove-Item` | the second `--install-service` succeeds and the service is `Running` | | |

While the folder stays weakened, the Service Control Manager keeps
restarting the refused service by its recovery actions: after 5 s, then
30 s, then about once a minute (until 24 h pass without a failure). Each
start is refused again and logs one more event 130, so several 130 entries
within a few minutes are expected here, not a fault (N5). They stop once
the folder is reinstalled. Count them in section 7.

## 2. Firewall rules (R9.4)

```powershell
netsh advfirewall firewall show rule name=all | Select-String -Context 0,14 "LanPilot Host"
```

Paste the whole output here.

| Check | Pass when | Result | Time |
| --- | --- | --- | --- |
| Main rule | `LanPilot Host 45443/45444`: Enabled Yes, Direction In, Profiles Domain, Private, Public (Any), no interface restriction, Protocol TCP, LocalPort `45443,45444`, Action Allow | | |
| No legacy rule | `LanPilot Host 45443/45444 (Tailscale)` (the Tailscale-only rule of older versions) is absent, also after installing over an older version | | |
| Nothing else | no other LanPilot Host rule, and no rule for any other port | | |

## 10. Pairing (run before section 3)

The tray must be running (section 0a). On the controller:

```powershell
.\rwn-viewer.exe --pair-windows-host <host IP>
```

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 1 | Run the command on the controller | the controller's window "LanPilot - Pair with a Windows host" shows the pairing information; within 5 s the host shows a "LanPilot connection request" window: the controller's name, `wants to pair with this computer`, `Allow only if the other device shows the same code:`, 16 groups of 4 characters on two lines of 8, and `Declines in 120 s` counting down | | |
| 2 | Compare the code on both screens, group by group | all 16 groups are identical, in the same order | | |
| 3 | Click **Decline** on the host | the host window closes; the controller says `Pairing did not finish. ...`; `.\rwn-desktop-agent.exe --host-admin list` on the host does not list the controller | | |
| 4 | Within 60 s of step 3, run the command on the controller again | no window appears on the host; the controller's pairing does not finish (R8.2: the same address is refused for 60 s) | | |
| 5 | Wait until at least 60 s after step 3, run the command again, check the code, click **Accept** on the host (more than 0.75 s after it appears; earlier presses are ignored) and **Both match - Allow pairing** on the controller | the controller's window closes; on the host `--host-admin list` lists the controller; on the controller `.\rwn-viewer.exe --list-hosts | Out-String` prints a record with `"selector":true`, `"label_ipv4":"<host IP>"` and `"addresses":["<host IP>"]` | | |

Then, in the administrator window on the host:

```powershell
.\rwn-desktop-agent.exe --host-admin list
$id = '<the controller id from the list>'
icacls C:\ProgramData\LanPilot\host
icacls "C:\ProgramData\LanPilot\host\pairings\$id"
(Get-Acl C:\ProgramData\LanPilot\host).AreAccessRulesProtected
(Get-Acl "C:\ProgramData\LanPilot\host\pairings\$id").AreAccessRulesProtected
```

| Check | Pass when | Result | Time |
| --- | --- | --- | --- |
| `icacls` (both) | exactly `NT AUTHORITY\SYSTEM:(OI)(CI)(F)` and `BUILTIN\Administrators:(OI)(CI)(F)`, neither with `(I)`, and nothing else (no Users, no Everyone, no CREATOR OWNER) | | |
| Protected | both `AreAccessRulesProtected` lines print `True` | | |

## 3. Management

```powershell
.\rwn-desktop-agent.exe --host-admin list
.\rwn-desktop-agent.exe --host-admin hosting
```

| Check | Pass when | Result | Time |
| --- | --- | --- | --- |
| `list` | a JSON array with the paired controller | | |
| `hosting` | prints `1` | | |

From a Remote Desktop session, or from a SYSTEM scheduled task, the same
command must print `error: only the user signed in at this computer's
console may manage it` (R9.2). The task runs the installed copy:

```powershell
schtasks /create /tn LanPilotAdminProbe /ru SYSTEM /sc once /st 00:00 /f `
  /tr "cmd /c \"`"$env:ProgramFiles\LanPilot\host\rwn-desktop-agent.exe`" --host-admin list > C:\ProgramData\LanPilot\admin-probe.txt 2>&1\""
schtasks /query /tn LanPilotAdminProbe /v /fo list | Select-String "Task To Run"
schtasks /run /tn LanPilotAdminProbe
Start-Sleep 5
Get-Content C:\ProgramData\LanPilot\admin-probe.txt
schtasks /delete /tn LanPilotAdminProbe /f
Remove-Item C:\ProgramData\LanPilot\admin-probe.txt
```

| Check | Pass when | Result | Time |
| --- | --- | --- | --- |
| Task to run | names `C:\Program Files\LanPilot\host\rwn-desktop-agent.exe` | | |
| SYSTEM caller | `admin-probe.txt` holds `error: only the user signed in at this computer's console may manage it` | | |

Another account's process in the console session is refused too (fix M8:
the caller must be the user signed in at the console, not only someone in
its session). If the PC has a second local account, run this from the
console and type that account's password yourself:

```powershell
runas /user:$env:COMPUTERNAME\<other local account> "cmd /k `"`"$env:ProgramFiles\LanPilot\host\rwn-desktop-agent.exe`" --host-admin list`""
```

| Check | Pass when | Result | Time |
| --- | --- | --- | --- |
| Other account | the new window prints `error: only the user signed in at this computer's console may manage it` (record `skipped: no second account` if there is none) | | |

## 4. Discovery from a second PC (R9.6)

On a second PC on the same Private network, browse with Bonjour's `dns-sd`
(on a Mac it is built in; on Windows it comes with Bonjour), or use any mDNS
browser:

```text
dns-sd -B _lanpilot._tcp local
dns-sd -L "<COMPUTERNAME>" _lanpilot._tcp local
```

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 1 | Browse and look up | the host appears as `<COMPUTERNAME>._lanpilot._tcp.local`, port `45443`, with TXT exactly `v=2`, `id=<32 hex>`, `os=windows` and nothing else | | |
| 2 | Connect from the controller (`.\rwn-viewer.exe --connect-host <id> interactive`, accept on the host), then run `.\rwn-desktop-agent.exe --host-admin hosting 0` on the host | the session ends; the Viewer can't reconnect while hosting is off (either the reconnect-failed or the idle message is acceptable: the service ends the session in its own policy and stops the helper, so the Viewer sees a drop, not the Disconnect message of section 12 step 3); within 30 s the entry disappears from the second PC | | |
| 3 | `.\rwn-desktop-agent.exe --host-admin hosting 1` | the entry comes back | | |
| 4 | More than 10 s after step 2 (a disconnect on this computer refuses the device for 10 s) and within 2 min, connect again from the controller | the host shows the consent prompt (no grace survives `hosting 0`) | | |
| 5 | `Stop-Service LanPilotHost` | the entry disappears | | |
| 6 | `Start-Service LanPilotHost` | the entry comes back | | |

## 5. Desktop following: Default → Winlogon → Default (R9.7)

Connect from the controller with keyboard and mouse
(`.\rwn-viewer.exe --connect-host <id> interactive`). Then:

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 1 | Watch the host desktop in the Viewer | the desktop is shown | | |
| 2 | Press Win+L on the host keyboard | within 5 s the Viewer shows the lock screen | | |
| 3 | In the Viewer, click the lock screen and type the password | characters appear in the password box | | |
| 4 | Press Enter in the Viewer | within 5 s the Viewer shows the desktop again | | |
| 5 | In the Viewer, start `notepad` as administrator (right-click, Run as administrator) | the UAC prompt is visible in the Viewer | | |
| 6 | Click **Yes** in the Viewer | Notepad opens; the Viewer shows it | | |
| 7 | Open the Viewer window's system menu (Alt+Space, or click the icon at the left of its title bar) and choose **傳送 Ctrl+Alt+Del** | the Ctrl+Alt+Del screen is visible in the Viewer | | |
| 8 | Click **Cancel** in the Viewer | the desktop is shown again | | |

The session must not end at any step.

On the secure desktops (the lock screen, UAC and Ctrl+Alt+Del: Winlogon),
the host captures with GDI, not DXGI desktop duplication, which cannot
capture them reliably (a documented deviation, fix M5). Expect a lower
frame rate there; record it if it is below 5 frames per second. The
desktop returns to DXGI capture after step 4, 6 and 8.

## 6. Logoff and logon (reconnect without a prompt)

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 1 | With the Viewer connected, sign out of Windows from the Viewer | the Viewer shows the logon screen within 2 min, with no consent prompt on the host | | |
| 2 | Sign in from the Viewer | the Viewer shows the desktop within 2 min, with no consent prompt | | |
| 3 | On the host, sign out and sign in again at the host keyboard as a different user (or the same user if there is only one). Within 30 s of the sign-in, in a PowerShell window of that user: `Get-Process rwn-viewer \| Format-Table Id, SessionId, Path` and `(Get-Process -Id $PID).SessionId` | one `rwn-viewer` row (the tray, started by the Run key) whose `SessionId` equals the second number. For a user who never started the tray, start it as in section 0a first and record that | | |
| 4 | Connect from the controller (more than 2 min after step 2, so no grace) | the consent prompt appears on that user's desktop (fix I1: the helper restarted for the new user) | | |

## 11. Consent prompt (R8.1)

The controller's device must not be always-accept:
`.\rwn-desktop-agent.exe --host-admin set <id> always_accept 0` on the
host. Connect from the controller with
`.\rwn-viewer.exe --connect-host <id> interactive`. Wait more than 2 min
after the last session before step 1, so no grace applies.

The Viewer's messages below are shown in a message box when the session
ends; record the exact text.

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 1 | Connect | the host shows "LanPilot connection request": the controller's name, `wants to control this computer (keyboard and mouse)`, an unticked `Always accept this device`, **Decline**, **Accept** and `Declines in 30 s` counting down. It does not take the keyboard focus | | |
| 2 | Click **Accept** | the Viewer shows the host desktop; the host shows the bar `This computer is being controlled by` the controller's name, with **Disconnect** | | |
| 3 | Close the Viewer window, then connect again within 2 min | the bar closes when the window closes; the host prompts again (closing the window ends the grace). Click **Decline** | | |
| 4 | (the Decline of step 3) | the Viewer shows `The remote computer declined the connection.` and does not reconnect | | |
| 5 | Within 10 s of step 4, connect again | no prompt; the Viewer shows `The remote computer declined the connection.` (the 10 s cooldown) | | |
| 6 | At least 10 s after step 5, connect and do not answer | the prompt counts down to 0 and closes; the Viewer shows `The remote computer declined the connection.` | | |
| 7 | At least 10 s after step 6, connect, tick **Always accept this device**, click **Accept** | the session starts; `--host-admin list` shows the controller with `"always_accept":true` | | |
| 8 | Close the Viewer window, connect again | no prompt; the session starts at once | | |

Leave the device always-accept for sections 12 and 13.

## 12. The bar, Disconnect and busy

Connect from the controller (always-accept, so no prompt).

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 1 | Watch the host | the bar `This computer is being controlled by` the controller's name is shown, top-most, without taking the focus | | |
| 2 | From the second controller PC (paired as in section 10), connect while the session runs | the second Viewer shows `The remote computer is being controlled by another device.`; the first session goes on (record `skipped: no second controller` if there is none) | | |
| 3 | Click **Disconnect** on the bar | the Viewer ends at once with `遠端電腦的使用者已中斷連線` (controller with a Chinese Windows display language) or `The person at the remote computer ended the session.` (any other); it does **not** reconnect; the bar closes | | |
| 4 | Within 10 s of step 3, connect again | refused without a prompt: `The remote computer declined the connection.` (even though the device is always-accept) | | |
| 5 | At least 10 s after step 3, connect | the session starts, and the bar is shown | | |
| 6 | With the session of step 5 running, stop the tray on the host (non-elevated window): `Get-Process rwn-viewer \| Stop-Process`; then start it again as in section 0a | the bar disappears with the tray, and within 2 s of the new tray starting the bar is shown again (the session goes on) | | |
| 7 | With the session running, in the administrator window: `Restart-Service LanPilotHost` | the Viewer reconnects by itself within 2 min (the helper restart is not a Disconnect) and the bar is shown again | | |

## 13. Lock screen and reboot (no prompt for an always-accept device)

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 1 | The device is always-accept. On the host, `Restart-Computer`. Do not sign in. LanPilotHost is a delayed automatic start: wait about 2 min after the logon screen appears | the logon screen is shown on the host; record when | | |
| 2 | Connect from the controller | the Viewer shows the logon screen with no prompt on the host; sign in from the Viewer works | | |
| 3 | Close the Viewer. On the host: `.\rwn-desktop-agent.exe --host-admin set <id> always_accept 0`; press Win+L. More than 2 min after step 2, connect | refused at once, with no prompt (a prompt on the lock screen would not be seen): `The remote computer declined the connection.` | | |
| 4 | Within 10 s of step 3, connect again | refused at once again, the same message, and the event log shows `nobody signed in to answer` for both, not `rate-limited` (no cooldown) | | |
| 5 | Unlock the host. Connect | the prompt is shown; click **Accept**. Close the Viewer. Then `.\rwn-desktop-agent.exe --host-admin set <id> always_accept 1` | | |

## 14. Idle expiry (15 min)

There is no switch to shorten the idle limit, and none will be added. The
unit tests cover its boundary (`ctest -R workflow-unit`: "policy idle expiry cancels grace"); this is the real
wait.

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 1 | `always_accept 0` for the controller, then connect from it and accept. Do not touch the Viewer, its keyboard or its mouse for 15 min (the host desktop may change) | after 15 min (record the minute it ends), the Viewer ends with `Disconnected after 15 minutes without activity.` and does not reconnect; the event log shows 111 with `no activity for 15 minutes` | | |
| 2 | Connect again within 2 min | the session starts without a grace: the prompt appears again | | |
| 3 | `always_accept 1` for the controller and connect. Do not touch it for 15 min | the session goes on | | |
| 4 | Leave that window open and connect from a second trusted device: first with `always_accept 0`, then with `always_accept 1` | first the second Viewer shows `The remote computer is being controlled by another device.`; then the second device is let in without a prompt, and the first window says `Disconnected after 15 minutes without activity.` and does not reconnect | | |
| 5 | Both devices `always_accept 1`. Connect from the first and unplug its network cable (or switch its Wi-Fi off), and wait 30 s, until the host has noticed it. Connect from the second and only watch for 15 min, without touching its window. Then give the first its network back | the first window says `The remote computer is being controlled by another device.` and stops; the second session goes on undisturbed. Connecting anew from the first then ends the second one (idle) and starts at once | | |

## 15. Networks: Tailscale, other VPNs, LAN discovery, Public

**Tailscale, no new pairing.** Both PCs on the same tailnet; the controller
off the host's LAN (for example on a phone hotspot). The host's Tailscale
IPv4 is shown by `tailscale ip -4` on the host. Tell the controller's record
about it once, then connect:

```powershell
$id = '<id>'
.\rwn-viewer.exe --add-host-route $id <host Tailscale IPv4> | Out-String
$LASTEXITCODE
.\rwn-viewer.exe --add-host-route $id <host Tailscale IPv4> | Out-String
.\rwn-viewer.exe --list-hosts | Out-String
.\rwn-viewer.exe --connect-host $id interactive
```

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 1 | The first `--add-host-route` | prints `Added <host Tailscale IPv4> for paired host <id>`; `$LASTEXITCODE` is `0` | | |
| 2 | The second `--add-host-route` | prints `Already listed: <host Tailscale IPv4> for paired host <id>` (nothing changes) | | |
| 3 | `--list-hosts` | the record has both addresses; its `label_ipv4`, `name`, `host_device_id` and `selector` are as in section 10 | | |
| 4 | `--connect-host` | the Viewer connects through Tailscale with no new pairing | | |
| 5 | After the session, `.\rwn-viewer.exe --list-hosts \| Out-String` | the Tailscale address is now first in `addresses` (the address that worked last) | | |
| 6 | `.\rwn-viewer.exe --add-host-route $id 224.0.0.1 \| Out-String`, then `$LASTEXITCODE` (repeat with `0.1.2.3` and `255.255.255.255`) | prints `Not added: Not an address LanPilot connects to: use the host's unicast IPv4 address (LAN or VPN; not 0.x, multicast 224.x-239.x or 240.x and above).`; `$LASTEXITCODE` is `1`; `--list-hosts` is unchanged | | |
| 7 | `.\rwn-viewer.exe --add-host-route ffffffffffffffffffffffff <host Tailscale IPv4> \| Out-String` | prints `Not added: No paired Windows host has this pairing id. Run --list-hosts to see them.` | | |

**Other VPNs (Radmin VPN 26.x, Hamachi 25.x, ZeroTier).** Both PCs in the
same VPN network, the controller off the host's LAN. In the LanPilot app on
the controller, choose ＋ 用位址新增（LAN 或 VPN） and type the host's VPN
IPv4 (shown by the VPN client on the host).

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 7a | Type the host's VPN IPv4 and continue | the 16-group comparison appears on both PCs; after 相符，配對 on both the device is listed under 我的裝置 | | |
| 7b | 連線 on that row | the session starts over the VPN (no DNS-SD needed); the row shows 線上 while the host is reachable | | |
| 7c | Type `224.0.0.1`, then `0.1.2.3`, then `255.255.255.255` | each shows 這不是可以連線的 IPv4 位址，沒有連線。 and nothing connects | | |

**LAN discovery.** Back on the host's LAN, with Tailscale off on the
controller. There is no command that removes an address, so, only to
simulate a host whose LAN address changed, remove the host's LAN address
from the record by hand (close every Viewer on the controller first). Then
only DNS-SD can supply it:

```powershell
$file = "$env:LOCALAPPDATA\LanPilot\hosts\hosts.json"
$doc = Get-Content -Raw $file | ConvertFrom-Json
$record = $doc.hosts | Where-Object pairing_id -eq $id
$record.addresses = @($record.addresses | Where-Object { $_ -ne '<host IP>' })
[IO.File]::WriteAllText($file, ($doc | ConvertTo-Json -Depth 5 -Compress))
.\rwn-viewer.exe --connect-host $id interactive
```

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 8 | The commands above | the Viewer connects (the host's address came from DNS-SD); afterwards `--list-hosts` shows `<host IP>` in `addresses` again | | |

**A Public network is allowed.** The firewall rule covers every profile;
pairing consent and mTLS decide who connects. On the host, in the
administrator window:

```powershell
Get-NetConnectionProfile | Format-Table InterfaceAlias, NetworkCategory
Set-NetConnectionProfile -InterfaceAlias '<the LAN adapter>' -NetworkCategory Public
```

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 9 | Connect from the controller on the LAN (Tailscale off) | the session starts as on a Private network (the prompt or always-accept as in section 3) | | |
| 10 | Browse as in section 4 | within 30 s the host is no longer listed (DNS-SD advertises on Private interfaces only); in the LanPilot app on the controller its paired row still shows 線上 (the reachability check) | | |
| 11 | `Set-NetConnectionProfile -InterfaceAlias '<the LAN adapter>' -NetworkCategory Private`; connect again | the session starts | | |

## 7. Event log (R9.8)

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='LanPilot'} -MaxEvents 60 |
  Format-Table TimeCreated, Id, LevelDisplayName, Message -AutoSize -Wrap
```

Paste the output here.

| Check | Pass when | Result | Time |
| --- | --- | --- | --- |
| One entry per step | for the connections above there is exactly one entry for each request (100), accept (101), reject (102), session start (110) and session end (111), and one for each trust change (120) and pairing (121) | | |
| Reject reasons | each 102 names why (fix M7): `declined at the prompt`, `no answer at the prompt in time`, `the prompt closed without an answer`, `nobody signed in to answer` or `rate-limited: rejected less than 10 seconds ago`, or `another device is in control` (busy) | | |
| End reasons | the 111 of section 12 step 3 reads `disconnected on this computer`; of section 14 `no activity for 15 minutes` | | |
| Errors and warnings | the only errors are the 130 entries of section 1b (one per refused start); there is no warning 131 (`Host service problem`). A 131 here means the helper could not start, a pairing could not be renewed, or a pairing's files could not be deleted: record its text | | |
| No secrets | each entry names the device and holds no key, certificate, pairing code, password or path | | |

## 7b. Revoking during a session forgets the pairing (fix M9)

Do this last, before section 8: it removes the controller's pairing. Connect
from the controller first and leave the session running. Then, from the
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

| Check | Pass when | Result | Time |
| --- | --- | --- | --- |
| Remove | prints `ok` | | |
| Running session | within 5 s the Viewer ends with `The remote computer no longer trusts this device. Pair again to connect.` and does **not** reconnect | | |
| Pairing gone | `Test-Path` prints `False`; the certificate count went down by at least 1 | | |
| Events | the newest show 120 `Trusted devices changed: "<name>", removed` and no 131 after it | | |
| No reconnect | `--connect-host <id> interactive` from the controller is closed with no prompt on the host | | |

Its keys are checked by `lanpilot-host-session-loopback`.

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

| Check | Pass when | Result | Time |
| --- | --- | --- | --- |
| Uninstalls | both print `LanPilotHost service removed` | | |
| Service | `Get-Service` reports that the service does not exist | | |
| Firewall | no LanPilot Host rule is left | | |
| `SoftwareSASGeneration` | back to its value before section 1 | | |
| Event source | the key is gone | | |
| Program folder | the first `Test-Path` prints `False` | | |
| Data kept | the second `Test-Path` prints `True` | | |

If the uninstall ran from the program folder itself, its files are only
deleted at the next restart. Until then `--install-service` refuses with
`an earlier uninstall left the program folder to be deleted at the next
restart; restart Windows, then install again` (N3); after the restart it
succeeds.

## 9. Automated checks

### 9a. Elevated

From the same administrator window, in the build folder:

```powershell
ctest -V -R "lanpilot-host-service-elevated|lanpilot-machine-scope-stores"
```

| Check | Pass when | Result | Time |
| --- | --- | --- | --- |
| Both tests | pass, not skip. The first prints (with `-V`) `host_service_elevated=PASS rollback=5 install_idempotent=1 running_within_10s=1 protected_program_folder=1 admin_list_empty=1 uninstall_idempotent=1` | | |

It installs the separate `LanPilotHostTest` service from a protected copy in
`%ProgramFiles%\LanPilot\host-test`, runs it and removes both. It skips when
the production `LanPilotHost` service is installed, so run it after section 8
or before section 1.

### 9b. Probes that capture the real desktop (by hand, not in ctest)

These capture the screen of the signed-in user, so `ctest` does not run
them. Run them from a **non-elevated** PowerShell window in the build folder,
signed in at the console with the screen unlocked. They inject no input;
leave the keyboard and mouse alone while they run.

```powershell
.\tools\rwn-enrollment-setup-probe.exe --host-session-loopback --capture
.\tools\rwn-enrollment-setup-probe.exe --windows-lan-stream
.\tools\rwn-schannel-fallback-loopback-probe.exe --admission-delay
```

| Probe | Pass when (the last line, exit code 0) | Result | Time |
| --- | --- | --- | --- |
| Host session, with capture (about 2 to 4 min) | `host_session_loopback=PASS paired=2 pairing_comparison_via_tray=1 pairing_refused=2 unknown_status_closed=2 consent_reject_cooldown=1 no_tray_rejected=1 removed_closed_without_prompt=1 removed_told_after_expiry=1 connect_by_device_label=1 removed_pairing_forgotten=1 capture=1 snapshots=19 tray_disconnect_final=1 own_session_replaced=2 unattended_session_ended=1 returned_window_harmless=1 half_attempt_dropped=1 bar_replayed_to_late_tray=2 disconnect_survives_throw=1 prompt_cancelled_by_session=1 unreadable_registry_dropped=1 locked_screen_no_tray=2 pairing_port_gated=1 busy_while_active=1 stale_console_tray_dropped=1 registry_changes_reloaded=4 busy_while_pairing=1 cooldown_only_after_reject_or_timeout=1 renewal_failure_kept=1 always_accept_flag_only=1 controller_left_cools_down=1 accepted_host_failure_no_cooldown=1 integrity_failure_not_served=1` | | |
| Windows LAN stream: F2, F5 and the session ends | `windows_lan_pairing=PASS native_keys=1 saved_both=1 signed_status=1 installed_changes=0 snapshot_acks_sent=2 repaired_legacy_bindings=2 input_injected=0 session_end_idle=1 keyboard_state_activity=0 session_end_busy=1 view_only_input_rejected=1 session_end_revoked=1 session_end_host_disconnect=1 drop_keeps_grace=1 session_close_cancels_grace=1` | | |
| Admission delay: F3 (about 21 s) | `admission_delay=PASS decision_ms=20000 admitted_after_ms=<at least 20000> decisions=1 reconnects=0 first_message=state_reset` | | |

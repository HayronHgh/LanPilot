# LanPilot app: fresh-account manual checklist (R7.3)

This run checks the single entry point end to end on fresh Windows user
accounts: install with and without the host option, pair, connect,
always-accept, a reboot to the lock screen, and uninstall. The
[unattended host checklist](unattended-host-checklist.md) goes deeper into the
host service (firewall, ACLs, management, desktop following, idle expiry,
networks, event log). This checklist does not repeat those checks. It points
to them where they fit.

**Install the host service only through setup's checkbox or the 這台電腦
tab.** Both elevate the installed, hash-verified
`%LOCALAPPDATA%\Programs\LanPilot\runtime\rwn-desktop-agent.exe`. Never run
`rwn-desktop-agent.exe --install-service` elevated from a build folder: that
skips the verification this run is meant to check. When you use sections of
the unattended host checklist after this run, skip its section 1 (install)
and section 8 (uninstall). This checklist covers both.

Every check has a **Result** cell and a **Time** cell. Fill both:

- **Result:** `pass`, `fail` or `skipped: <why>`. When it is not a pass, add
  what you saw.
- **Time:** local time, `HH:MM:SS`.

Do not change any step. If a step fails, stop and record what you saw. UI
texts are given as zh-TW (en); use the one matching the account's Windows
display language.

## 0. Before you start

You need:

- **Two PCs on one LAN.**
  - **H** is the host, the computer that is controlled.
  - **C** is the controller.
- **On each PC, a new local Windows user account that has never run
  LanPilot.**
  - On H, it is a standard user, so that the administrator prompt asks for an
    administrator's credentials. An administrator account is fine too; record
    which one you used.
  - No `%LOCALAPPDATA%\Programs\LanPilot` and no `%LOCALAPPDATA%\LanPilot` in
    either account.
  - No LanPilotHost service on H: `Get-Service LanPilotHost` reports that it
    does not exist.
- **The same `LanPilot-Setup.exe` on both PCs**, copied into the account's
  Downloads folder.
- **Sign in at H's physical console**, not over Remote Desktop. The host
  service accepts setting changes only from the user signed in at the
  console.

| Check | Pass when | Result | Time |
| --- | --- | --- | --- |
| Build | record the setup file's version (Properties → Details) and SHA-256 (`Get-FileHash .\LanPilot-Setup.exe`) | | |
| H account | record the account name and whether it is a standard user or an administrator | | |
| Clean | on both PCs, both LanPilot folders are missing; on H, `Get-Service LanPilotHost` reports that the service does not exist | | |

## 1. Install without the host option (C)

On C, open `LanPilot-Setup.exe` from Downloads.

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 1 | Look at the first screen | 安裝 LanPilot (Install LanPilot); the install location `%LOCALAPPDATA%\Programs\LanPilot`; the checkbox 允許這台電腦被遠端控制（需要系統管理員） (Allow this computer to be controlled remotely (needs administrator)) is **not** ticked | | |
| 2 | Leave it unticked and choose 安裝 (Install) | no administrator prompt appears at any point; the screen ends with 可以開始連線了 (You're ready to connect) and 開啟 LanPilot (Open LanPilot) / 完成 (Done) | | |
| 3 | Choose 開啟 LanPilot (Open LanPilot) | the LanPilot window opens on 連到其他電腦 (Connect to other computers), and a LanPilot icon is in the notification area | | |
| 4 | In PowerShell: `Get-Item "$env:USERPROFILE\Desktop\LanPilot.lnk"; Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name LanPilot` | the shortcut exists; the Run value is `"<%LOCALAPPDATA%>\Programs\LanPilot\LanPilot.exe" --tray` | | |
| 5 | Start menu: type `LanPilot` | exactly one LanPilot entry | | |
| 6 | `Get-Service LanPilotHost` | the service does not exist | | |
| 7 | Choose the 這台電腦 (This computer) tab | 未安裝 (Not installed), the 允許遠端控制 (Allow remote control) switch off, this computer's name and addresses | | |
| 8 | Turn on 允許遠端控制 (Allow remote control), then choose **No** in the administrator prompt | the prompt's program is `rwn-desktop-agent.exe` in `%LOCALAPPDATA%\Programs\LanPilot\runtime` (Show more details); after **No**, the tab still shows 未安裝 (Not installed) and `Get-Service LanPilotHost` still reports no service | | |

## 2. Install with the host option (H)

On H, open `LanPilot-Setup.exe` from Downloads.

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 1 | Tick 允許這台電腦被遠端控制（需要系統管理員） (Allow this computer to be controlled remotely (needs administrator)) and choose 安裝 (Install) | the install runs; after it, **one** administrator prompt appears; its program is `rwn-desktop-agent.exe` in `%LOCALAPPDATA%\Programs\LanPilot\runtime` (Show more details) | | |
| 2 | Approve it (give an administrator's credentials if asked) | setup ends with 可以開始連線了 (You're ready to connect) and LanPilot 已安裝，這台電腦現在可以被你配對的裝置遠端控制。 (LanPilot is installed, and your paired devices can now control this computer.) | | |
| 3 | In PowerShell: `Get-Service LanPilotHost; Test-Path "$env:ProgramFiles\LanPilot\host\rwn-desktop-agent.exe"` | the service exists and is Running; `Test-Path` prints `True` | | |
| 4 | Choose 開啟 LanPilot (Open LanPilot), then the 這台電腦 (This computer) tab | 已開啟 (On), the switch on, this computer's name, its device code (8 hex digits), its LAN address, and an empty 信任的裝置 (Trusted devices) list | | |
| 5 | Run section 2 (firewall rules) of the [unattended host checklist](unattended-host-checklist.md) | as described there | | |

If setup shows 無法確認主機程式沒有被更動 (could not be verified) or any other
text in step 2, record it exactly and stop.

## 3. The window and the tray (H)

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 1 | Close the LanPilot window with its X | the window disappears; the notification-area icon stays; `Get-Process rwn-viewer` still lists it | | |
| 2 | Open LanPilot from the Start menu | the same window comes back (no second window, no second icon) | | |
| 3 | Right-click the notification-area icon | the menu shows 開啟 LanPilot (Open LanPilot) in bold, then 結束 LanPilot (Quit LanPilot), and nothing about connection requests | | |
| 4 | Keyboard only: press Win+B, move to the LanPilot icon with the arrow keys (open the ^ overflow with Enter if it is there), press Shift+F10 | the same menu opens; Enter on 開啟 LanPilot (Open LanPilot) shows the window | | |

## 4. Pair C with H

The pairing panel is in C's LanPilot window; the host's prompt appears on H.

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 1 | On C, look at 連到其他電腦 (Connect to other computers) | H is listed under 附近的裝置 (Nearby devices) with 附近 (Nearby) and a 配對 (Pair) button (allow up to 30 s; record `skipped: <why>` if LAN discovery is blocked on this network) | | |
| 2 | On C, choose ＋ 用位址新增（LAN 或 Tailscale） (+ Add by address (LAN or Tailscale)), type H's LAN IPv4 (`ipconfig` on H), continue | C shows 配對新的電腦 (Pair a new computer) with 16 groups of 4 characters; within 5 s H shows `<C's name>` 想要和這台電腦配對 (wants to pair with this computer), the same kind of code, and 取消 (Cancel) / 相符，配對 (Match, pair). H's prompt does not take the keyboard focus | | |
| 3 | Compare the codes group by group | all 16 groups are identical, in the same order | | |
| 4 | Choose 相符，配對 (Match, pair) on H, then on C | C lists H under 我的裝置 (My devices) as 線上 (Online) with 連線 (Connect); H's 這台電腦 (This computer) tab lists C under 信任的裝置 (Trusted devices), with 一律接受 (Always accept) off | | |

## 5. Connect, the prompt and the keyboard route

Wait more than 2 min after step 4 so that no grace applies.

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 1 | On C, choose 連線 (Connect) on H's row | a Viewer window opens on C; H shows `<C's name>` 想要控制這台電腦 (wants to control this computer), 可以使用鍵盤和滑鼠 (Can use the keyboard and mouse), an unticked 以後這台一律接受 (Always accept this device), 拒絕 (Deny) / 接受 (Accept) and 30 秒後自動拒絕 (Declines in 30 s) counting down. The window that had the focus on H keeps it | | |
| 2 | On H, keyboard only: Win+B, move to the LanPilot icon, Shift+F10 | the menu now starts with 回應連線要求 (Respond to connection request) in bold, then 開啟 LanPilot (Open LanPilot) and 結束 LanPilot (Quit LanPilot) | | |
| 3 | Press Enter | the prompt gets the keyboard focus, and the focus ring is on 拒絕 (Deny), never on 接受 (Accept) | | |
| 4 | Press Space | the prompt closes; C shows `The remote computer declined the connection.` and does not reconnect | | |
| 5 | At least 10 s later, choose 連線 (Connect) on C again and click 接受 (Accept) on H | C shows H's desktop and can use its keyboard and mouse; H shows 正在被 `<C's name>` 控制 (Being controlled by `<C's name>`) with 中斷 (Disconnect), and the menu of step 2 no longer has 回應連線要求 (Respond to connection request) | | |
| 6 | Click 中斷 (Disconnect) on H's bar | C's Viewer ends with `遠端電腦的使用者已中斷連線` (C in Chinese) or `The person at the remote computer ended the session.` and does not reconnect; the bar closes | | |

## 6. Always accept

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 1 | On H, 這台電腦 (This computer) tab: turn on 一律接受 (Always accept) for C | the switch stays on after the tab reloads the list | | |
| 2 | At least 10 s after section 5 step 6, choose 連線 (Connect) on C | no prompt on H; the session starts at once and H shows the bar | | |
| 3 | Close C's Viewer window | H's bar closes | | |

## 7. Reboot to the lock screen (H)

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 1 | Restart H. Do not sign in. LanPilotHost is a delayed automatic start: wait about 2 min after the sign-in screen appears | the sign-in screen is shown on H; record when | | |
| 2 | On C, choose 連線 (Connect) on H's row (it may show 離線 (Offline) until it is found again; connect anyway) | C shows H's sign-in screen with no prompt on H | | |
| 3 | Sign in to H's fresh account through C's Viewer | the desktop appears in C's Viewer; within 1 min LanPilot is in H's notification area **without** its window opening (the Run value starts it with `--tray`) | | |
| 4 | Close C's Viewer | H's bar closes | | |

The deeper lock-screen checks (Win+L without always-accept: refused without a
prompt) are section 13 of the
[unattended host checklist](unattended-host-checklist.md).

## 8. Uninstall

| Step | Action | Pass when | Result | Time |
| --- | --- | --- | --- | --- |
| 1 | On H: Settings → Apps → Installed apps → LanPilot → Uninstall | **one** administrator prompt (removing the host service); approve it; the uninstall ends without an error | | |
| 2 | On H, in PowerShell: `Get-Service LanPilotHost; Test-Path "$env:ProgramFiles\LanPilot\host"; Test-Path "$env:LOCALAPPDATA\Programs\LanPilot"; Test-Path "$env:USERPROFILE\Desktop\LanPilot.lnk"; Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name LanPilot -ErrorAction SilentlyContinue; Test-Path "$env:LOCALAPPDATA\LanPilot"` | no service; `False`, `False`, `False`; no Run value; the last `Test-Path` prints `True` (settings and keys are kept) | | |
| 3 | On H: `netsh advfirewall firewall show rule name=all \| Select-String "LanPilot Host"` | no LanPilot Host rule is left | | |
| 4 | On H: the Start menu, type `LanPilot`; the notification area | no LanPilot entry; no LanPilot icon | | |
| 5 | On C: Settings → Apps → Installed apps → LanPilot → Uninstall | **no** administrator prompt (C has no host service); the checks of step 2 pass on C (except the service checks, which never applied) | | |

If step 1 refuses with a message, record it exactly. A refusal that names
files LanPilot did not install, or a changed host agent, ends with "Run
LanPilot setup again (it replaces the programs and keeps your settings and
keys), then uninstall". Do that, record it, and repeat step 1.

## 9. Sign-off

| Check | Pass when | Result | Time |
| --- | --- | --- | --- |
| All sections | every row above is `pass`, or `skipped` with a reason | | |
| Tester | name and date | | |

# LanPilot app screenshots (2026-12)

Every picture here is drawn off screen by the programs themselves; nothing was
captured from a desktop. To draw them again into an existing empty folder:

```
build\ui\viewer\rwn-viewer.exe --render-screens <absolute folder>
build\ui\LanPilot-Setup.exe   --render-screens <absolute folder>
```

Both use hidden windows and the probes' fakes (sample devices, an in-process
host service in a temporary folder that is deleted afterwards). They show
nothing, start nothing, ask for no elevation and write nothing but the PNG
files: no registry value, no data root, no pipe to a real service.

Names are `<screen>_<language>_<theme>_<dpi>.png`: zh-TW in light and dark
at 96 DPI (100 %) and 192 DPI (200 %), and en at 96 DPI light. App pictures
are the window's client area (600 x 720 DIP), setup's its client area
(600 x 640 DIP); the window frame is Windows' own and is not drawn.

Two kinds of picture are drawn by the renderer rather than by the control
itself, because Windows draws nothing for them off screen:

- The address field (a standard EDIT control) is drawn as it paints: its
  parent's colours, a one-pixel frame and its text in its own font.
- The `menu-*` pictures are the popup menus. Windows draws real menus
  itself; these draw the same item lists the menus are built from (labels
  from `viewer/ui/strings.hpp`, the separator and the bold default item
  where the menu has them) in the theme's colours. Check the real menus in
  the manual pass (`doc/verification/unified-app-checklist.md`).

| Screen | What it shows |
| --- | --- |
| `app-connect-empty` | 連到其他電腦 tab with no devices yet |
| `app-connect-devices` | Paired computers (LAN online, Tailscale offline), the Mac, a nearby computer; each paired row has ⋯ and its second line says Windows · LAN, Windows · Tailscale or Mac |
| `app-connect-address-entry` | ＋ 用位址新增: the address field with a typed address |
| `app-connect-pairing-refused` | A public address refused before anything connects |
| `app-connect-pairing-compare` | Pairing a new computer by address: compare the code on both screens |
| `app-connect-pairing-waiting` | After 相符，配對: waiting for the other computer |
| `app-connect-pairing-failed` | A pairing that did not finish (nothing changed) |
| `app-connect-repair` | A Windows row's ⋯ 重新配對: the pairing panel with the last address |
| `app-connect-remove-confirm` | A Windows row's ⋯ 移除: the question, the focus on 取消 |
| `app-connect-error` | A device row after a failed connection (the Mac) |
| `app-version` | The window's ⋯ 版本: the version line under the content |
| `app-this-pc-service-missing` | 這台電腦 tab: the host service is not installed |
| `app-this-pc-service-stopped` | The host service is installed but not running |
| `app-this-pc-unreadable` | The host service answered with something the app cannot read |
| `app-this-pc-install-running` | The install waits for the administrator prompt |
| `app-this-pc-install-declined` | The administrator prompt was declined |
| `app-this-pc-install-failed` | The install failed |
| `app-this-pc-hosting-on` | Remote control allowed, with the trusted devices and their switches |
| `app-this-pc-hosting-off` | Remote control turned off |
| `app-this-pc-refused` | The host service refuses settings to a session that is not at the screen (for example a Remote Desktop session) |
| `app-this-pc-rename` | A trusted device's ⋯: rename |
| `app-this-pc-remove-confirm` | A trusted device's 移除這台裝置: the question |
| `menu-tray` | The notification-area menu: 開啟 LanPilot (default), 結束 LanPilot; 顯示控制列 joins it while the bar is hidden |
| `menu-tray-prompt` | The same while a consent prompt is open: 回應連線要求 first and default |
| `menu-app-more` | The window's ⋯: 版本, 開啟記錄 |
| `menu-row-windows` | A paired Windows row's ⋯: 重新配對, 移除 |
| `menu-row-mac` | The Mac row's ⋯: 診斷 (opens the form without connecting) |
| `consent-desktop-request` | The prompt when a trusted device asks to control this computer |
| `consent-pairing-request` | The prompt when a new device asks to pair (compare the code) |
| `controlled-bar` | The bar shown while this computer is being controlled, with 隱藏 and 中斷 |
| `setup-initial` | Setup's first screen with the optional host checkbox |
| `setup-installing` | Setup while installing |
| `setup-done` | Setup finished, the host service set up |
| `setup-host-declined` | Setup finished; the administrator prompt for the host service was declined |
| `setup-host-failed` | Setup finished; the host service install failed |
| `setup-host-unverified` | Setup finished; the host program could not be verified as unchanged, so remote control stays off |
| `setup-app-running` | Setup stopped: LanPilot is still running |
| `setup-integrity-failure` | Setup stopped: the package failed its safety check |
| `setup-damaged-failure` | Setup stopped: installed or staged files failed their check |

## Files

| File | Pixels | Bytes |
| --- | --- | --- |
| [app-connect-address-entry_en_light_96dpi.png](app-connect-address-entry_en_light_96dpi.png) | 600x720 | 9640 |
| [app-connect-address-entry_zh-TW_dark_192dpi.png](app-connect-address-entry_zh-TW_dark_192dpi.png) | 1200x1440 | 30585 |
| [app-connect-address-entry_zh-TW_dark_96dpi.png](app-connect-address-entry_zh-TW_dark_96dpi.png) | 600x720 | 11659 |
| [app-connect-address-entry_zh-TW_light_192dpi.png](app-connect-address-entry_zh-TW_light_192dpi.png) | 1200x1440 | 29960 |
| [app-connect-address-entry_zh-TW_light_96dpi.png](app-connect-address-entry_zh-TW_light_96dpi.png) | 600x720 | 11289 |
| [app-connect-devices_en_light_96dpi.png](app-connect-devices_en_light_96dpi.png) | 600x720 | 18700 |
| [app-connect-devices_zh-TW_dark_192dpi.png](app-connect-devices_zh-TW_dark_192dpi.png) | 1200x1440 | 56549 |
| [app-connect-devices_zh-TW_dark_96dpi.png](app-connect-devices_zh-TW_dark_96dpi.png) | 600x720 | 22708 |
| [app-connect-devices_zh-TW_light_192dpi.png](app-connect-devices_zh-TW_light_192dpi.png) | 1200x1440 | 54078 |
| [app-connect-devices_zh-TW_light_96dpi.png](app-connect-devices_zh-TW_light_96dpi.png) | 600x720 | 21507 |
| [app-connect-empty_en_light_96dpi.png](app-connect-empty_en_light_96dpi.png) | 600x720 | 11868 |
| [app-connect-empty_zh-TW_dark_192dpi.png](app-connect-empty_zh-TW_dark_192dpi.png) | 1200x1440 | 38751 |
| [app-connect-empty_zh-TW_dark_96dpi.png](app-connect-empty_zh-TW_dark_96dpi.png) | 600x720 | 14472 |
| [app-connect-empty_zh-TW_light_192dpi.png](app-connect-empty_zh-TW_light_192dpi.png) | 1200x1440 | 37401 |
| [app-connect-empty_zh-TW_light_96dpi.png](app-connect-empty_zh-TW_light_96dpi.png) | 600x720 | 13830 |
| [app-connect-error_en_light_96dpi.png](app-connect-error_en_light_96dpi.png) | 600x720 | 18662 |
| [app-connect-error_zh-TW_dark_192dpi.png](app-connect-error_zh-TW_dark_192dpi.png) | 1200x1440 | 56291 |
| [app-connect-error_zh-TW_dark_96dpi.png](app-connect-error_zh-TW_dark_96dpi.png) | 600x720 | 22630 |
| [app-connect-error_zh-TW_light_192dpi.png](app-connect-error_zh-TW_light_192dpi.png) | 1200x1440 | 54206 |
| [app-connect-error_zh-TW_light_96dpi.png](app-connect-error_zh-TW_light_96dpi.png) | 600x720 | 21496 |
| [app-connect-pairing-compare_en_light_96dpi.png](app-connect-pairing-compare_en_light_96dpi.png) | 600x720 | 15884 |
| [app-connect-pairing-compare_zh-TW_dark_192dpi.png](app-connect-pairing-compare_zh-TW_dark_192dpi.png) | 1200x1440 | 46997 |
| [app-connect-pairing-compare_zh-TW_dark_96dpi.png](app-connect-pairing-compare_zh-TW_dark_96dpi.png) | 600x720 | 19066 |
| [app-connect-pairing-compare_zh-TW_light_192dpi.png](app-connect-pairing-compare_zh-TW_light_192dpi.png) | 1200x1440 | 45602 |
| [app-connect-pairing-compare_zh-TW_light_96dpi.png](app-connect-pairing-compare_zh-TW_light_96dpi.png) | 600x720 | 18095 |
| [app-connect-pairing-failed_en_light_96dpi.png](app-connect-pairing-failed_en_light_96dpi.png) | 600x720 | 9003 |
| [app-connect-pairing-failed_zh-TW_dark_192dpi.png](app-connect-pairing-failed_zh-TW_dark_192dpi.png) | 1200x1440 | 28990 |
| [app-connect-pairing-failed_zh-TW_dark_96dpi.png](app-connect-pairing-failed_zh-TW_dark_96dpi.png) | 600x720 | 10376 |
| [app-connect-pairing-failed_zh-TW_light_192dpi.png](app-connect-pairing-failed_zh-TW_light_192dpi.png) | 1200x1440 | 28568 |
| [app-connect-pairing-failed_zh-TW_light_96dpi.png](app-connect-pairing-failed_zh-TW_light_96dpi.png) | 600x720 | 10270 |
| [app-connect-pairing-refused_en_light_96dpi.png](app-connect-pairing-refused_en_light_96dpi.png) | 600x720 | 10978 |
| [app-connect-pairing-refused_zh-TW_dark_192dpi.png](app-connect-pairing-refused_zh-TW_dark_192dpi.png) | 1200x1440 | 39040 |
| [app-connect-pairing-refused_zh-TW_dark_96dpi.png](app-connect-pairing-refused_zh-TW_dark_96dpi.png) | 600x720 | 14589 |
| [app-connect-pairing-refused_zh-TW_light_192dpi.png](app-connect-pairing-refused_zh-TW_light_192dpi.png) | 1200x1440 | 38145 |
| [app-connect-pairing-refused_zh-TW_light_96dpi.png](app-connect-pairing-refused_zh-TW_light_96dpi.png) | 600x720 | 14200 |
| [app-connect-pairing-waiting_en_light_96dpi.png](app-connect-pairing-waiting_en_light_96dpi.png) | 600x720 | 13388 |
| [app-connect-pairing-waiting_zh-TW_dark_192dpi.png](app-connect-pairing-waiting_zh-TW_dark_192dpi.png) | 1200x1440 | 40016 |
| [app-connect-pairing-waiting_zh-TW_dark_96dpi.png](app-connect-pairing-waiting_zh-TW_dark_96dpi.png) | 600x720 | 16097 |
| [app-connect-pairing-waiting_zh-TW_light_192dpi.png](app-connect-pairing-waiting_zh-TW_light_192dpi.png) | 1200x1440 | 38935 |
| [app-connect-pairing-waiting_zh-TW_light_96dpi.png](app-connect-pairing-waiting_zh-TW_light_96dpi.png) | 600x720 | 15330 |
| [app-connect-remove-confirm_en_light_96dpi.png](app-connect-remove-confirm_en_light_96dpi.png) | 600x720 | 11095 |
| [app-connect-remove-confirm_zh-TW_dark_192dpi.png](app-connect-remove-confirm_zh-TW_dark_192dpi.png) | 1200x1440 | 37014 |
| [app-connect-remove-confirm_zh-TW_dark_96dpi.png](app-connect-remove-confirm_zh-TW_dark_96dpi.png) | 600x720 | 13591 |
| [app-connect-remove-confirm_zh-TW_light_192dpi.png](app-connect-remove-confirm_zh-TW_light_192dpi.png) | 1200x1440 | 36456 |
| [app-connect-remove-confirm_zh-TW_light_96dpi.png](app-connect-remove-confirm_zh-TW_light_96dpi.png) | 600x720 | 13202 |
| [app-connect-repair_en_light_96dpi.png](app-connect-repair_en_light_96dpi.png) | 600x720 | 12632 |
| [app-connect-repair_zh-TW_dark_192dpi.png](app-connect-repair_zh-TW_dark_192dpi.png) | 1200x1440 | 42222 |
| [app-connect-repair_zh-TW_dark_96dpi.png](app-connect-repair_zh-TW_dark_96dpi.png) | 600x720 | 15875 |
| [app-connect-repair_zh-TW_light_192dpi.png](app-connect-repair_zh-TW_light_192dpi.png) | 1200x1440 | 41162 |
| [app-connect-repair_zh-TW_light_96dpi.png](app-connect-repair_zh-TW_light_96dpi.png) | 600x720 | 15353 |
| [app-this-pc-hosting-off_en_light_96dpi.png](app-this-pc-hosting-off_en_light_96dpi.png) | 600x720 | 24113 |
| [app-this-pc-hosting-off_zh-TW_dark_192dpi.png](app-this-pc-hosting-off_zh-TW_dark_192dpi.png) | 1200x1440 | 72014 |
| [app-this-pc-hosting-off_zh-TW_dark_96dpi.png](app-this-pc-hosting-off_zh-TW_dark_96dpi.png) | 600x720 | 27635 |
| [app-this-pc-hosting-off_zh-TW_light_192dpi.png](app-this-pc-hosting-off_zh-TW_light_192dpi.png) | 1200x1440 | 69695 |
| [app-this-pc-hosting-off_zh-TW_light_96dpi.png](app-this-pc-hosting-off_zh-TW_light_96dpi.png) | 600x720 | 26505 |
| [app-this-pc-hosting-on_en_light_96dpi.png](app-this-pc-hosting-on_en_light_96dpi.png) | 600x720 | 24539 |
| [app-this-pc-hosting-on_zh-TW_dark_192dpi.png](app-this-pc-hosting-on_zh-TW_dark_192dpi.png) | 1200x1440 | 74211 |
| [app-this-pc-hosting-on_zh-TW_dark_96dpi.png](app-this-pc-hosting-on_zh-TW_dark_96dpi.png) | 600x720 | 28666 |
| [app-this-pc-hosting-on_zh-TW_light_192dpi.png](app-this-pc-hosting-on_zh-TW_light_192dpi.png) | 1200x1440 | 71930 |
| [app-this-pc-hosting-on_zh-TW_light_96dpi.png](app-this-pc-hosting-on_zh-TW_light_96dpi.png) | 600x720 | 27335 |
| [app-this-pc-install-declined_en_light_96dpi.png](app-this-pc-install-declined_en_light_96dpi.png) | 600x720 | 21353 |
| [app-this-pc-install-declined_zh-TW_dark_192dpi.png](app-this-pc-install-declined_zh-TW_dark_192dpi.png) | 1200x1440 | 79056 |
| [app-this-pc-install-declined_zh-TW_dark_96dpi.png](app-this-pc-install-declined_zh-TW_dark_96dpi.png) | 600x720 | 28370 |
| [app-this-pc-install-declined_zh-TW_light_192dpi.png](app-this-pc-install-declined_zh-TW_light_192dpi.png) | 1200x1440 | 76470 |
| [app-this-pc-install-declined_zh-TW_light_96dpi.png](app-this-pc-install-declined_zh-TW_light_96dpi.png) | 600x720 | 27660 |
| [app-this-pc-install-failed_en_light_96dpi.png](app-this-pc-install-failed_en_light_96dpi.png) | 600x720 | 21156 |
| [app-this-pc-install-failed_zh-TW_dark_192dpi.png](app-this-pc-install-failed_zh-TW_dark_192dpi.png) | 1200x1440 | 78740 |
| [app-this-pc-install-failed_zh-TW_dark_96dpi.png](app-this-pc-install-failed_zh-TW_dark_96dpi.png) | 600x720 | 28869 |
| [app-this-pc-install-failed_zh-TW_light_192dpi.png](app-this-pc-install-failed_zh-TW_light_192dpi.png) | 1200x1440 | 76303 |
| [app-this-pc-install-failed_zh-TW_light_96dpi.png](app-this-pc-install-failed_zh-TW_light_96dpi.png) | 600x720 | 27989 |
| [app-this-pc-install-running_en_light_96dpi.png](app-this-pc-install-running_en_light_96dpi.png) | 600x720 | 21023 |
| [app-this-pc-install-running_zh-TW_dark_192dpi.png](app-this-pc-install-running_zh-TW_dark_192dpi.png) | 1200x1440 | 77634 |
| [app-this-pc-install-running_zh-TW_dark_96dpi.png](app-this-pc-install-running_zh-TW_dark_96dpi.png) | 600x720 | 28495 |
| [app-this-pc-install-running_zh-TW_light_192dpi.png](app-this-pc-install-running_zh-TW_light_192dpi.png) | 1200x1440 | 75087 |
| [app-this-pc-install-running_zh-TW_light_96dpi.png](app-this-pc-install-running_zh-TW_light_96dpi.png) | 600x720 | 27471 |
| [app-this-pc-refused_en_light_96dpi.png](app-this-pc-refused_en_light_96dpi.png) | 600x720 | 15722 |
| [app-this-pc-refused_zh-TW_dark_192dpi.png](app-this-pc-refused_zh-TW_dark_192dpi.png) | 1200x1440 | 52248 |
| [app-this-pc-refused_zh-TW_dark_96dpi.png](app-this-pc-refused_zh-TW_dark_96dpi.png) | 600x720 | 19829 |
| [app-this-pc-refused_zh-TW_light_192dpi.png](app-this-pc-refused_zh-TW_light_192dpi.png) | 1200x1440 | 50216 |
| [app-this-pc-refused_zh-TW_light_96dpi.png](app-this-pc-refused_zh-TW_light_96dpi.png) | 600x720 | 19265 |
| [app-this-pc-remove-confirm_en_light_96dpi.png](app-this-pc-remove-confirm_en_light_96dpi.png) | 600x720 | 8940 |
| [app-this-pc-remove-confirm_zh-TW_dark_192dpi.png](app-this-pc-remove-confirm_zh-TW_dark_192dpi.png) | 1200x1440 | 27781 |
| [app-this-pc-remove-confirm_zh-TW_dark_96dpi.png](app-this-pc-remove-confirm_zh-TW_dark_96dpi.png) | 600x720 | 10047 |
| [app-this-pc-remove-confirm_zh-TW_light_192dpi.png](app-this-pc-remove-confirm_zh-TW_light_192dpi.png) | 1200x1440 | 27532 |
| [app-this-pc-remove-confirm_zh-TW_light_96dpi.png](app-this-pc-remove-confirm_zh-TW_light_96dpi.png) | 600x720 | 9823 |
| [app-this-pc-rename_en_light_96dpi.png](app-this-pc-rename_en_light_96dpi.png) | 600x720 | 9106 |
| [app-this-pc-rename_zh-TW_dark_192dpi.png](app-this-pc-rename_zh-TW_dark_192dpi.png) | 1200x1440 | 28263 |
| [app-this-pc-rename_zh-TW_dark_96dpi.png](app-this-pc-rename_zh-TW_dark_96dpi.png) | 600x720 | 10193 |
| [app-this-pc-rename_zh-TW_light_192dpi.png](app-this-pc-rename_zh-TW_light_192dpi.png) | 1200x1440 | 27654 |
| [app-this-pc-rename_zh-TW_light_96dpi.png](app-this-pc-rename_zh-TW_light_96dpi.png) | 600x720 | 10026 |
| [app-this-pc-service-missing_en_light_96dpi.png](app-this-pc-service-missing_en_light_96dpi.png) | 600x720 | 19279 |
| [app-this-pc-service-missing_zh-TW_dark_192dpi.png](app-this-pc-service-missing_zh-TW_dark_192dpi.png) | 1200x1440 | 67976 |
| [app-this-pc-service-missing_zh-TW_dark_96dpi.png](app-this-pc-service-missing_zh-TW_dark_96dpi.png) | 600x720 | 25050 |
| [app-this-pc-service-missing_zh-TW_light_192dpi.png](app-this-pc-service-missing_zh-TW_light_192dpi.png) | 1200x1440 | 65790 |
| [app-this-pc-service-missing_zh-TW_light_96dpi.png](app-this-pc-service-missing_zh-TW_light_96dpi.png) | 600x720 | 24194 |
| [app-this-pc-service-stopped_en_light_96dpi.png](app-this-pc-service-stopped_en_light_96dpi.png) | 600x720 | 19664 |
| [app-this-pc-service-stopped_zh-TW_dark_192dpi.png](app-this-pc-service-stopped_zh-TW_dark_192dpi.png) | 1200x1440 | 70206 |
| [app-this-pc-service-stopped_zh-TW_dark_96dpi.png](app-this-pc-service-stopped_zh-TW_dark_96dpi.png) | 600x720 | 26356 |
| [app-this-pc-service-stopped_zh-TW_light_192dpi.png](app-this-pc-service-stopped_zh-TW_light_192dpi.png) | 1200x1440 | 67896 |
| [app-this-pc-service-stopped_zh-TW_light_96dpi.png](app-this-pc-service-stopped_zh-TW_light_96dpi.png) | 600x720 | 25003 |
| [app-this-pc-unreadable_en_light_96dpi.png](app-this-pc-unreadable_en_light_96dpi.png) | 600x720 | 17350 |
| [app-this-pc-unreadable_zh-TW_dark_192dpi.png](app-this-pc-unreadable_zh-TW_dark_192dpi.png) | 1200x1440 | 56182 |
| [app-this-pc-unreadable_zh-TW_dark_96dpi.png](app-this-pc-unreadable_zh-TW_dark_96dpi.png) | 600x720 | 20939 |
| [app-this-pc-unreadable_zh-TW_light_192dpi.png](app-this-pc-unreadable_zh-TW_light_192dpi.png) | 1200x1440 | 54488 |
| [app-this-pc-unreadable_zh-TW_light_96dpi.png](app-this-pc-unreadable_zh-TW_light_96dpi.png) | 600x720 | 20853 |
| [app-version_en_light_96dpi.png](app-version_en_light_96dpi.png) | 600x720 | 19687 |
| [app-version_zh-TW_dark_192dpi.png](app-version_zh-TW_dark_192dpi.png) | 1200x1440 | 59569 |
| [app-version_zh-TW_dark_96dpi.png](app-version_zh-TW_dark_96dpi.png) | 600x720 | 23865 |
| [app-version_zh-TW_light_192dpi.png](app-version_zh-TW_light_192dpi.png) | 1200x1440 | 56816 |
| [app-version_zh-TW_light_96dpi.png](app-version_zh-TW_light_96dpi.png) | 600x720 | 22707 |
| [consent-desktop-request_en_light_96dpi.png](consent-desktop-request_en_light_96dpi.png) | 432x160 | 6401 |
| [consent-desktop-request_zh-TW_dark_192dpi.png](consent-desktop-request_zh-TW_dark_192dpi.png) | 864x320 | 20049 |
| [consent-desktop-request_zh-TW_dark_96dpi.png](consent-desktop-request_zh-TW_dark_96dpi.png) | 432x160 | 9098 |
| [consent-desktop-request_zh-TW_light_192dpi.png](consent-desktop-request_zh-TW_light_192dpi.png) | 864x320 | 20740 |
| [consent-desktop-request_zh-TW_light_96dpi.png](consent-desktop-request_zh-TW_light_96dpi.png) | 432x160 | 8749 |
| [consent-pairing-request_en_light_96dpi.png](consent-pairing-request_en_light_96dpi.png) | 432x208 | 9848 |
| [consent-pairing-request_zh-TW_dark_192dpi.png](consent-pairing-request_zh-TW_dark_192dpi.png) | 864x416 | 32394 |
| [consent-pairing-request_zh-TW_dark_96dpi.png](consent-pairing-request_zh-TW_dark_96dpi.png) | 432x208 | 14334 |
| [consent-pairing-request_zh-TW_light_192dpi.png](consent-pairing-request_zh-TW_light_192dpi.png) | 864x416 | 32748 |
| [consent-pairing-request_zh-TW_light_96dpi.png](consent-pairing-request_zh-TW_light_96dpi.png) | 432x208 | 14331 |
| [controlled-bar_en_light_96dpi.png](controlled-bar_en_light_96dpi.png) | 552x56 | 3609 |
| [controlled-bar_zh-TW_dark_192dpi.png](controlled-bar_zh-TW_dark_192dpi.png) | 1104x112 | 9734 |
| [controlled-bar_zh-TW_dark_96dpi.png](controlled-bar_zh-TW_dark_96dpi.png) | 552x56 | 3638 |
| [controlled-bar_zh-TW_light_192dpi.png](controlled-bar_zh-TW_light_192dpi.png) | 1104x112 | 9713 |
| [controlled-bar_zh-TW_light_96dpi.png](controlled-bar_zh-TW_light_96dpi.png) | 552x56 | 3611 |
| [menu-app-more_en_light_96dpi.png](menu-app-more_en_light_96dpi.png) | 184x96 | 1408 |
| [menu-app-more_zh-TW_dark_192dpi.png](menu-app-more_zh-TW_dark_192dpi.png) | 368x192 | 4424 |
| [menu-app-more_zh-TW_dark_96dpi.png](menu-app-more_zh-TW_dark_96dpi.png) | 184x96 | 1763 |
| [menu-app-more_zh-TW_light_192dpi.png](menu-app-more_zh-TW_light_192dpi.png) | 368x192 | 4112 |
| [menu-app-more_zh-TW_light_96dpi.png](menu-app-more_zh-TW_light_96dpi.png) | 184x96 | 1662 |
| [menu-row-mac_en_light_96dpi.png](menu-row-mac_en_light_96dpi.png) | 184x64 | 1016 |
| [menu-row-mac_zh-TW_dark_192dpi.png](menu-row-mac_zh-TW_dark_192dpi.png) | 368x128 | 2418 |
| [menu-row-mac_zh-TW_dark_96dpi.png](menu-row-mac_zh-TW_dark_96dpi.png) | 184x64 | 975 |
| [menu-row-mac_zh-TW_light_192dpi.png](menu-row-mac_zh-TW_light_192dpi.png) | 368x128 | 2304 |
| [menu-row-mac_zh-TW_light_96dpi.png](menu-row-mac_zh-TW_light_96dpi.png) | 184x64 | 933 |
| [menu-row-windows_en_light_96dpi.png](menu-row-windows_en_light_96dpi.png) | 184x96 | 1341 |
| [menu-row-windows_zh-TW_dark_192dpi.png](menu-row-windows_zh-TW_dark_192dpi.png) | 368x192 | 4661 |
| [menu-row-windows_zh-TW_dark_96dpi.png](menu-row-windows_zh-TW_dark_96dpi.png) | 184x96 | 1763 |
| [menu-row-windows_zh-TW_light_192dpi.png](menu-row-windows_zh-TW_light_192dpi.png) | 368x192 | 4461 |
| [menu-row-windows_zh-TW_light_96dpi.png](menu-row-windows_zh-TW_light_96dpi.png) | 184x96 | 1680 |
| [menu-tray-prompt_en_light_96dpi.png](menu-tray-prompt_en_light_96dpi.png) | 295x137 | 2882 |
| [menu-tray-prompt_zh-TW_dark_192dpi.png](menu-tray-prompt_zh-TW_dark_192dpi.png) | 368x274 | 8792 |
| [menu-tray-prompt_zh-TW_dark_96dpi.png](menu-tray-prompt_zh-TW_dark_96dpi.png) | 184x137 | 2917 |
| [menu-tray-prompt_zh-TW_light_192dpi.png](menu-tray-prompt_zh-TW_light_192dpi.png) | 368x274 | 8256 |
| [menu-tray-prompt_zh-TW_light_96dpi.png](menu-tray-prompt_zh-TW_light_96dpi.png) | 184x137 | 2825 |
| [menu-tray_en_light_96dpi.png](menu-tray_en_light_96dpi.png) | 184x105 | 1720 |
| [menu-tray_zh-TW_dark_192dpi.png](menu-tray_zh-TW_dark_192dpi.png) | 368x210 | 5534 |
| [menu-tray_zh-TW_dark_96dpi.png](menu-tray_zh-TW_dark_96dpi.png) | 184x105 | 2156 |
| [menu-tray_zh-TW_light_192dpi.png](menu-tray_zh-TW_light_192dpi.png) | 368x210 | 5212 |
| [menu-tray_zh-TW_light_96dpi.png](menu-tray_zh-TW_light_96dpi.png) | 184x105 | 2028 |
| [setup-app-running_en_light_96dpi.png](setup-app-running_en_light_96dpi.png) | 600x640 | 22099 |
| [setup-app-running_zh-TW_dark_192dpi.png](setup-app-running_zh-TW_dark_192dpi.png) | 1200x1280 | 79793 |
| [setup-app-running_zh-TW_dark_96dpi.png](setup-app-running_zh-TW_dark_96dpi.png) | 600x640 | 36486 |
| [setup-app-running_zh-TW_light_192dpi.png](setup-app-running_zh-TW_light_192dpi.png) | 1200x1280 | 78678 |
| [setup-app-running_zh-TW_light_96dpi.png](setup-app-running_zh-TW_light_96dpi.png) | 600x640 | 36017 |
| [setup-damaged-failure_en_light_96dpi.png](setup-damaged-failure_en_light_96dpi.png) | 600x640 | 24944 |
| [setup-damaged-failure_zh-TW_dark_192dpi.png](setup-damaged-failure_zh-TW_dark_192dpi.png) | 1200x1280 | 94403 |
| [setup-damaged-failure_zh-TW_dark_96dpi.png](setup-damaged-failure_zh-TW_dark_96dpi.png) | 600x640 | 43291 |
| [setup-damaged-failure_zh-TW_light_192dpi.png](setup-damaged-failure_zh-TW_light_192dpi.png) | 1200x1280 | 93999 |
| [setup-damaged-failure_zh-TW_light_96dpi.png](setup-damaged-failure_zh-TW_light_96dpi.png) | 600x640 | 43188 |
| [setup-done_en_light_96dpi.png](setup-done_en_light_96dpi.png) | 600x640 | 23706 |
| [setup-done_zh-TW_dark_192dpi.png](setup-done_zh-TW_dark_192dpi.png) | 1200x1280 | 84764 |
| [setup-done_zh-TW_dark_96dpi.png](setup-done_zh-TW_dark_96dpi.png) | 600x640 | 37887 |
| [setup-done_zh-TW_light_192dpi.png](setup-done_zh-TW_light_192dpi.png) | 1200x1280 | 83728 |
| [setup-done_zh-TW_light_96dpi.png](setup-done_zh-TW_light_96dpi.png) | 600x640 | 37993 |
| [setup-host-declined_en_light_96dpi.png](setup-host-declined_en_light_96dpi.png) | 600x640 | 24514 |
| [setup-host-declined_zh-TW_dark_192dpi.png](setup-host-declined_zh-TW_dark_192dpi.png) | 1200x1280 | 89414 |
| [setup-host-declined_zh-TW_dark_96dpi.png](setup-host-declined_zh-TW_dark_96dpi.png) | 600x640 | 40197 |
| [setup-host-declined_zh-TW_light_192dpi.png](setup-host-declined_zh-TW_light_192dpi.png) | 1200x1280 | 88391 |
| [setup-host-declined_zh-TW_light_96dpi.png](setup-host-declined_zh-TW_light_96dpi.png) | 600x640 | 40209 |
| [setup-host-failed_en_light_96dpi.png](setup-host-failed_en_light_96dpi.png) | 600x640 | 24047 |
| [setup-host-failed_zh-TW_dark_192dpi.png](setup-host-failed_zh-TW_dark_192dpi.png) | 1200x1280 | 86603 |
| [setup-host-failed_zh-TW_dark_96dpi.png](setup-host-failed_zh-TW_dark_96dpi.png) | 600x640 | 38991 |
| [setup-host-failed_zh-TW_light_192dpi.png](setup-host-failed_zh-TW_light_192dpi.png) | 1200x1280 | 85462 |
| [setup-host-failed_zh-TW_light_96dpi.png](setup-host-failed_zh-TW_light_96dpi.png) | 600x640 | 38884 |
| [setup-host-unverified_en_light_96dpi.png](setup-host-unverified_en_light_96dpi.png) | 600x640 | 24274 |
| [setup-host-unverified_zh-TW_dark_192dpi.png](setup-host-unverified_zh-TW_dark_192dpi.png) | 1200x1280 | 89209 |
| [setup-host-unverified_zh-TW_dark_96dpi.png](setup-host-unverified_zh-TW_dark_96dpi.png) | 600x640 | 40076 |
| [setup-host-unverified_zh-TW_light_192dpi.png](setup-host-unverified_zh-TW_light_192dpi.png) | 1200x1280 | 87999 |
| [setup-host-unverified_zh-TW_light_96dpi.png](setup-host-unverified_zh-TW_light_96dpi.png) | 600x640 | 40004 |
| [setup-initial_en_light_96dpi.png](setup-initial_en_light_96dpi.png) | 600x640 | 21539 |
| [setup-initial_zh-TW_dark_192dpi.png](setup-initial_zh-TW_dark_192dpi.png) | 1200x1280 | 77874 |
| [setup-initial_zh-TW_dark_96dpi.png](setup-initial_zh-TW_dark_96dpi.png) | 600x640 | 35585 |
| [setup-initial_zh-TW_light_192dpi.png](setup-initial_zh-TW_light_192dpi.png) | 1200x1280 | 77432 |
| [setup-initial_zh-TW_light_96dpi.png](setup-initial_zh-TW_light_96dpi.png) | 600x640 | 34920 |
| [setup-installing_en_light_96dpi.png](setup-installing_en_light_96dpi.png) | 600x640 | 22313 |
| [setup-installing_zh-TW_dark_192dpi.png](setup-installing_zh-TW_dark_192dpi.png) | 1200x1280 | 79231 |
| [setup-installing_zh-TW_dark_96dpi.png](setup-installing_zh-TW_dark_96dpi.png) | 600x640 | 35328 |
| [setup-installing_zh-TW_light_192dpi.png](setup-installing_zh-TW_light_192dpi.png) | 1200x1280 | 77811 |
| [setup-installing_zh-TW_light_96dpi.png](setup-installing_zh-TW_light_96dpi.png) | 600x640 | 35256 |
| [setup-integrity-failure_en_light_96dpi.png](setup-integrity-failure_en_light_96dpi.png) | 600x640 | 23729 |
| [setup-integrity-failure_zh-TW_dark_192dpi.png](setup-integrity-failure_zh-TW_dark_192dpi.png) | 1200x1280 | 88546 |
| [setup-integrity-failure_zh-TW_dark_96dpi.png](setup-integrity-failure_zh-TW_dark_96dpi.png) | 600x640 | 39589 |
| [setup-integrity-failure_zh-TW_light_192dpi.png](setup-integrity-failure_zh-TW_light_192dpi.png) | 1200x1280 | 88211 |
| [setup-integrity-failure_zh-TW_light_96dpi.png](setup-integrity-failure_zh-TW_light_96dpi.png) | 600x640 | 39679 |

195 files, 6190536 bytes in all.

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

| Screen | What it shows |
| --- | --- |
| `app-connect-empty` | 連到其他電腦 tab with no devices yet |
| `app-connect-devices` | Paired computers (LAN online, Tailscale offline), the Mac, a nearby computer |
| `app-connect-pairing-compare` | Pairing a new computer by address: compare the code on both screens |
| `app-connect-error` | A device row after a failed connection (the Mac, with its details button) |
| `app-this-pc-service-missing` | 這台電腦 tab: the host service is not installed |
| `app-this-pc-hosting-on` | Remote control allowed, with the trusted devices and their switches |
| `app-this-pc-hosting-off` | Remote control turned off |
| `app-this-pc-refused` | The host service refuses settings to a session that is not at the screen (for example a Remote Desktop session) |
| `consent-desktop-request` | The prompt when a trusted device asks to control this computer |
| `consent-pairing-request` | The prompt when a new device asks to pair (compare the code) |
| `controlled-bar` | The bar shown while this computer is being controlled |
| `setup-initial` | Setup's first screen with the optional host checkbox |
| `setup-installing` | Setup while installing |
| `setup-done` | Setup finished, the host service set up |
| `setup-integrity-failure` | Setup stopped: the package failed its safety check |

## Files

| File | Pixels | Bytes |
| --- | --- | --- |
| [app-connect-devices_en_light_96dpi.png](app-connect-devices_en_light_96dpi.png) | 600x720 | 18187 |
| [app-connect-devices_zh-TW_dark_192dpi.png](app-connect-devices_zh-TW_dark_192dpi.png) | 1200x1440 | 53345 |
| [app-connect-devices_zh-TW_dark_96dpi.png](app-connect-devices_zh-TW_dark_96dpi.png) | 600x720 | 21460 |
| [app-connect-devices_zh-TW_light_192dpi.png](app-connect-devices_zh-TW_light_192dpi.png) | 1200x1440 | 51606 |
| [app-connect-devices_zh-TW_light_96dpi.png](app-connect-devices_zh-TW_light_96dpi.png) | 600x720 | 20639 |
| [app-connect-empty_en_light_96dpi.png](app-connect-empty_en_light_96dpi.png) | 600x720 | 12012 |
| [app-connect-empty_zh-TW_dark_192dpi.png](app-connect-empty_zh-TW_dark_192dpi.png) | 1200x1440 | 38499 |
| [app-connect-empty_zh-TW_dark_96dpi.png](app-connect-empty_zh-TW_dark_96dpi.png) | 600x720 | 14285 |
| [app-connect-empty_zh-TW_light_192dpi.png](app-connect-empty_zh-TW_light_192dpi.png) | 1200x1440 | 37171 |
| [app-connect-empty_zh-TW_light_96dpi.png](app-connect-empty_zh-TW_light_96dpi.png) | 600x720 | 13956 |
| [app-connect-error_en_light_96dpi.png](app-connect-error_en_light_96dpi.png) | 600x720 | 18135 |
| [app-connect-error_zh-TW_dark_192dpi.png](app-connect-error_zh-TW_dark_192dpi.png) | 1200x1440 | 53857 |
| [app-connect-error_zh-TW_dark_96dpi.png](app-connect-error_zh-TW_dark_96dpi.png) | 600x720 | 21639 |
| [app-connect-error_zh-TW_light_192dpi.png](app-connect-error_zh-TW_light_192dpi.png) | 1200x1440 | 52064 |
| [app-connect-error_zh-TW_light_96dpi.png](app-connect-error_zh-TW_light_96dpi.png) | 600x720 | 20789 |
| [app-connect-pairing-compare_en_light_96dpi.png](app-connect-pairing-compare_en_light_96dpi.png) | 600x720 | 16046 |
| [app-connect-pairing-compare_zh-TW_dark_192dpi.png](app-connect-pairing-compare_zh-TW_dark_192dpi.png) | 1200x1440 | 47101 |
| [app-connect-pairing-compare_zh-TW_dark_96dpi.png](app-connect-pairing-compare_zh-TW_dark_96dpi.png) | 600x720 | 19078 |
| [app-connect-pairing-compare_zh-TW_light_192dpi.png](app-connect-pairing-compare_zh-TW_light_192dpi.png) | 1200x1440 | 45460 |
| [app-connect-pairing-compare_zh-TW_light_96dpi.png](app-connect-pairing-compare_zh-TW_light_96dpi.png) | 600x720 | 18202 |
| [app-this-pc-hosting-off_en_light_96dpi.png](app-this-pc-hosting-off_en_light_96dpi.png) | 600x720 | 23143 |
| [app-this-pc-hosting-off_zh-TW_dark_192dpi.png](app-this-pc-hosting-off_zh-TW_dark_192dpi.png) | 1200x1440 | 68953 |
| [app-this-pc-hosting-off_zh-TW_dark_96dpi.png](app-this-pc-hosting-off_zh-TW_dark_96dpi.png) | 600x720 | 26363 |
| [app-this-pc-hosting-off_zh-TW_light_192dpi.png](app-this-pc-hosting-off_zh-TW_light_192dpi.png) | 1200x1440 | 66646 |
| [app-this-pc-hosting-off_zh-TW_light_96dpi.png](app-this-pc-hosting-off_zh-TW_light_96dpi.png) | 600x720 | 25449 |
| [app-this-pc-hosting-on_en_light_96dpi.png](app-this-pc-hosting-on_en_light_96dpi.png) | 600x720 | 23571 |
| [app-this-pc-hosting-on_zh-TW_dark_192dpi.png](app-this-pc-hosting-on_zh-TW_dark_192dpi.png) | 1200x1440 | 68660 |
| [app-this-pc-hosting-on_zh-TW_dark_96dpi.png](app-this-pc-hosting-on_zh-TW_dark_96dpi.png) | 600x720 | 26440 |
| [app-this-pc-hosting-on_zh-TW_light_192dpi.png](app-this-pc-hosting-on_zh-TW_light_192dpi.png) | 1200x1440 | 66458 |
| [app-this-pc-hosting-on_zh-TW_light_96dpi.png](app-this-pc-hosting-on_zh-TW_light_96dpi.png) | 600x720 | 25452 |
| [app-this-pc-refused_en_light_96dpi.png](app-this-pc-refused_en_light_96dpi.png) | 600x720 | 15907 |
| [app-this-pc-refused_zh-TW_dark_192dpi.png](app-this-pc-refused_zh-TW_dark_192dpi.png) | 1200x1440 | 52057 |
| [app-this-pc-refused_zh-TW_dark_96dpi.png](app-this-pc-refused_zh-TW_dark_96dpi.png) | 600x720 | 19905 |
| [app-this-pc-refused_zh-TW_light_192dpi.png](app-this-pc-refused_zh-TW_light_192dpi.png) | 1200x1440 | 50113 |
| [app-this-pc-refused_zh-TW_light_96dpi.png](app-this-pc-refused_zh-TW_light_96dpi.png) | 600x720 | 19455 |
| [app-this-pc-service-missing_en_light_96dpi.png](app-this-pc-service-missing_en_light_96dpi.png) | 600x720 | 19598 |
| [app-this-pc-service-missing_zh-TW_dark_192dpi.png](app-this-pc-service-missing_zh-TW_dark_192dpi.png) | 1200x1440 | 67795 |
| [app-this-pc-service-missing_zh-TW_dark_96dpi.png](app-this-pc-service-missing_zh-TW_dark_96dpi.png) | 600x720 | 25257 |
| [app-this-pc-service-missing_zh-TW_light_192dpi.png](app-this-pc-service-missing_zh-TW_light_192dpi.png) | 1200x1440 | 65710 |
| [app-this-pc-service-missing_zh-TW_light_96dpi.png](app-this-pc-service-missing_zh-TW_light_96dpi.png) | 600x720 | 24677 |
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
| [controlled-bar_en_light_96dpi.png](controlled-bar_en_light_96dpi.png) | 480x56 | 3195 |
| [controlled-bar_zh-TW_dark_192dpi.png](controlled-bar_zh-TW_dark_192dpi.png) | 960x112 | 7497 |
| [controlled-bar_zh-TW_dark_96dpi.png](controlled-bar_zh-TW_dark_96dpi.png) | 480x56 | 2907 |
| [controlled-bar_zh-TW_light_192dpi.png](controlled-bar_zh-TW_light_192dpi.png) | 960x112 | 7546 |
| [controlled-bar_zh-TW_light_96dpi.png](controlled-bar_zh-TW_light_96dpi.png) | 480x56 | 2906 |
| [setup-done_en_light_96dpi.png](setup-done_en_light_96dpi.png) | 600x640 | 23729 |
| [setup-done_zh-TW_dark_192dpi.png](setup-done_zh-TW_dark_192dpi.png) | 1200x1280 | 84764 |
| [setup-done_zh-TW_dark_96dpi.png](setup-done_zh-TW_dark_96dpi.png) | 600x640 | 38021 |
| [setup-done_zh-TW_light_192dpi.png](setup-done_zh-TW_light_192dpi.png) | 1200x1280 | 83728 |
| [setup-done_zh-TW_light_96dpi.png](setup-done_zh-TW_light_96dpi.png) | 600x640 | 38017 |
| [setup-initial_en_light_96dpi.png](setup-initial_en_light_96dpi.png) | 600x640 | 21563 |
| [setup-initial_zh-TW_dark_192dpi.png](setup-initial_zh-TW_dark_192dpi.png) | 1200x1280 | 77874 |
| [setup-initial_zh-TW_dark_96dpi.png](setup-initial_zh-TW_dark_96dpi.png) | 600x640 | 35613 |
| [setup-initial_zh-TW_light_192dpi.png](setup-initial_zh-TW_light_192dpi.png) | 1200x1280 | 77432 |
| [setup-initial_zh-TW_light_96dpi.png](setup-initial_zh-TW_light_96dpi.png) | 600x640 | 34946 |
| [setup-installing_en_light_96dpi.png](setup-installing_en_light_96dpi.png) | 600x640 | 22347 |
| [setup-installing_zh-TW_dark_192dpi.png](setup-installing_zh-TW_dark_192dpi.png) | 1200x1280 | 79237 |
| [setup-installing_zh-TW_dark_96dpi.png](setup-installing_zh-TW_dark_96dpi.png) | 600x640 | 35464 |
| [setup-installing_zh-TW_light_192dpi.png](setup-installing_zh-TW_light_192dpi.png) | 1200x1280 | 77821 |
| [setup-installing_zh-TW_light_96dpi.png](setup-installing_zh-TW_light_96dpi.png) | 600x640 | 35279 |
| [setup-integrity-failure_en_light_96dpi.png](setup-integrity-failure_en_light_96dpi.png) | 600x640 | 23752 |
| [setup-integrity-failure_zh-TW_dark_192dpi.png](setup-integrity-failure_zh-TW_dark_192dpi.png) | 1200x1280 | 88546 |
| [setup-integrity-failure_zh-TW_dark_96dpi.png](setup-integrity-failure_zh-TW_dark_96dpi.png) | 600x640 | 39617 |
| [setup-integrity-failure_zh-TW_light_192dpi.png](setup-integrity-failure_zh-TW_light_192dpi.png) | 1200x1280 | 88211 |
| [setup-integrity-failure_zh-TW_light_96dpi.png](setup-integrity-failure_zh-TW_light_96dpi.png) | 600x640 | 39706 |

75 files, 2613550 bytes in all.

# Unified LanPilot App (Plan 2 of 2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

> **Execution (user's choice):**
> - Each task is done by a fresh implementer subagent and then checked by a fresh reviewer subagent before the next task starts.
> - The implementer receives the task's **Review criteria** and the **Review gate** below *before* writing any code.
> - The reviewer checks exactly those items, plus correctness against the spec. It reports pass or fail per item, with file:line evidence.
> - A failed item goes back to the same implementer.

**Goal:**
- One native `LanPilot` window replaces three things:
  - the PowerShell "Connect to Mac" form,
  - the Windows LAN panel,
  - the separate pairing window.
- It holds "Connect to other computers" and "This computer", lives in the tray, and starts at sign-in.
- The setup program, consent prompt and "being controlled" bar share one visual style.

**Architecture:**
- **UI kit:** a small owner-drawn Win32 kit (`viewer/ui/`) on top of the existing viewer executable. It is shared by the app window, the tray prompt and `setup.cpp`.
- **Launcher:** `LanPilot.exe` (`viewer/product_launcher.cpp`) starts `runtime\rwn-viewer.exe --app` directly. The old PowerShell bootstrap is kept only for `--maintenance` and `--check-startup`.
- **Windows hosts:** the app reads and writes host state only through Plan 1's interfaces:
  - the `LanPilot.Host` management pipe,
  - `--list-hosts` (`HostDirectory`),
  - `DnsSdDiscovery`.
- **Mac:** Mac connections still go through the existing PowerShell TLS path, started hidden with `-Connection tls`, so Mac trust maintenance is unchanged.

**Tech Stack:** C++23 Win32 (GDI+/Direct2D not required; GDI with DPI scaling as in `setup.cpp`), the same CMake/Ninja/MSYS2 toolchain, and the existing viewer probes (`--check-windows-lan-layout` pattern) for layout tests.

**Spec:** `docs/superpowers/specs/2026-12-19-unified-app-and-unattended-host-design.md` (§5.7 UI, §5.2 install). **Depends on:** Plan 1 merged (`docs/superpowers/plans/2026-12-19-unattended-windows-host.md`).

## Global Constraints

- **One entry point:** the Start menu and the desktop shortcut open `LanPilot.exe`. No other UI is reachable from the Start menu.
- **Visual:**
  - Font: Segoe UI Variable, falling back to Segoe UI.
  - Spacing grid: 8 px, scaled by the monitor DPI (`GetDpiForWindow`).
  - Corner radius: 8 px.
  - Theme: light or dark from `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize\AppsUseLightTheme`.
  - Accent color: single, `#2563EB` (light) / `#60A5FA` (dark).
  - Status colors: online `#16A34A`, offline `#9CA3AF`, error `#DC2626`.
  - Minimum window size: 560×640 DIP.
- **Language:** every user-visible string lives in `viewer/ui/strings.hpp`, in zh-TW and en. zh-TW is used when `GetUserDefaultUILanguage()` is a Chinese (Traditional) LANGID, otherwise en.
- **Copy** (zh-TW primary, exact):
  - Tabs: `連到其他電腦`, `這台電腦`.
  - Sections: `我的裝置`, `附近的裝置`, `＋ 用位址新增（LAN 或 Tailscale）`.
  - Device buttons: `連線`, `配對`.
  - This-computer section: `允許遠端控制`, `信任的裝置`, `一律接受`, `鍵鼠`, `聲音`, `分享系統聲音`.
  - Consent prompt: `<名稱> 想要控制這台電腦`, `拒絕`, `接受`, `以後這台一律接受`.
  - Controlled bar: `正在被 <名稱> 控制`, `中斷`.
  - Pairing: `相符，配對`, `取消`.
- **Close button:** closing the main window hides it to the tray. Quit only from the tray menu (`結束 LanPilot`).
- **Single instance:** one app process per user session (mutex `Local\LanPilot.App`). A second launch activates the existing window.
- **Startup:** the Run key `HKCU\…\Run\LanPilot` = `"<install>\LanPilot.exe" --tray`.
- **Elevation:** turning on "允許遠端控制" when the service is absent runs `runas` on `rwn-desktop-agent.exe --install-service`, once. Everything else runs unelevated.
- **Commits:** same author, trailer and branch rules as Plan 1. Branch `feat/unified-app`; fast-forward into `main` and push; no PR.

## Review Gate (applies to every task)

- **G1 Tests:** new tests failed before and pass after (the failing run is shown). Full `ctest` passes, and no test is weakened.
- **G2 Strings:** every visible string comes from `strings.hpp`. There are no hard-coded literals in UI code, and both languages are present for each key.
- **G3 DPI:** layouts are tested at 100%, 150% and 200% scaling. No clipped text in either language (the layout probe asserts text extents fit their boxes).
- **G4 Trust boundary:** the UI never creates or alters trust directly. Pairing goes through the existing enrollment code; host trust changes go through the management pipe. The UI never shows or logs keys, fingerprints in full, or private paths.
- **G5 Accessibility:** every control has an accessible name (`SetWindowTextW` or MSAA name), there is a visible keyboard focus ring, and tab order follows the visual order. Accept in the consent prompt needs an explicit click or Space on the focused button. Enter alone never accepts.
- **G6 Scope / style / commit:** same as Plan 1's G5–G7.

## Review Focus

1. **The service is not installed** (a standard user, or the user declined UAC). "這台電腦" must show the off state with an explanation and a retry, never a crash or an empty list. Test: Task 4 layout probe with a missing pipe.
2. **A long device name** (64 bytes of CJK text). Rows truncate with an ellipsis and keep their buttons visible. Test: Task 2 layout probe with a 64-byte name at 200%.
3. **Discovery shows a device that is already paired under another address.** It appears once, under "我的裝置", as online. Test: Task 3 `merge_device_lists_deduplicates_by_device_id`.
4. **The Mac connection exists but its trust renewal fails.** The row shows the error state and keeps the existing PowerShell diagnostics reachable from "⋯". Test: Task 3 with a fake `Start-LanPilot.ps1` exit code.
5. **A second app launch while the consent prompt is open.** There is no second prompt and no second tray icon. Test: Task 5 single-instance probe.

---

### Task 1: UI kit and strings

**Files:**
- Create: `viewer/ui/ui_kit.hpp`, `viewer/ui/ui_kit.cpp`, `viewer/ui/strings.hpp`, `viewer/ui/theme.cpp`
- Modify: `viewer/CMakeLists.txt`
- Test: `viewer/main.cpp` new probe `--check-ui-kit`, registered as `lanpilot-ui-kit-layout`

**Interfaces:**
- Produces (`rwn::ui`):
  - `struct Theme { COLORREF background, surface, text, muted, accent, accent_text, border, online, offline, error; bool dark; static Theme current(); };`
  - `struct Scale { UINT dpi; int px(int dip) const; };`
  - `HFONT font(Scale, int dip_size, int weight);` (cached)
  - Owner-draw helpers: `void draw_button(HDC, RECT, std::wstring_view, ButtonKind{primary,secondary,danger}, bool hot, bool focused, const Theme&, Scale);` and `void draw_toggle(HDC, RECT, bool on, bool focused, const Theme&, Scale);`
  - `void draw_card(HDC, RECT, const Theme&, Scale);`
  - `SIZE measure_text(HDC, HFONT, std::wstring_view);`
  - `enum class Str : std::uint16_t { … }; std::wstring_view text(Str);` and `std::wstring format(Str, std::wstring_view arg);` for the `<名稱>` slots.

**Review criteria:**
- R1.1 `Theme::current()` follows the system setting and re-reads it on `WM_SETTINGCHANGE` ("ImmersiveColorSet").
- R1.2 All colors meet WCAG AA contrast of 4.5:1 for text on its background in both themes. The probe computes and asserts the ratios.
- R1.3 Fonts and brushes are cached and released. There is no GDI handle growth across 1,000 repaints (probe checks `GetGuiResources`).
- R1.4 `strings.hpp` has every key in both languages. A compile-time or probe check fails on a missing translation.
- R1.5 `setup.cpp`'s existing look is reproduced by the kit, without changing setup behaviour yet (Task 6 switches setup over).

- [ ] **Step 1: Write the failing probe.** `--check-ui-kit` asserts:
  - contrast ratios of 4.5:1 or more,
  - `Scale{144}.px(8)==12`,
  - `text(Str::tab_connect)==L"連到其他電腦"` under a forced zh-TW LANGID,
  - no GDI growth over 1,000 draws.
- [ ] **Step 2: Run it.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run it.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(ui): shared LanPilot UI kit and strings`.

### Task 2: App shell: window, tabs, tray, single instance, launcher switch

**Files:**
- Create: `viewer/app_window.hpp`, `viewer/app_window.cpp`
- Modify: `viewer/main.cpp` (`--app` and `--tray` both enter the app; `--tray` starts hidden), `viewer/host_tray.cpp` (Plan 1 tray merged into the app process), `viewer/product_launcher.cpp` (default action runs `runtime\rwn-viewer.exe --app`; `--tray` passes through; `--maintenance` and `--check-startup` keep the PowerShell bootstrap)
- Test: `--check-app-layout` probe, registered as `lanpilot-app-layout`

**Interfaces:**
- Consumes: Task 1 kit.
- Produces:
  - `int run_app(bool start_hidden);`
  - `class AppWindow { void show_tab(Tab); void refresh(); };` with `enum class Tab { connect, this_pc };`
  - `struct DeviceRow { std::wstring name; std::wstring detail; enum class State { online, offline, error, nearby } state; std::wstring action; };`
  - `LayoutResult layout_device_list(const std::vector<DeviceRow>&, Scale, int width);` is pure and used by the probe.
- Behaviour:
  - Tray menu: 開啟 LanPilot, 結束 LanPilot.
  - The tray icon switches to the "controlled" icon during a session.
  - The window close button hides the window.

**Review criteria:**
- R2.1 There is exactly one process per session. A second `LanPilot.exe` brings the existing window forward (`AllowSetForegroundWindow` and a registered message) and exits with 0.
- R2.2 The launcher still validates its own path exactly as before (`local_path`, `unlinked_file`). It starts `rwn-viewer.exe` only from its own `runtime\` directory, with fixed arguments.
- R2.3 `--maintenance` and `--check-startup` behave byte-for-byte as before (existing workflow tests pass unchanged).
- R2.4 Rows ellipsize long names, and action buttons never overlap text at 100%, 150% and 200% (probe asserts the rectangles).
- R2.5 The consent prompt and controlled bar from Plan 1 now run in this process, still with `WS_EX_NOACTIVATE` and no default button.

- [ ] **Step 1: Write the failing probe.** `--check-app-layout` lays out 3 rows plus one 64-byte CJK name at 3 DPIs and asserts there is no overlap. It also asserts a second instance exits with 0 and signals the first.
- [ ] **Step 2: Run it.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run all tests.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(app): one LanPilot window with tray and single instance`.

### Task 3: "連到其他電腦" tab: devices, nearby, add by address, pairing panel

**Files:**
- Create: `viewer/app_connect_tab.cpp`, `viewer/device_list_model.hpp`, `viewer/device_list_model.cpp`
- Modify: `viewer/pairing_client.cpp` (comparison shown in an in-window panel instead of its own window; enrollment logic unchanged), `viewer/app_window.cpp`
- Test: `tests/flow_unit_tests.cpp` (model), `--check-app-layout` (panel)

**Interfaces:**
- Consumes: `HostDirectory`, `PairedHost`, `DnsSdDiscovery::hosts()` and `DiscoveredHost` (Plan 1, Task 10), and the existing Mac profile at `%LOCALAPPDATA%\LanPilot\connections\default.json`.
- Produces:
  - `struct DeviceEntry { enum class Kind { windows, mac } kind; std::string key; std::wstring name; bool paired; bool online; std::optional<std::string> address; };`
  - `std::vector<DeviceEntry> merge_device_lists(const std::vector<PairedHost>&, bool mac_profile_present, const std::vector<DiscoveredHost>&);`
- Actions:
  - Windows "連線" spawns `rwn-viewer.exe --connect-host <pairing-id> interactive`.
  - Mac "連線" spawns `LanPilot.exe --connection tls`. The launcher's allowed `--connection` values gain `tls`, which maps to the existing bootstrap.
  - "配對" and "用位址新增" open the pairing panel. Address entry accepts IPv4 or a MagicDNS name, resolved with `GetAddrInfoW` to an IPv4 that must pass `admissible_source_ipv4`. Then it runs `--pair-windows-host` in-process.
- Pairing panel: the 8×4 comparison groups in a monospace font, `相符，配對` and `取消`, and a 120 s countdown.

**Review criteria:**
- R3.1 `merge_device_lists` deduplicates by `device_id`. A paired device found by discovery shows as online under 我的裝置 and not under 附近的裝置. There is a test.
- R3.2 Discovered names are shown as hints only. Pairing always shows the full comparison groups from the enrollment transcript; no name from discovery appears inside the comparison panel.
- R3.3 An address or name that resolves outside the admissible ranges is refused with a message, and no connection is attempted.
- R3.4 `相符，配對` calls the same `local_decision(true)` path as before; nothing else can approve. `取消` and the timeout call `local_decision(false)`.
- R3.5 The Mac path is unchanged: the same scripts and the same arguments as today's "Connect" in `Start-LanPilotTls.ps1`. A failure shows the error state on the row, and "⋯ 診斷" opens the existing diagnostics.

- [ ] **Step 1: Write failing tests.**
  - `merge_device_lists_deduplicates_by_device_id`.
  - `merge_device_lists_includes_mac_when_profile_present`.
  - The probe lays out the pairing panel at 3 DPIs.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run all tests.** Expected: PASS. Pair a second PC through the panel by hand.
- [ ] **Step 5: Commit** `feat(app): connect tab with discovery and in-window pairing`.

### Task 4: "這台電腦" tab

**Files:**
- Create: `viewer/app_host_tab.cpp`, `viewer/host_admin_client.hpp`, `viewer/host_admin_client.cpp`
- Modify: `viewer/app_window.cpp`
- Test: `tests/flow_unit_tests.cpp` (client parsing), `--check-app-layout` (states)

**Interfaces:**
- Consumes: the Plan 1 management pipe protocol (`list`, `set`, `remove`, `rename`, `hosting`). Add `audio 0|1` (global master switch, stored as `"audio"` in `trusted-devices.json`; per-device `allow_audio` applies only when it is 1). This is a small Plan 1 follow-up included in this task.
- Produces:
  - `class HostAdminClient { std::optional<HostState> list(); bool set(const std::string& id, std::string_view field, bool); bool remove(const std::string& id); bool rename(const std::string& id, std::string_view name); bool hosting(bool); bool audio(bool); };`
  - `struct HostState { bool service_installed; bool hosting; bool audio; std::vector<host::TrustedDevice> devices; };`
- The view shows:
  - 允許遠端控制 toggle: off plus an explanation when the service is missing; turning it on triggers the elevated install.
  - Name: the computer name.
  - Device code: the first 8 hex digits of the device id, formatted `XXXX-XXXX`.
  - Addresses: LAN and Tailscale, from the adapter enumeration code in `windows_lan_ui.cpp`, moved into a shared helper.
  - The trusted list, each row with 一律接受, 鍵鼠 and 聲音 toggles, plus ⋯ (rename, remove).
  - The global 分享系統聲音 switch.

**Review criteria:**
- R4.1 There are four states, each drawn and tested: service missing, service stopped, hosting off, hosting on. None crashes, and each has a clear next action.
- R4.2 Remove asks for confirmation (`移除後對方需要重新配對`) before calling `remove`.
- R4.3 The UI updates only from a fresh `list()` after each change, never optimistically, so a refused pipe write is visible.
- R4.4 The elevated install is launched with `ShellExecuteExW(runas)` on the installed agent path only, and the result is reported. A declined UAC prompt leaves the toggle off with a message.
- R4.5 The device-code display shows 8 hex characters only. There is no full fingerprint or key anywhere.

- [ ] **Step 1: Write failing tests.**
  - `host_admin_client_parses_list_and_rejects_oversize`: a reply over 64 KiB is rejected.
  - Layout probe for the 4 states.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run all tests.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(app): this-computer tab for hosting and trusted devices`.

### Task 5: Restyled consent prompt and controlled bar

**Files:**
- Modify: `viewer/host_tray.cpp`
- Test: `--check-app-layout` (prompt and bar at 3 DPIs, both languages)

**Interfaces:**
- Consumes: Plan 1 consent wire types, Task 1 kit.

**Review criteria:**
- R5.1 Prompt: bottom-right of the work area of the monitor with the cursor, topmost, `WS_EX_NOACTIVATE`, with the 30 s countdown visible. Pairing requests show the comparison groups.
- R5.2 Bar: top center, draggable, always visible during a session, showing elapsed time. `中斷` ends the session within 1 s (the probe uses a fake session).
- R5.3 Only one prompt at a time; a second request while one is open is rejected by the helper (Plan 1), and the UI does not stack windows.
- R5.4 The prompt and bar render correctly in dark mode and at 200%.

- [ ] **Step 1: Write the failing layout probe** for the prompt and bar.
- [ ] **Step 2: Run it.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run it.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(app): restyled consent prompt and session bar`.

### Task 6: Setup restyle, host option, upgrade cleanup, retire old UI

**Files:**
- Modify: `viewer/setup.cpp` (UI kit; new checkbox `允許這台電腦被遠端控制（需要系統管理員）`, default off), `packaging/windows/ProductInstall.psm1` (Start menu entry is `LanPilot.exe` only; Run key; on upgrade, remove the preview `windows_host` slot data under `%LOCALAPPDATA%\LanPilot\…\windows-lan-host` and its `CurrentUser\MY` certificates and user-scope keys), `packaging/windows/Uninstall-DesktopPreview.ps1` (remove the service through `--uninstall-service` when present, and the Run key), `packaging/windows/Start-LanPilot.ps1` (no WinForms window for `configure`; it is reachable only through `-Connection tls` from the app)
- Test: `tests/product_install_workflow.ps1`, `tests/setup_workflow.ps1` (update expectations), `--check-setup-layout`

**Review criteria:**
- R6.1 With the checkbox off, the install needs no elevation and does not create the service (unchanged no-admin promise).
- R6.2 With it on, exactly one UAC prompt is shown, and the service install runs from the just-installed, hash-verified runtime.
- R6.3 The upgrade cleanup removes only the preview `windows_host` slot (paths and certificates matched by the slot's own records). Mac pairings, `connections/default.json` and `trust-renewal.json` are untouched. The workflow test proves it.
- R6.4 Uninstall removes the service, firewall rules, Run key and shortcuts, and keeps user data unless the user ticks the existing remove-data option.
- R6.5 After install, the Start menu holds exactly one LanPilot entry.

- [ ] **Step 1: Update the workflow tests first** to the new expectations: one shortcut, the Run key, the cleanup, and no service when unticked. Run them. Expected: FAIL.
- [ ] **Step 2: Implement.**
- [ ] **Step 3: Run all tests.** Expected: PASS.
- [ ] **Step 4: Commit** `feat(setup): unified setup with optional unattended host`.

### Task 7: Integrate, screenshots, fast-forward main

**Review criteria (whole-branch review):**
- R7.1 Screenshots of every screen and state, in light and dark mode at 100% and 200%, are saved to `doc/assets/app-2026-12/`. The reviewer compares them against spec §5.7 and lists differences.
- R7.2 GitHub CI is green on Windows and macOS.
- R7.3 A manual run on a fresh Windows user account covers install, pair, connect, always-accept, the reboot to lock screen, and uninstall. It is recorded in `doc/verification/unified-app-checklist.md`.
- R7.4 The push is a fast-forward of `main`, with no force.

- [ ] **Step 1:** Full ctest, push the branch, `gh run watch` until green.
- [ ] **Step 2:** Take the screenshots and run the manual checklist.
- [ ] **Step 3:** `git fetch && git rebase origin/main`, rerun ctest, `git push origin HEAD:main`.
- [ ] **Step 4:** Update `README.md`, `README.en.md` and `doc/architecture.md` for the new entry point, and commit.

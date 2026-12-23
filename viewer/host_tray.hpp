#pragma once

// The signed-in user's side of the consent pipe, inside the LanPilot app
// process (`rwn-viewer.exe --app` / `--tray`, viewer/app_window.hpp). Runs
// only as an interactive user (never as SYSTEM or a service account, never
// in session 0), once per session (Local\LanPilot.Tray), registers
// HKCU\Software\Microsoft\Windows\CurrentVersion\Run\LanPilot =
// "<install>\LanPilot.exe" --tray (or "<this executable>" --tray outside an
// installation; plus --data-root "<root>" for a non-default data root), and
// connects to \\.\pipe\LanPilot.Consent.<own session id>.
// It shows prompts only for a pipe served by rwn-desktop-agent.exe from its
// own directory running as SYSTEM.
#include <windows.h>

#include <array>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

// False for SYSTEM, LocalService, NetworkService and session 0: no UI there.
[[nodiscard]] bool host_tray_session_allowed();

// The consent client running on the calling thread's message loop: the
// same pipe worker, server check, prompt and bar as Plan 1's standalone
// tray. `observer` hears when a remote session starts (with the device
// name) and ends, on the UI thread. Destroying it stops the worker; an open
// prompt closes unanswered, which the helper counts as a reject.
class EmbeddedHostTray {
public:
    using SessionObserver = std::function<void(bool controlled, std::wstring_view device_name)>;
    // `data_root` is the app's (empty for the default); the Run value it
    // writes carries it (host_tray_startup_command).
    explicit EmbeddedHostTray(SessionObserver observer, const std::filesystem::path& data_root = {});
    ~EmbeddedHostTray();
    EmbeddedHostTray(const EmbeddedHostTray&) = delete;
    EmbeddedHostTray& operator=(const EmbeddedHostTray&) = delete;
    // False when this session is not allowed, another tray already holds
    // Local\LanPilot.Tray, or the client could not start.
    [[nodiscard]] bool running() const;
    // Task 7, the keyboard route (the app's tray menu item 回應連線要求,
    // shown while prompt_open()): the no-activate prompt never takes the
    // keyboard by itself, so this gives it the keyboard on 拒絕 / 取消,
    // never on 接受. False when no prompt is open (or it could not take it).
    [[nodiscard]] bool prompt_open() const;
    bool respond_to_prompt();
    // Final fix wave I2: the app's quit during a session first ends it as
    // the bar's 中斷 does (final, with the helper's 10 s cooldown). True when
    // the disconnect was sent; session_ending() is then true until the
    // helper's end notice arrives (or its pipe drops).
    bool end_session();
    [[nodiscard]] bool session_ending() const;
    // The bar's 隱藏 took it off the screen for the rest of the connection (the
    // tray icon still shows the controlled state); show_bar brings it back.
    [[nodiscard]] bool bar_hidden() const;
    bool show_bar();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// The HKCU Run value: "<executable>" --tray, and --data-root "<root>" when
// `data_root` is given and is not the default %LOCALAPPDATA%\LanPilot (the
// installer writes the same, fix M6). Empty when either path holds a quote.
[[nodiscard]] std::wstring host_tray_startup_command(std::wstring_view executable,
                                                    const std::filesystem::path& data_root);

// Window classes of the consent prompt, the "being controlled" bar and the
// tray's message-only window.
inline constexpr wchar_t host_tray_prompt_class[] = L"LanPilot.ConsentPrompt.v1";
inline constexpr wchar_t host_tray_bar_class[] = L"LanPilot.ControlledBar.v1";
inline constexpr wchar_t host_tray_message_class[] = L"LanPilot.TrayMessages.v1";
// A press on the prompt counts only if it starts at least this long after
// the prompt was drawn (stray-click guard).
inline constexpr unsigned long host_tray_prompt_arm_ms = 750;

// The pairing comparison as the prompt shows it (and names it for assistive
// technology): 8 groups per line, the text the controller shows.
[[nodiscard]] std::array<std::wstring, 2> host_tray_comparison_lines(std::string_view comparison);

// `rwn-viewer.exe --check-app-layout` (Task 5, R5.4 and G3): the prompt (a
// desktop request with and without keyboard and mouse, and a pairing
// request) and the bar, laid out and drawn into an off-screen bitmap at 96,
// 144 and 192 DPI, light and dark, zh-TW and en. No window is created.
void check_host_tray_layout(const std::function<void(bool, const char*)>& expect);

// `rwn-viewer.exe --render-screens` (Task 7): the prompt (a desktop request,
// a pairing request) and the bar as they appear, drawn into off-screen
// bitmaps at `dpi` in the current language. No window is created.
struct HostTrayPicture {
    std::wstring name;  // consent-desktop-request, consent-pairing-request, controlled-bar
    int width{}, height{};
    std::vector<std::uint32_t> pixels;  // 32-bit top-down, 0x00RRGGBB
};
[[nodiscard]] std::vector<HostTrayPicture> render_host_tray_screens(UINT dpi, bool dark);

#if defined(LANPILOT_TEST_FIXTURES)
// Fixture builds only (the secure pipe probe). Never compiled into
// rwn-viewer.exe: a tray that accepts another pipe server, mutex and
// countdown, and never writes the Run key.
#include "rwn/platform/windows/secure_pipe.hpp"

#include <chrono>
#include <string>

struct HostTrayFixture {
    std::wstring pipe_name;
    std::wstring mutex_name;
    rwn::platform::windows::PipeServerExpectation server;
    std::chrono::seconds countdown{30};
    std::chrono::seconds pairing_countdown{120};
};
int run_host_tray_fixture(const HostTrayFixture& fixture);

// `body`: a point on neither a button nor the checkbox (the prompt's title,
// the bar's label). A click there gives the window the keyboard; on the bar
// a press there that moves drags it.
enum class HostTrayTarget { accept, decline, always_accept, disconnect, hide, body };
// Client-area centre of `target` in a prompt or bar window, for the probe's
// synthetic clicks.
POINT host_tray_fixture_point(HWND window, HostTrayTarget target);
// Fixture builds only: the prompt window's WM_PAINT count, as a window
// property the probe reads (an idle prompt repaints once per second).
inline constexpr wchar_t host_tray_paint_count_property[] = L"LanPilot.Probe.PromptPaints";
// Fixture builds only: a message (RegisterWindowMessageW) to the tray's
// message window that runs respond_to_prompt, as the app's tray menu item
// does; the result is 1 when a prompt took the keyboard, else 0.
inline constexpr wchar_t host_tray_fixture_respond_message[] = L"LanPilot.Probe.RespondToPrompt";
// Final fix wave I2: end_session (the app's quit during a session; 1 when the
// 中斷 was sent) and session_ending (1 until the helper's end notice).
inline constexpr wchar_t host_tray_fixture_end_session_message[] = L"LanPilot.Probe.EndSession";
inline constexpr wchar_t host_tray_fixture_session_ending_message[] = L"LanPilot.Probe.SessionEnding";
// show_bar (the app's tray menu item; 1 when a hidden bar was shown).
inline constexpr wchar_t host_tray_fixture_show_bar_message[] = L"LanPilot.Probe.ShowBar";
// The next drawing of the prompt takes wparam milliseconds more, as on a busy
// computer (result 1).
inline constexpr wchar_t host_tray_fixture_slow_prompt_message[] = L"LanPilot.Probe.SlowPrompt";
// 1 when a press on the open prompt counts by now.
inline constexpr wchar_t host_tray_fixture_armed_message[] = L"LanPilot.Probe.PromptArmed";
#endif

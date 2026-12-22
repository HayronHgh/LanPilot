#pragma once

// The one LanPilot window (`rwn-viewer.exe --app` / `--tray`): two tabs
// ("連到其他電腦", "這台電腦"), a notification-area icon with 開啟 LanPilot /
// 結束 LanPilot (and 回應連線要求 while a consent prompt is open, Task 7),
// one process per user session (Local\LanPilot.App), and the
// Plan 1 consent client (prompt and "being controlled" bar) in the same
// process. Closing the window hides it; only the tray menu quits.
#include "device_list_model.hpp"
#include "host_admin_client.hpp"
#include "local_addresses.hpp"
#include "pairing_client.hpp"
#include "ui/ui_kit.hpp"
#include "update_check.hpp"

#include <windows.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace rwn::app {

enum class Tab { connect, this_pc };

struct DeviceRow {
    std::wstring name;
    std::wstring detail;
    // paired: a paired device whose presence is not discovered (the Mac).
    enum class State { online, offline, error, nearby, paired } state{State::offline};
    std::wstring action;
    // A "⋯" button before the action: 診斷 for the Mac, 重新配對 and 移除 for
    // a paired Windows device (final fix wave I3, M9).
    bool more{};
    // Final fix wave M12: the address is no longer on the row's second line
    // (`detail` says "Windows · LAN", "Windows · Tailscale" or "Mac"); its
    // controls' accessible names still carry it. Empty without one.
    std::wstring address{};

    friend bool operator==(const DeviceRow&, const DeviceRow&) = default;
};

// Rectangles of one row, in pixels relative to the list origin. The status
// dot always sits next to its text label (kit rule); `action` (and `more`,
// empty unless the row has one) are the visible buttons and keep a free
// focus-ring margin of 4 DIP inside the row.
struct RowLayout {
    RECT row{}, name{}, dot{}, status{}, detail{}, action{}, more{};
};
struct LayoutResult {
    std::vector<RowLayout> rows;
    int height{};
};

// Pure: no window, no DC. `width` is the list width in pixels at `scale`.
LayoutResult layout_device_list(const std::vector<DeviceRow>& rows, rwn::ui::Scale scale, int width);

// The two tab buttons, in pixels relative to the client origin.
struct TabLayout {
    RECT connect{}, this_pc{};
};
TabLayout layout_tabs(rwn::ui::Scale scale);
// Final fix wave I3: the window's ⋯, right of the tabs at the right margin.
RECT layout_header_more(rwn::ui::Scale scale, int client_width);
// Its menu, in order: 版本 (the version line), 開啟記錄 (the logs folder),
// 自動檢查更新 (the update reminder's switch, checked while on).
enum class AppCommand { version = 1, open_logs = 2, auto_update = 3 };
std::vector<AppCommand> app_menu_items();
rwn::ui::Str app_command_label(AppCommand command);

// The update reminder's banner under the tabs, in pixels relative to the
// client origin: a card with the text 「有新版本 X.Y.Z」 and, at its right,
// 下載 (primary) and 略過這個版本, each with 4 DIP of focus-ring room.
struct UpdateBannerLayout {
    RECT card{}, text{}, download{}, skip{};
};
UpdateBannerLayout layout_update_banner(rwn::ui::Scale scale, int client_width);

// The single-line text actually drawn in a box `width` pixels wide: `text`
// itself when it fits, otherwise a prefix ending in U+2026.
std::wstring ellipsize(HDC dc, HFONT font, std::wstring_view text, int width);

// Fonts of the row texts (shared by paint and probe).
HFONT row_name_font(rwn::ui::Scale scale);
HFONT row_small_font(rwn::ui::Scale scale);

// Draws one card of rows laid out by layout_device_list, its top-left at
// `origin`: names (ellipsized), status dot with its label, details, dividers.
void draw_device_rows(HDC dc, const std::vector<DeviceRow>& rows, const LayoutResult& layout, POINT origin,
                      rwn::ui::Scale scale, const rwn::ui::Theme& theme);
// The status label a row shows for its state.
std::wstring_view status_label(DeviceRow::State state, rwn::ui::Language language);

class ConnectTab;
class HostTab;
// One pairing on a worker thread (the enrollment; a fake in probes).
using PairingEngine = std::function<int(Ipv4, const PairingEvents&, const std::atomic_bool&)>;

// The tray icon's menu (Task 7: 回應連線要求 is the keyboard route to an open
// consent prompt, which never takes the keyboard by itself).
enum class TrayCommand : UINT { separator = 0, open = 1, quit = 2, respond = 3, show_bar = 4 };
struct TrayMenuItem {
    TrayCommand command{};
    rwn::ui::Str label{};  // unused for a separator
    bool is_default{};

    friend bool operator==(const TrayMenuItem&, const TrayMenuItem&) = default;
};
// Top to bottom. 回應連線要求 comes first, and is the default, only while a
// consent prompt is open; otherwise 開啟 LanPilot is the default. 顯示控制列
// follows it only while the "being controlled" bar is hidden.
std::vector<TrayMenuItem> tray_menu_items(bool prompt_open, bool bar_hidden = false);

// The consent client's open prompt, as the tray menu sees it (the app sets
// it from EmbeddedHostTray; probes set fakes). Empty = no consent client.
struct ConsentRoute {
    std::function<bool()> prompt_open;
    std::function<bool()> respond;  // EmbeddedHostTray::respond_to_prompt
    // Final fix wave I2: EmbeddedHostTray::end_session / session_ending.
    std::function<bool()> end_session;
    std::function<bool()> session_ending;
    std::function<bool()> bar_hidden{};  // EmbeddedHostTray::bar_hidden
    std::function<bool()> show_bar{};    // EmbeddedHostTray::show_bar
};

struct AppNames {
    std::wstring mutex;         // Local\LanPilot.App
    std::wstring window_class;  // LanPilot.App.v1
};
AppNames production_app_names();

class AppWindow {
public:
    struct Options {
        std::wstring window_class;
        bool probe{};  // never shown; an activation request is only counted
        std::wstring data_root;  // forwarded by LanPilot.exe; empty = default
        // Probes only (empty = the real ones): the Mac launcher, the pairing
        // enrollment and the name resolver of the connect tab. A probe never
        // reads hosts.json, browses DNS-SD or starts a Windows connect.
        std::optional<std::filesystem::path> launcher{};
        PairingEngine pairing_engine{};
        NameResolver resolver{};
        // Probes only (unset = the real ones): the 這台電腦 tab's management
        // transport, elevated install, addresses and computer name. A probe
        // without a transport sees a missing service and asks nothing real.
        std::optional<HostAdminTransport> host_transport{};
        ServiceInstaller host_install{};
        std::function<std::vector<LocalAddress>()> host_addresses{};
        std::function<std::wstring()> computer_name{};
        // I3: 開啟記錄 (default: Explorer through ShellExecuteW; a probe without
        // it opens nothing).
        std::function<void(const std::filesystem::path&)> open_folder{};
        // I3: the connect tab's 移除 and a re-pair's replacement (default:
        // rwn::viewer::forget_paired_host; a probe without it removes nothing).
        std::function<rwn::viewer::ForgetHostResult(const std::string&)> forget_host{};
        // The update reminder. update_fetch: the check, run on a worker
        // thread (default: GitHub over WinHTTP; a probe without one never
        // checks). clock: now (default: the system clock). open_url: 下載
        // (default: the browser through ShellExecuteW; a probe without it
        // opens nothing). The settings live in <data root>\update-check.json
        // (a probe without a data root keeps them in memory).
        UpdateFetch update_fetch{};
        std::function<std::chrono::system_clock::time_point()> clock{};
        std::function<void(const std::wstring&)> open_url{};
    };
    explicit AppWindow(Options options);
    ~AppWindow();
    AppWindow(const AppWindow&) = delete;
    AppWindow& operator=(const AppWindow&) = delete;

    [[nodiscard]] HWND window() const;
    void show_tab(Tab tab);
    void refresh();
    // The connect tab's devices (the app reloads them itself; probes set them).
    void set_devices(std::vector<DeviceEntry> entries);
    [[nodiscard]] ConnectTab& connect_tab();
    [[nodiscard]] HostTab& host_tab();
    // The scrolled content area below the tabs, and its scroll offset (px).
    [[nodiscard]] HWND viewport() const;
    [[nodiscard]] int scroll() const;
    [[nodiscard]] int content_height() const;
    void scroll_to(int offset);
    [[nodiscard]] HWND tab_button(Tab tab) const;
    // Final fix wave I3: the window's ⋯ and its menu (the button opens it;
    // probes call app_command), and the version line it shows.
    [[nodiscard]] HWND more_button() const;
    [[nodiscard]] HWND version_line() const;
    [[nodiscard]] bool version_shown() const;
    void show_app_menu();
    void app_command(AppCommand command);
    // Brings the window forward (or, in a probe, only counts the request).
    void activate();
    [[nodiscard]] Tab tab() const;
    [[nodiscard]] int activation_count() const;
    // Session state from the consent client: the tray icon and its tip.
    void set_controlled(bool controlled, std::wstring_view device_name);
    [[nodiscard]] bool controlled() const;
    // Task 7: the tray menu's view of the consent prompt, and its items now.
    void set_consent_route(ConsentRoute route);
    [[nodiscard]] std::vector<TrayMenuItem> tray_menu() const;
    // Runs a tray menu choice as the menu does (probes call it directly):
    // open activates the window, quit runs quit(), respond gives an open
    // prompt the keyboard (and nothing when none is open).
    void tray_command(TrayCommand command);
    // 結束 LanPilot and the quit request (app_quit_message). Final fix wave:
    // while controlled it first ends the session as the bar's 中斷 does and
    // waits up to 1 s for its end notice (I2); while an install this app
    // started is in flight it waits for that (M7). Then the window goes.
    void quit();
    [[nodiscard]] bool quitting() const;
    // The settings root this app was started with (Task 3 passes it on to
    // LanPilot.exe --connection tls); empty = %LOCALAPPDATA%\LanPilot.
    [[nodiscard]] const std::wstring& data_root() const;

    // The update reminder. update_tick is what its timer runs (10 s after
    // start, then when the next check is due): with checks on and a check
    // due, it starts one on a worker thread and returns at once; the
    // answer comes back as a window message. With checks off it does
    // nothing (no request). A quit never waits for a check in flight: the
    // worker keeps what it needs and posts only while the window lives.
    void update_tick();
    [[nodiscard]] bool update_checks_enabled() const;
    [[nodiscard]] bool update_check_running() const;
    // When update_tick runs next (unset with checks off).
    [[nodiscard]] std::optional<std::chrono::milliseconds> next_update_check() const;
    // The banner, its version, its controls, and tray notices shown so far.
    [[nodiscard]] std::optional<Version> update_banner_version() const;
    [[nodiscard]] HWND update_banner_text() const;
    [[nodiscard]] HWND update_download_button() const;
    [[nodiscard]] HWND update_skip_button() const;
    [[nodiscard]] int update_notice_count() const;

private:
    struct State;
    std::unique_ptr<State> state_;
};

// The registered message a second instance posts to the first.
UINT activation_message();

// Single instance. True: this process owns `names.mutex` (handle in *mutex).
// False: another instance runs; when `activate_existing`, its window is found
// (same executable image), allowed to take the foreground and signalled.
// `failed` is set when the mutex cannot be created at all (fail closed).
bool acquire_single_instance(const AppNames& names, bool activate_existing, HANDLE* mutex, bool* failed,
                             bool* signalled = nullptr);

// The app's command line after the program name: "--app" or "--tray", then
// optionally "--data-root" and an absolute local path (as LanPilot.exe
// validated and forwards it; empty = the default %LOCALAPPDATA%\LanPilot).
struct AppLaunch {
    bool start_hidden{};
    std::wstring data_root;
};
std::optional<AppLaunch> parse_app_arguments(const std::vector<std::wstring_view>& arguments);

// The notification-area icon: accent tile, or theme.error tile while controlled.
HICON make_tray_icon(bool controlled, const rwn::ui::Theme& theme, int size);

// `rwn-viewer.exe --app` (start_hidden = false) or `--tray` (true).
int run_app(bool start_hidden);
int run_app(const AppLaunch& launch);
// run_app with the instance names injected. Only the production names run
// the consent client and write the Run value; a second instance returns 0
// without opening any window.
int run_app_instance(const AppNames& names, const AppLaunch& launch);
// `rwn-viewer.exe --check-app-layout`: headless layout and single-instance probe.
int check_app_layout();
// `rwn-viewer.exe --check-app-mac-connect <LanPilot.exe> <data root>`: the
// Mac row of a hidden probe window connects through that launcher (and opens
// its diagnostics); prints the row state the exit codes gave it.
int check_app_mac_connect(const std::wstring& launcher, const std::wstring& data_root);
// `rwn-viewer.exe --render-screens <dir>` (Task 7, R7.1): every app screen
// and state, the consent prompt and the controlled bar drawn off screen into
// PNG files in an existing absolute folder, in zh-TW (light and dark, 96 and
// 192 DPI) and en (96 DPI, light). Hidden windows with the probes' fakes:
// nothing is shown, and nothing but those files is written (the fake host
// service keeps its trust file in a temporary folder it deletes).
int render_screens(const std::wstring& directory);

}  // namespace rwn::app

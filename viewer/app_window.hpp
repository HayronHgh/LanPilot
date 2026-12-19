#pragma once

// The one LanPilot window (`rwn-viewer.exe --app` / `--tray`): two tabs
// ("連到其他電腦", "這台電腦"), a notification-area icon with 開啟 LanPilot /
// 結束 LanPilot, one process per user session (Local\LanPilot.App), and the
// Plan 1 consent client (prompt and "being controlled" bar) in the same
// process. Closing the window hides it; only the tray menu quits.
#include "ui/ui_kit.hpp"

#include <windows.h>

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
    enum class State { online, offline, error, nearby } state{State::offline};
    std::wstring action;
};

// Rectangles of one row, in pixels relative to the list origin. The status
// dot always sits next to its text label (kit rule); `action` is the visible
// button and keeps a free focus-ring margin of 4 DIP inside the row.
struct RowLayout {
    RECT row{}, name{}, dot{}, status{}, detail{}, action{};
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

// The single-line text actually drawn in a box `width` pixels wide: `text`
// itself when it fits, otherwise a prefix ending in U+2026.
std::wstring ellipsize(HDC dc, HFONT font, std::wstring_view text, int width);

// Fonts of the row texts (shared by paint and probe).
HFONT row_name_font(rwn::ui::Scale scale);
HFONT row_small_font(rwn::ui::Scale scale);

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
    };
    explicit AppWindow(Options options);
    ~AppWindow();
    AppWindow(const AppWindow&) = delete;
    AppWindow& operator=(const AppWindow&) = delete;

    [[nodiscard]] HWND window() const;
    void show_tab(Tab tab);
    void refresh();
    // Task 3 fills the rows; the shell lays out, draws and names them.
    void set_devices(std::vector<DeviceRow> rows);
    // Brings the window forward (or, in a probe, only counts the request).
    void activate();
    [[nodiscard]] Tab tab() const;
    [[nodiscard]] int activation_count() const;
    // Session state from the consent client: the tray icon and its tip.
    void set_controlled(bool controlled, std::wstring_view device_name);
    [[nodiscard]] bool controlled() const;
    // The settings root this app was started with (Task 3 passes it on to
    // LanPilot.exe --connection tls); empty = %LOCALAPPDATA%\LanPilot.
    [[nodiscard]] const std::wstring& data_root() const;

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

}  // namespace rwn::app

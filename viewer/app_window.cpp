// The one LanPilot window: tabs, a scrolled content area (the connect tab,
// app_connect_tab.cpp, and the 這台電腦 tab, app_host_tab.cpp), the
// notification-area icon and single instance. Owner-drawn with the UI kit (viewer/ui); every visible
// string comes from viewer/ui/strings.hpp. Controls are real child BUTTONs
// (BS_OWNERDRAW) so each has an accessible name (its window text), takes
// keyboard focus in visual order (creation order) and shows the kit's focus
// ring; each child is 4 DIP larger than the button it draws, so the ring
// that the kit draws outside the button is never clipped.
#include "app_window.hpp"

#include "app_connect_tab.hpp"
#include "app_host_tab.hpp"
#include "rwn/host/host_service_core.hpp"
#include "rwn/platform/windows/detached_thread.hpp"
#include "host_tray.hpp"
#include "installed_runtime.hpp"
#include "session_notice.hpp"
#include "rwn/host/consent_wire.hpp"
#include "ui/render.hpp"

#include <objbase.h>
#include <shellapi.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <cstdint>
#include <fstream>
#include <functional>
#include <iterator>
#include <mutex>
#include <system_error>
#include <thread>
#include <set>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#ifndef LANPILOT_APP_VERSION
#define LANPILOT_APP_VERSION L"0.0.0"  // set by viewer/CMakeLists.txt from the project version
#endif

namespace rwn::app {

namespace {

namespace ui = rwn::ui;
using ui::Scale;
using ui::Str;

// Layout grid (DIP). Tabs on top, then the scrolled content area below them.
constexpr int margin_dip = 24;
constexpr int tab_top_dip = 16;
// Final fix wave I3: 216, so the two tabs and the window's ⋯ fit the minimum
// window (24 + 216 + 8 + 216, a gap, 40 and 24 DIP).
constexpr int tab_width_dip = 216;
constexpr int header_more_dip = 40;
constexpr int version_line_dip = 32;  // the 版本 line under the content
constexpr int tab_height_dip = 40;
constexpr int tab_gap_dip = 8;
constexpr int viewport_top_dip = 72;  // tabs (16 + 40) and a 16 DIP gap
constexpr int heading_height_dip = 24;
constexpr int line_scroll_dip = 40;
constexpr int row_height_dip = 64;
constexpr int row_padding_dip = 16;
constexpr int line_height_dip = 24;
constexpr int dot_dip = 8;
constexpr int status_width_dip = 64;
constexpr int action_width_dip = 88;
constexpr int action_height_dip = 32;
constexpr int more_width_dip = 40;
constexpr int focus_room_dip = 4;  // the kit's focus ring: 2 DIP outset + 2 DIP wide
constexpr int initial_width_dip = 600;
constexpr int initial_height_dip = 720;

constexpr int tab_connect_id = 100;
constexpr int tab_this_id = 101;
constexpr int header_more_id = 102;  // I3: the window's ⋯ (版本, 開啟記錄)
constexpr int version_id = 103;      // I3: the 版本 line
constexpr UINT tray_callback = WM_APP + 61;
constexpr UINT tray_icon_id = 1;
// Final fix wave I2, M7: a quit waiting for a session's end notice (at most
// quit_end_wait) or for an install in flight polls on this timer.
constexpr UINT_PTR quit_timer_id = 91;
constexpr UINT quit_poll_ms = 50;
constexpr auto quit_end_wait = std::chrono::seconds(1);
// The update reminder: its banner (a card under the tabs), the worker's
// answer and the timer of the next check.
constexpr int banner_text_id = 104;
constexpr int banner_download_id = 105;
constexpr int banner_skip_id = 106;
constexpr int banner_height_dip = 56;
constexpr int banner_gap_dip = 16;  // between the card and the content
constexpr int banner_padding_dip = 16;
constexpr int banner_download_dip = 96;
constexpr int banner_skip_dip = 144;
constexpr UINT update_result_message = WM_APP + 62;
constexpr UINT_PTR update_timer_id = 92;
// A tick that finds a check in flight, or the next one nearly due, waits this long.
constexpr auto update_retry = std::chrono::minutes(1);
// A check that could not reach GitHub (no network yet at sign-in, a proxy,
// a 403) is tried again this soon instead of a whole day later.
constexpr auto update_failure_retry = std::chrono::hours(1);

[[nodiscard]] std::wstring own_image() {
    std::wstring path(32768, L'\0');
    const auto size = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (size == 0 || size >= path.size()) return {};
    path.resize(size);
    return path;
}

[[nodiscard]] bool same_image(const DWORD process_id, const std::wstring& image) {
    if (image.empty()) return false;
    const auto process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process_id);
    if (!process) return false;
    std::wstring other(32768, L'\0');
    auto size = static_cast<DWORD>(other.size());
    const bool ok = QueryFullProcessImageNameW(process, 0, other.data(), &size) != FALSE;
    CloseHandle(process);
    if (!ok) return false;
    other.resize(size);
    return CompareStringOrdinal(other.c_str(), static_cast<int>(other.size()), image.c_str(),
                                static_cast<int>(image.size()), TRUE) == CSTR_EQUAL;
}

// Finds the first instance's window (same executable image, so a window
// of another program that borrowed the class name is never signalled),
// lets it take the foreground and asks it to come forward. The first
// instance may still be creating its window: retry for a moment.
bool signal_existing_instance(const std::wstring& window_class) {
    const auto image = own_image();
    const auto deadline = GetTickCount64() + 3000;
    do {
        for (HWND window = FindWindowExW(nullptr, nullptr, window_class.c_str(), nullptr); window;
             window = FindWindowExW(nullptr, window, window_class.c_str(), nullptr)) {
            DWORD process{};
            GetWindowThreadProcessId(window, &process);
            if (!same_image(process, image)) continue;
            AllowSetForegroundWindow(process);
            return PostMessageW(window, activation_message(), 0, 0) != FALSE;
        }
        Sleep(50);
    } while (GetTickCount64() < deadline);
    return false;
}

void fill(const HDC dc, const RECT& rect, const COLORREF color) {
    SetDCBrushColor(dc, color);
    FillRect(dc, &rect, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
}

[[nodiscard]] RECT offset(RECT rect, const int x, const int y) {
    OffsetRect(&rect, x, y);
    return rect;
}

[[nodiscard]] RECT grown(RECT rect, const int by) {
    InflateRect(&rect, by, by);
    return rect;
}

[[nodiscard]] COLORREF dot_color(const DeviceRow::State state, const ui::Theme& theme) {
    switch (state) {
    case DeviceRow::State::online: return theme.online;
    case DeviceRow::State::offline: return theme.offline;
    case DeviceRow::State::error: return theme.error;
    case DeviceRow::State::nearby: return theme.accent;
    case DeviceRow::State::paired: return theme.offline;
    }
    return theme.offline;
}

// Kit rule: the dot is never alone; its label uses the *_text role.
[[nodiscard]] COLORREF status_text_color(const DeviceRow::State state, const ui::Theme& theme) {
    switch (state) {
    case DeviceRow::State::online: return theme.online_text;
    case DeviceRow::State::offline: return theme.offline_text;
    case DeviceRow::State::error: return theme.error_text;
    case DeviceRow::State::nearby: return theme.text;
    case DeviceRow::State::paired: return theme.offline_text;
    }
    return theme.text;
}

[[nodiscard]] Str status_key(const DeviceRow::State state) {
    switch (state) {
    case DeviceRow::State::online: return Str::status_online;
    case DeviceRow::State::offline: return Str::status_offline;
    case DeviceRow::State::error: return Str::status_error;
    case DeviceRow::State::nearby: return Str::status_nearby;
    case DeviceRow::State::paired: return Str::status_paired;
    }
    return Str::status_offline;
}

}  // namespace

std::vector<TrayMenuItem> tray_menu_items(const bool prompt_open, const bool bar_hidden) {
    std::vector<TrayMenuItem> items;
    // Task 7: the keyboard route to an open consent prompt, first and default
    // while one waits.
    if (prompt_open) items.push_back({.command = TrayCommand::respond, .label = Str::tray_respond, .is_default = true});
    items.push_back({.command = TrayCommand::open, .label = Str::tray_open, .is_default = !prompt_open});
    if (bar_hidden) items.push_back({.command = TrayCommand::show_bar, .label = Str::tray_show_bar, .is_default = false});
    items.push_back({.command = TrayCommand::separator, .label = {}, .is_default = false});
    items.push_back({.command = TrayCommand::quit, .label = Str::tray_quit, .is_default = false});
    return items;
}

// The tray icon, drawn at run time (no resource): an accent tile with a
// white screen, or a theme.error tile with a white dot while controlled.

HICON make_tray_icon(const bool controlled, const ui::Theme& theme, const int size) {
    BITMAPINFO info{};
    info.bmiHeader.biSize = sizeof(info.bmiHeader);
    info.bmiHeader.biWidth = size;
    info.bmiHeader.biHeight = -size;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    void* bits{};
    const HBITMAP color = CreateDIBSection(nullptr, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!color || !bits) return nullptr;
    std::memset(bits, 0, static_cast<std::size_t>(size) * static_cast<std::size_t>(size) * 4U);
    const HDC dc = CreateCompatibleDC(nullptr);
    const auto old_bitmap = SelectObject(dc, color);
    const auto old_brush = SelectObject(dc, GetStockObject(DC_BRUSH));
    const auto old_pen = SelectObject(dc, GetStockObject(DC_PEN));
    const COLORREF tile = controlled ? theme.error : theme.accent;
    SetDCBrushColor(dc, tile);
    SetDCPenColor(dc, tile);
    RoundRect(dc, 0, 0, size, size, size / 2, size / 2);
    SetDCBrushColor(dc, RGB(255, 255, 255));
    SetDCPenColor(dc, RGB(255, 255, 255));
    if (controlled) {
        const int inset = size * 5 / 16;
        Ellipse(dc, inset, inset, size - inset, size - inset);
    } else {
        Rectangle(dc, size / 4, size / 4, size - size / 4, size * 5 / 8);
        Rectangle(dc, size * 7 / 16, size * 5 / 8, size - size * 7 / 16, size * 3 / 4);
        Rectangle(dc, size / 3, size * 3 / 4 - 1, size - size / 3, size * 3 / 4 + 1);
    }
    GdiFlush();
    // GDI leaves alpha at 0: every drawn pixel is opaque, the rest clear.
    auto* pixel = static_cast<std::uint32_t*>(bits);
    for (int i = 0; i < size * size; ++i)
        if (pixel[i] & 0x00FFFFFFU) pixel[i] |= 0xFF000000U;
    SelectObject(dc, old_pen);
    SelectObject(dc, old_brush);
    SelectObject(dc, old_bitmap);
    DeleteDC(dc);
    std::vector<BYTE> zeros(static_cast<std::size_t>((size + 15) / 16 * 2) * static_cast<std::size_t>(size), 0);
    const HBITMAP mask = CreateBitmap(size, size, 1, 1, zeros.data());
    ICONINFO icon_info{TRUE, 0, 0, mask, color};
    const HICON icon = mask ? CreateIconIndirect(&icon_info) : nullptr;
    if (mask) DeleteObject(mask);
    DeleteObject(color);
    return icon;
}

namespace {

// The dark title bar follows the theme where DWM offers it (attribute 20,
// DWMWA_USE_IMMERSIVE_DARK_MODE); loaded at run time from System32.
void apply_title_bar(const HWND window, const bool dark) {
    const auto dwm = LoadLibraryExW(L"dwmapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!dwm) return;
    using SetAttribute = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
    const auto set = reinterpret_cast<SetAttribute>(
        reinterpret_cast<void*>(GetProcAddress(dwm, "DwmSetWindowAttribute")));
    if (set) {
        const BOOL value = dark ? TRUE : FALSE;
        static_cast<void>(set(window, 20, &value, sizeof(value)));
    }
    FreeLibrary(dwm);
}

// Final fix wave M2: the content's scroll bar follows the theme
// (DarkMode_Explorer in dark mode); SetWindowTheme from System32 uxtheme.
void apply_scroll_theme(const HWND pane, const bool dark) {
    if (!pane) return;
    const auto uxtheme = LoadLibraryExW(L"uxtheme.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!uxtheme) return;
    using SetTheme = HRESULT(WINAPI*)(HWND, LPCWSTR, LPCWSTR);
    const auto set = reinterpret_cast<SetTheme>(reinterpret_cast<void*>(GetProcAddress(uxtheme, "SetWindowTheme")));
    if (set) static_cast<void>(set(pane, dark ? L"DarkMode_Explorer" : L"Explorer", nullptr));
    FreeLibrary(uxtheme);
}

[[nodiscard]] std::wstring window_text_of(const HWND control) {
    if (!control) return {};
    std::wstring out(static_cast<std::size_t>(GetWindowTextLengthW(control)) + 1U, L'\0');
    out.resize(static_cast<std::size_t>(GetWindowTextW(control, out.data(), static_cast<int>(out.size()))));
    return out;
}

}  // namespace

// ---- pure layout ------------------------------------------------------------

LayoutResult layout_device_list(const std::vector<DeviceRow>& rows, const Scale scale, const int width) {
    LayoutResult result;
    result.rows.reserve(rows.size());
    const int left = scale.px(row_padding_dip);
    const int right = std::max(left + 1, width - scale.px(row_padding_dip));
    int top = 0;
    for (std::size_t i = 0; i < rows.size(); ++i) {
        RowLayout at;
        at.row = {0, top, width, top + scale.px(row_height_dip)};
        const int middle = top + scale.px(row_height_dip) / 2;
        at.action = {right - scale.px(action_width_dip), middle - scale.px(action_height_dip) / 2, right,
                     middle - scale.px(action_height_dip) / 2 + scale.px(action_height_dip)};
        int buttons_left = at.action.left;
        if (rows[i].more) {
            // A square "⋯" one grid step left of the action (rings never touch).
            const int more_right = static_cast<int>(at.action.left) - scale.px(ui::grid_dip + focus_room_dip);
            at.more = {more_right - scale.px(more_width_dip), at.action.top, more_right, at.action.bottom};
            buttons_left = at.more.left;
        }
        // Text stops a full grid step before the buttons (4 DIP of it is the ring).
        const int text_right = std::max(left + 1, buttons_left - scale.px(row_padding_dip));
        const int line1 = top + scale.px(row_padding_dip / 2);
        const int line2 = line1 + scale.px(line_height_dip);
        at.name = {left, line1, text_right, line2};
        const int dot_top = line2 + (scale.px(line_height_dip) - scale.px(dot_dip)) / 2;
        at.dot = {left, dot_top, left + scale.px(dot_dip), dot_top + scale.px(dot_dip)};
        const int status_left = at.dot.right + scale.px(ui::grid_dip);
        at.status = {status_left, line2, std::min(text_right, status_left + scale.px(status_width_dip)),
                     line2 + scale.px(line_height_dip)};
        const int detail_left = at.status.right + scale.px(ui::grid_dip);
        at.detail = {std::min(detail_left, text_right - 1), line2, text_right, line2 + scale.px(line_height_dip)};
        result.rows.push_back(at);
        top = at.row.bottom;
    }
    result.height = top;
    return result;
}

RECT layout_header_more(const Scale scale, const int client_width) {
    const int right = std::max(scale.px(margin_dip + header_more_dip), client_width - scale.px(margin_dip));
    return {right - scale.px(header_more_dip), scale.px(tab_top_dip), right, scale.px(tab_top_dip + tab_height_dip)};
}

std::vector<AppCommand> app_menu_items() { return {AppCommand::version, AppCommand::open_logs, AppCommand::auto_update}; }

Str app_command_label(const AppCommand command) {
    switch (command) {
    case AppCommand::version: return Str::app_menu_version;
    case AppCommand::open_logs: return Str::app_menu_logs;
    case AppCommand::auto_update: return Str::update_auto_check;
    }
    return Str::app_menu_version;
}

UpdateBannerLayout layout_update_banner(const Scale scale, const int client_width) {
    UpdateBannerLayout out;
    const int top = scale.px(viewport_top_dip);
    out.card = {scale.px(margin_dip), top, std::max(scale.px(margin_dip), client_width - scale.px(margin_dip)),
                top + scale.px(banner_height_dip)};
    const int pad = scale.px(banner_padding_dip);
    const int button_top = top + (scale.px(banner_height_dip) - scale.px(action_height_dip)) / 2;
    const int button_bottom = button_top + scale.px(action_height_dip);
    out.skip = {out.card.right - pad - scale.px(banner_skip_dip), button_top, out.card.right - pad, button_bottom};
    out.download = {out.skip.left - scale.px(ui::grid_dip) - scale.px(banner_download_dip), button_top,
                    out.skip.left - scale.px(ui::grid_dip), button_bottom};
    out.text = {out.card.left + pad, top + scale.px(ui::grid_dip), out.download.left - pad,
                out.card.bottom - scale.px(ui::grid_dip)};
    return out;
}

TabLayout layout_tabs(const Scale scale) {
    const int top = scale.px(tab_top_dip), bottom = scale.px(tab_top_dip + tab_height_dip);
    const int first = scale.px(margin_dip);
    const int second = scale.px(margin_dip + tab_width_dip + tab_gap_dip);
    return {{first, top, first + scale.px(tab_width_dip), bottom},
            {second, top, second + scale.px(tab_width_dip), bottom}};
}

std::wstring ellipsize(const HDC dc, const HFONT font, const std::wstring_view text, const int width) {
    if (ui::measure_text(dc, font, text).cx <= width) return std::wstring(text);
    constexpr std::wstring_view ellipsis = L"\u2026";
    // Longest prefix that still fits with the ellipsis (binary search on
    // the prefix length; never splits a surrogate pair).
    std::size_t low = 0, high = text.size();
    while (low < high) {
        const auto mid = (low + high + 1) / 2;
        std::wstring candidate(text.substr(0, mid));
        candidate += ellipsis;
        if (ui::measure_text(dc, font, candidate).cx <= width)
            low = mid;
        else
            high = mid - 1;
    }
    if (low > 0 && IS_HIGH_SURROGATE(text[low - 1])) --low;
    std::wstring shown(text.substr(0, low));
    shown += ellipsis;
    return shown;
}

HFONT row_name_font(const Scale scale) { return ui::font(scale, 14, FW_SEMIBOLD); }
HFONT row_small_font(const Scale scale) { return ui::font(scale, ui::FontRole::caption); }

std::wstring_view status_label(const DeviceRow::State state, const ui::Language language) {
    return ui::text(status_key(state), language);
}

void draw_device_rows(const HDC dc, const std::vector<DeviceRow>& rows, const LayoutResult& layout, const POINT origin,
                      const Scale scale, const ui::Theme& theme) {
    const auto name_font = row_name_font(scale);
    const auto small_font = row_small_font(scale);
    for (std::size_t i = 0; i < rows.size() && i < layout.rows.size(); ++i) {
        const auto& row = rows[i];
        const auto& at = layout.rows[i];
        if (i > 0) {
            const RECT divider{origin.x + at.row.left + scale.px(row_padding_dip), origin.y + at.row.top,
                               origin.x + at.row.right - scale.px(row_padding_dip), origin.y + at.row.top + 1};
            fill(dc, divider, theme.border);
        }
        const auto name_box = offset(at.name, origin.x, origin.y);
        ui::draw_text(dc, name_box, ellipsize(dc, name_font, row.name, name_box.right - name_box.left), name_font,
                      theme.text);
        ui::draw_status_dot(dc, offset(at.dot, origin.x, origin.y), dot_color(row.state, theme));
        ui::draw_text(dc, offset(at.status, origin.x, origin.y), ui::text(status_key(row.state)), small_font,
                      status_text_color(row.state, theme));
        ui::draw_text(dc, offset(at.detail, origin.x, origin.y), row.detail, small_font, theme.muted);
    }
}

AppNames production_app_names() { return {L"Local\\LanPilot.App", app_window_class}; }

UINT activation_message() {
    static const UINT message = RegisterWindowMessageW(L"LanPilot.App.Activate.v1");
    return message;
}

bool acquire_single_instance(const AppNames& names, const bool activate_existing, HANDLE* mutex, bool* failed,
                             bool* signalled) {
    if (failed) *failed = false;
    if (signalled) *signalled = false;
    if (mutex) *mutex = nullptr;
    const auto handle = CreateMutexW(nullptr, FALSE, names.mutex.c_str());
    // A mutex that cannot be created (e.g. squatted with a hostile DACL):
    // fail closed, no second UI.
    if (!handle) {
        if (failed) *failed = true;
        return false;
    }
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(handle);
        if (activate_existing) {
            const bool sent = signal_existing_instance(names.window_class);
            if (signalled) *signalled = sent;
        }
        return false;
    }
    if (mutex)
        *mutex = handle;
    else
        CloseHandle(handle);
    return true;
}

// ---- the window ---------------------------------------------------------------

namespace {
// One update check, shared by the window and its worker thread. The worker
// posts update_result_message to `target` only while it is set; the window
// clears it (under the lock) before it is destroyed, so a check that
// outlives the window touches nothing of it.
struct UpdateJob {
    std::mutex mutex;
    HWND target{};
    std::optional<Version> latest;
    bool fetched{};  // GitHub answered 200 within the caps
    bool finished{};
};
}  // namespace

struct AppWindow::State {
    Options options;
    HWND window{};
    HWND tabs[2]{};
    HWND more{};     // I3: the window's ⋯, right of the tabs
    HWND version{};  // I3: "LanPilot 版本 x.y.z", shown once 版本 is chosen
    bool version_shown{};
    // Below the tabs: the scrolled content (WS_EX_CONTROLPARENT, so dialog
    // navigation walks into it after the tabs).
    HWND viewport{};
    std::unique_ptr<ConnectTab> connect;
    std::unique_ptr<HostTab> host;
    int scroll{};
    int content{};
    Tab tab{Tab::connect};
    ui::Theme theme{ui::Theme::current()};
    int activations{};
    bool controlled{};
    std::wstring controlled_name;
    HICON icon_normal{}, icon_controlled{}, icon_large{};
    bool tray_added{};
    bool quiet_destroy{};
    UINT taskbar_created{RegisterWindowMessageW(L"TaskbarCreated")};
    ConsentRoute consent;  // Task 7: the tray menu's view of the consent prompt
    // Final fix wave I2, M7: a quit under way (see AppWindow::quit).
    bool quitting{};
    bool ending{};  // the session's 中斷 was sent; its end notice is awaited
    std::chrono::steady_clock::time_point end_sent{};
    // The update reminder (update_check.hpp).
    HWND banner_text{}, banner_download{}, banner_skip{};
    UpdateSettings update_settings;
    std::filesystem::path update_file;  // empty: the settings stay in memory (a probe)
    UpdateFetch update_fetch;           // empty: never checks (a probe without one)
    std::optional<Version> update_current;
    std::optional<Version> update_latest;  // the newest release a check named
    std::optional<std::chrono::system_clock::time_point> update_failed_at;  // the last check got no answer
    std::optional<Version> update_shown;   // the banner's version (unset: no banner)
    std::shared_ptr<UpdateJob> update_job;  // the check in flight
    std::optional<std::chrono::milliseconds> update_next;
    int update_notices{};

    [[nodiscard]] Scale scale() const { return Scale::for_window(window); }

    [[nodiscard]] std::chrono::system_clock::time_point now() const {
        return options.clock ? options.clock() : std::chrono::system_clock::now();
    }

    void save_update_settings_now() const {
        if (!update_file.empty()) static_cast<void>(save_update_settings(update_file, update_settings));
    }

    // The next update_tick, `wait` from now; none while checks are off.
    void schedule_update(const std::chrono::milliseconds wait) {
        if (!window) return;
        if (!update_settings.enabled || !update_fetch) {
            KillTimer(window, update_timer_id);
            update_next.reset();
            return;
        }
        update_next = wait;
        // A probe drives update_tick itself (its pumps never fire a check).
        if (!options.probe)
            SetTimer(window, update_timer_id, static_cast<UINT>(std::clamp<long long>(wait.count(), 1, 0x7FFFFFFF)),
                     nullptr);
    }

    // On the worker: the fetch and the scan of what it returned. The window
    // only hears of it through update_result_message, and only while it
    // lives (the job's target is cleared, under its lock, before it goes).
    void start_update_check() {
        if (!window || !update_settings.enabled || !update_fetch || update_job) return;
        update_settings.last_check = now();
        save_update_settings_now();
        auto job = std::make_shared<UpdateJob>();
        job->target = window;
        try {
            platform::windows::start_detached([job, fetch = update_fetch] {
                std::optional<Version> latest;
                bool fetched = false;
                try {
                    if (const auto body = fetch()) {
                        fetched = true;
                        latest = latest_release_version(*body);
                    }
                } catch (...) {
                    latest.reset();
                }
                const std::lock_guard lock(job->mutex);
                job->latest = latest;
                job->fetched = fetched;
                job->finished = true;
                if (job->target) PostMessageW(job->target, update_result_message, 0, 0);
            });
            update_job = std::move(job);
        } catch (const std::exception&) {
            update_job.reset();
        }
    }

    void forget_update_job() {
        if (!update_job) return;
        const std::lock_guard lock(update_job->mutex);
        update_job->target = nullptr;
    }

    void finish_update_check() {
        if (!update_job) return;
        std::optional<Version> latest;
        bool fetched = false;
        {
            const std::lock_guard lock(update_job->mutex);
            if (!update_job->finished) return;
            latest = update_job->latest;
            fetched = update_job->fetched;
        }
        if (fetched)
            update_failed_at.reset();
        else
            update_failed_at = now();
        update_job.reset();
        if (!update_settings.enabled) return;  // turned off meanwhile: the answer is dropped
        if (latest) update_latest = latest;
        show_update();
    }

    // The banner for the newest release when it is worth showing, and the
    // one tray notice for that version.
    void show_update() {
        const bool worth = update_current && update_worth_showing(update_latest, *update_current, update_settings);
        const auto shown = worth ? update_latest : std::nullopt;
        if (shown != update_shown) {
            // The keyboard focus never stays on a banner control that goes away.
            const HWND focused = GetFocus();
            if (!shown && focused && (focused == banner_download || focused == banner_skip) && tabs[0])
                SetFocus(tabs[tab == Tab::connect ? 0 : 1]);
            update_shown = shown;
            if (banner_text && update_shown)
                SetWindowTextW(banner_text, ui::format(Str::update_available, version_text(*update_shown)).c_str());
            layout_children();
            redraw();
            if (banner_text)
                NotifyWinEvent(update_shown ? EVENT_OBJECT_SHOW : EVENT_OBJECT_HIDE, banner_text, OBJID_WINDOW,
                               CHILDID_SELF);
        }
        // Recorded only once it can be shown: without a tray icon yet (no
        // Explorer) the notice waits for a later check instead of being lost.
        if (worth && update_settings.notified != update_latest && (options.probe || tray_added)) {
            update_settings.notified = update_latest;
            save_update_settings_now();
            notify_update(*update_latest);
        }
    }

    void notify_update(const Version& release) {
        ++update_notices;
        if (options.probe || !window || !tray_added) return;
        NOTIFYICONDATAW data{};
        data.cbSize = sizeof(data);
        data.hWnd = window;
        data.uID = tray_icon_id;
        data.uFlags = NIF_INFO;
        data.dwInfoFlags = NIIF_INFO | NIIF_RESPECT_QUIET_TIME;
        wcsncpy_s(data.szInfoTitle, std::size(data.szInfoTitle), std::wstring(ui::text(Str::app_title)).c_str(),
                  _TRUNCATE);
        wcsncpy_s(data.szInfo, std::size(data.szInfo), ui::format(Str::update_available, version_text(release)).c_str(),
                  _TRUNCATE);
        Shell_NotifyIconW(NIM_MODIFY, &data);
    }

    // 下載 opens the release page built from the validated version; 略過這個版本
    // hides that version for good (a later one shows again).
    void banner_command(const bool download) {
        if (!update_shown) return;
        if (download) {
            const auto url = release_page_url(*update_shown);
            if (options.open_url)
                options.open_url(url);
            else if (!options.probe)
                ShellExecuteW(window, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            return;
        }
        update_settings.skipped = update_shown;
        save_update_settings_now();
        show_update();
    }

    void name_banner() {
        if (banner_download) SetWindowTextW(banner_download, std::wstring(ui::text(Str::update_download)).c_str());
        if (banner_skip) SetWindowTextW(banner_skip, std::wstring(ui::text(Str::update_skip)).c_str());
        if (banner_text && update_shown)
            SetWindowTextW(banner_text, ui::format(Str::update_available, version_text(*update_shown)).c_str());
    }

    // The window's own surface: the background, and the banner's card.
    void paint_frame(const HDC dc, const RECT& client) const {
        fill(dc, client, theme.background);
        if (update_shown) ui::draw_card(dc, layout_update_banner(scale(), client.right).card, theme, scale());
    }

    void build_icons() {
        for (auto* icon : {&icon_normal, &icon_controlled, &icon_large})
            if (*icon) DestroyIcon(std::exchange(*icon, nullptr));
        const UINT dpi = scale().dpi;
        const int icon_px = GetSystemMetricsForDpi(SM_CXSMICON, dpi);
        icon_normal = make_tray_icon(false, theme, icon_px);
        icon_controlled = make_tray_icon(true, theme, icon_px);
        icon_large = make_tray_icon(false, theme, GetSystemMetricsForDpi(SM_CXICON, dpi));
        if (window) {
            SendMessageW(window, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(icon_normal));
            SendMessageW(window, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(icon_large));
        }
    }

    void tray_icon(const DWORD action) {
        if (!window) return;
        NOTIFYICONDATAW data{};
        data.cbSize = sizeof(data);
        data.hWnd = window;
        data.uID = tray_icon_id;
        if (action == NIM_DELETE) {
            if (tray_added) Shell_NotifyIconW(NIM_DELETE, &data);
            tray_added = false;
            return;
        }
        if (options.probe) return;  // the probe never touches the notification area
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        data.uCallbackMessage = tray_callback;
        data.hIcon = controlled ? icon_controlled : icon_normal;
        const auto tip = controlled ? ui::format(Str::controlled_bar, controlled_name)
                                    : std::wstring(ui::text(Str::app_title));
        wcsncpy_s(data.szTip, std::size(data.szTip), tip.c_str(), _TRUNCATE);
        if (action == NIM_ADD || !tray_added) {
            tray_added = Shell_NotifyIconW(NIM_ADD, &data) != FALSE;
            if (tray_added) {
                data.uVersion = NOTIFYICON_VERSION_4;
                Shell_NotifyIconW(NIM_SETVERSION, &data);
            }
        } else {
            Shell_NotifyIconW(NIM_MODIFY, &data);
        }
    }

    [[nodiscard]] RECT viewport_client() const {
        RECT client{};
        if (viewport) GetClientRect(viewport, &client);
        return client;
    }

    // The selected tab says so to assistive technology: its accessible name
    // (window text) is "連到其他電腦（已選取）"; the content pane is named after it.
    void name_tabs() {
        for (const auto& [index, key, which] : {std::tuple{0, Str::tab_connect, Tab::connect},
                                                std::tuple{1, Str::tab_this, Tab::this_pc}}) {
            const auto name = tab == which ? ui::format(Str::tab_selected, ui::text(key)) : std::wstring(ui::text(key));
            if (tabs[index]) SetWindowTextW(tabs[index], name.c_str());
        }
        if (viewport)
            SetWindowTextW(viewport, std::wstring(ui::text(tab == Tab::connect ? Str::tab_connect : Str::tab_this)).c_str());
    }

    void layout_children() {
        const auto s = scale();
        const int room = s.px(focus_room_dip);
        const auto tabs_at = layout_tabs(s);
        for (const auto& [handle, rect] : {std::pair{tabs[0], tabs_at.connect}, std::pair{tabs[1], tabs_at.this_pc}}) {
            const auto outer = grown(rect, room);
            SetWindowPos(handle, nullptr, outer.left, outer.top, outer.right - outer.left, outer.bottom - outer.top,
                         SWP_NOZORDER | SWP_NOACTIVATE);
        }
        RECT client{};
        GetClientRect(window, &client);
        if (more) {
            const auto outer = grown(layout_header_more(s, client.right), room);
            SetWindowPos(more, nullptr, outer.left, outer.top, outer.right - outer.left, outer.bottom - outer.top,
                         SWP_NOZORDER | SWP_NOACTIVATE);
        }
        // The update banner, when there is one, sits between the tabs and the content.
        const auto banner = layout_update_banner(s, client.right);
        const bool banner_shown = update_shown.has_value();
        for (const auto& [handle, rect, ringed] :
             {std::tuple{banner_text, banner.text, false}, std::tuple{banner_download, banner.download, true},
              std::tuple{banner_skip, banner.skip, true}}) {
            if (!handle) continue;
            const auto outer = ringed ? grown(rect, room) : rect;
            SetWindowPos(handle, nullptr, outer.left, outer.top, std::max(1L, outer.right - outer.left),
                         std::max(1L, outer.bottom - outer.top), SWP_NOZORDER | SWP_NOACTIVATE);
            ShowWindow(handle, banner_shown ? SW_SHOWNA : SW_HIDE);
        }
        const int top = s.px(viewport_top_dip) + (banner_shown ? s.px(banner_height_dip + banner_gap_dip) : 0);
        const int footer = version_shown ? s.px(version_line_dip) : 0;
        if (version) {
            SetWindowPos(version, nullptr, s.px(margin_dip), client.bottom - footer, std::max(1L, client.right - 2 * s.px(margin_dip)),
                         std::max(1, footer), SWP_NOZORDER | SWP_NOACTIVATE);
            ShowWindow(version, version_shown ? SW_SHOWNA : SW_HIDE);
        }
        if (viewport)
            SetWindowPos(viewport, nullptr, 0, top, client.right,
                         std::max(0, static_cast<int>(client.bottom) - top - footer), SWP_NOZORDER | SWP_NOACTIVATE);
        layout_content();
    }

    // Lays the content out at the current scroll offset (clamped to the
    // content) and updates the scroll bar, which always shows so the content
    // width never changes under the user.
    void layout_content() {
        if (!viewport) return;
        const auto s = scale();
        // Follow-up (M2): not const. When the bar comes or goes the width
        // changes, and the second pass below reads the new client first.
        auto client = viewport_client();
        const auto lay_out = [&] {
            int height = 0;
            if (connect) {
                const int connect_height = connect->layout(s, client.right, scroll, tab == Tab::connect);
                if (tab == Tab::connect) height = connect_height;
            }
            if (host) {
                const int host_height = host->layout(s, client.right, scroll, tab == Tab::this_pc);
                if (tab == Tab::this_pc) height = host_height;
            }
            return height;
        };
        content = lay_out();
        const int clamped = clamp_scroll(scroll, content, client.bottom);
        if (clamped != scroll) {
            scroll = clamped;
            static_cast<void>(lay_out());
        }
        // Final fix wave M2: the scroll bar shows only when the content is taller
        // than the view; when it comes or goes the width changes, so the
        // content is laid out again for the new width (once).
        const auto set_bar = [&] {
            SCROLLINFO info{};
            info.cbSize = sizeof(info);
            info.fMask = SIF_ALL;
            info.nMax = std::max(0, content - 1);
            info.nPage = static_cast<UINT>(std::max(0L, viewport_client().bottom));
            info.nPos = scroll;
            SetScrollInfo(viewport, SB_VERT, &info, TRUE);
        };
        set_bar();
        if (const auto now = viewport_client(); now.right != client.right) {
            client = now;
            content = lay_out();
            scroll = clamp_scroll(scroll, content, client.bottom);
            static_cast<void>(lay_out());
            set_bar();
        }
    }

    void scroll_to(const int offset) {
        const int next = clamp_scroll(offset, content, viewport_client().bottom);
        if (next == scroll) return;
        scroll = next;
        layout_content();
        if (viewport) InvalidateRect(viewport, nullptr, FALSE);
    }

    void paint_viewport(const HDC dc, const RECT& client) const {
        fill(dc, client, theme.background);
        const auto s = scale();
        if (tab == Tab::this_pc) {
            if (host) host->paint(dc, s, theme, client.right, scroll);
            return;
        }
        if (connect) connect->paint(dc, s, theme, client.right, scroll);
    }

    void draw_tab(const DRAWITEMSTRUCT& item) const {
        const auto s = scale();
        const auto id = static_cast<int>(item.CtlID);
        if (id == version_id) {  // I3: the 版本 line (its window text)
            fill(item.hDC, item.rcItem, theme.background);
            ui::draw_text(item.hDC, item.rcItem, window_text_of(item.hwndItem), ui::font(s, ui::FontRole::caption), theme.muted);
            return;
        }
        if (id == banner_text_id) {  // the update banner's 「有新版本 X.Y.Z」 (its window text)
            fill(item.hDC, item.rcItem, theme.surface);
            ui::draw_text(item.hDC, item.rcItem, window_text_of(item.hwndItem), ui::font(s, 14, FW_SEMIBOLD), theme.text);
            return;
        }
        if (id == banner_download_id || id == banner_skip_id) {  // 下載 / 略過這個版本, on the card
            fill(item.hDC, item.rcItem, theme.surface);
            RECT visual = item.rcItem;
            InflateRect(&visual, -s.px(focus_room_dip), -s.px(focus_room_dip));
            ui::draw_button(item.hDC, visual, window_text_of(item.hwndItem),
                            id == banner_download_id ? ui::ButtonKind::primary : ui::ButtonKind::secondary,
                            {.hot = false,
                             .pressed = (item.itemState & ODS_SELECTED) != 0,
                             .disabled = (item.itemState & ODS_DISABLED) != 0,
                             .focused = (item.itemState & ODS_FOCUS) != 0 && (item.itemState & ODS_NOFOCUSRECT) == 0},
                            theme, s);
            return;
        }
        if (id == header_more_id) {  // I3: the window's ⋯
            fill(item.hDC, item.rcItem, theme.background);
            RECT visual = item.rcItem;
            InflateRect(&visual, -s.px(focus_room_dip), -s.px(focus_room_dip));
            ui::draw_button(item.hDC, visual, ui::text(Str::row_more), ui::ButtonKind::secondary,
                            {.hot = false,
                             .pressed = (item.itemState & ODS_SELECTED) != 0,
                             .disabled = (item.itemState & ODS_DISABLED) != 0,
                             .focused = (item.itemState & ODS_FOCUS) != 0 && (item.itemState & ODS_NOFOCUSRECT) == 0},
                            theme, s);
            return;
        }
        const auto label = ui::text(id == tab_connect_id ? Str::tab_connect : Str::tab_this);
        fill(item.hDC, item.rcItem, theme.background);
        RECT visual = item.rcItem;
        InflateRect(&visual, -s.px(focus_room_dip), -s.px(focus_room_dip));
        const bool selected_tab = (id == tab_connect_id && tab == Tab::connect) ||
                                  (id == tab_this_id && tab == Tab::this_pc);
        const auto kind = selected_tab ? ui::ButtonKind::primary : ui::ButtonKind::secondary;
        const ui::ButtonState state{.hot = false,
                                    .pressed = (item.itemState & ODS_SELECTED) != 0,
                                    .disabled = (item.itemState & ODS_DISABLED) != 0,
                                    .focused = (item.itemState & ODS_FOCUS) != 0 &&
                                               (item.itemState & ODS_NOFOCUSRECT) == 0};
        ui::draw_button(item.hDC, visual, label, kind, state, theme, s);
    }

    void redraw() const {
        if (window) RedrawWindow(window, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
    }
};

AppWindow::AppWindow(Options options) : state_(std::make_unique<State>()) {
    state_->options = std::move(options);
    const auto instance = GetModuleHandleW(nullptr);
    WNDCLASSEXW type{};
    type.cbSize = sizeof(type);
    type.lpfnWndProc = [](const HWND window, const UINT message, const WPARAM wparam,
                          const LPARAM lparam) -> LRESULT {
        if (message == WM_NCCREATE) {
            auto* self = static_cast<AppWindow*>(reinterpret_cast<CREATESTRUCTW*>(lparam)->lpCreateParams);
            SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
            self->state_->window = window;
        }
        auto* self = reinterpret_cast<AppWindow*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        if (!self) return DefWindowProcW(window, message, wparam, lparam);
        auto& state = *self->state_;
        if (message == activation_message()) {
            self->activate();
            return 0;
        }
        if (message == app_quit_message()) {
            // Task 6: an update (setup.cpp) or the uninstaller asks the
            // running app to quit (request_app_quit), as 結束 LanPilot does,
            // so it can replace the runtime instead of failing on files in
            // use. I2: through the same quit (a session ends first).
            self->quit();
            return 0;
        }
        if (message == update_result_message) {
            state.finish_update_check();
            return 0;
        }
        if (message == state.taskbar_created && state.taskbar_created != 0) {
            state.tray_added = false;
            state.tray_icon(NIM_ADD);
            return 0;
        }
        switch (message) {
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT paint{};
            const auto dc = BeginPaint(window, &paint);
            RECT client{};
            GetClientRect(window, &client);
            const auto buffer_dc = CreateCompatibleDC(dc);
            const auto bitmap = CreateCompatibleBitmap(dc, std::max(1L, client.right), std::max(1L, client.bottom));
            const auto old = SelectObject(buffer_dc, bitmap);
            state.paint_frame(buffer_dc, client);  // the tabs, banner controls and content are children
            BitBlt(dc, 0, 0, client.right, client.bottom, buffer_dc, 0, 0, SRCCOPY);
            SelectObject(buffer_dc, old);
            DeleteObject(bitmap);
            DeleteDC(buffer_dc);
            EndPaint(window, &paint);
            return 0;
        }
        case WM_PRINTCLIENT: {  // --render-screens (Task 7)
            RECT client{};
            GetClientRect(window, &client);
            state.paint_frame(reinterpret_cast<HDC>(wparam), client);
            return 0;
        }
        case WM_DRAWITEM:
            state.draw_tab(*reinterpret_cast<const DRAWITEMSTRUCT*>(lparam));
            return TRUE;
        case WM_MOUSEWHEEL:
            // The wheel scrolls the content wherever the pointer is.
            if (state.viewport) return SendMessageW(state.viewport, message, wparam, lparam);
            return 0;
        case WM_SIZE:
            state.layout_children();
            InvalidateRect(window, nullptr, FALSE);
            return 0;
        case WM_GETMINMAXINFO: {
            const auto s = state.scale();
            RECT frame{0, 0, s.px(ui::min_window_width_dip), s.px(ui::min_window_height_dip)};
            AdjustWindowRectExForDpi(&frame, static_cast<DWORD>(GetWindowLongPtrW(window, GWL_STYLE)), FALSE,
                                     static_cast<DWORD>(GetWindowLongPtrW(window, GWL_EXSTYLE)), s.dpi);
            auto* limits = reinterpret_cast<MINMAXINFO*>(lparam);
            limits->ptMinTrackSize = {frame.right - frame.left, frame.bottom - frame.top};
            return 0;
        }
        case WM_DPICHANGED: {
            const auto* suggested = reinterpret_cast<const RECT*>(lparam);
            SetWindowPos(window, nullptr, suggested->left, suggested->top, suggested->right - suggested->left,
                         suggested->bottom - suggested->top, SWP_NOZORDER | SWP_NOACTIVATE);
            self->refresh();
            return 0;
        }
        case WM_SETTINGCHANGE:
            if (ui::is_theme_change(message, lparam)) self->refresh();
            return DefWindowProcW(window, message, wparam, lparam);
        case WM_COMMAND: {
            const int id = LOWORD(wparam);
            if (id == tab_connect_id) self->show_tab(Tab::connect);
            else if (id == tab_this_id) self->show_tab(Tab::this_pc);
            // I3: only a click (or Space) on the ⋯ itself opens its menu.
            else if (id == header_more_id && HIWORD(wparam) == BN_CLICKED && reinterpret_cast<HWND>(lparam) == state.more &&
                     state.more)
                self->show_app_menu();
            // The update banner: only a click (or Space) on its own buttons acts.
            else if (HIWORD(wparam) == BN_CLICKED && lparam != 0 &&
                     ((id == banner_download_id && reinterpret_cast<HWND>(lparam) == state.banner_download) ||
                      (id == banner_skip_id && reinterpret_cast<HWND>(lparam) == state.banner_skip)))
                state.banner_command(id == banner_download_id);
            // Nothing else acts here: IDOK (Enter) included. The content's
            // controls report to the content window (ConnectTab::handle).
            return 0;
        }
        case tray_callback:
            switch (LOWORD(lparam)) {
            case NIN_SELECT:
            case NIN_KEYSELECT:
            case WM_LBUTTONDBLCLK:
            case NIN_BALLOONUSERCLICK:  // the update notice
                self->activate();
                break;
            case WM_CONTEXTMENU: {
                const auto menu = CreatePopupMenu();
                if (!menu) break;
                // Task 7: 回應連線要求 heads the menu while a consent prompt
                // is open (a keyboard user's way to it: Win+B, the icon,
                // Shift+F10 or the menu key, Enter).
                for (const auto& item : self->tray_menu()) {
                    const auto id = static_cast<UINT>(item.command);
                    if (item.command == TrayCommand::separator) {
                        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                        continue;
                    }
                    AppendMenuW(menu, MF_STRING, id, std::wstring(ui::text(item.label)).c_str());
                    if (item.is_default) SetMenuDefaultItem(menu, id, FALSE);
                }
                // The menu must own the foreground so it closes on an outside
                // click; it also lets 回應連線要求 hand the foreground on.
                SetForegroundWindow(window);
                const auto choice = TrackPopupMenuEx(
                    menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_BOTTOMALIGN,
                    static_cast<short>(LOWORD(wparam)), static_cast<short>(HIWORD(wparam)), window, nullptr);
                PostMessageW(window, WM_NULL, 0, 0);
                DestroyMenu(menu);
                if (choice > 0) self->tray_command(static_cast<TrayCommand>(choice));  // may destroy the window
                break;
            }
            default:
                break;
            }
            return 0;
        case WM_CLOSE:
            // The close button hides the window to the tray; it never quits.
            ShowWindow(window, SW_HIDE);
            return 0;
        case WM_QUERYENDSESSION:
            return TRUE;
        case WM_TIMER:
            if (wparam == quit_timer_id) {
                self->quit();
                return 0;
            }
            if (wparam == update_timer_id) {
                KillTimer(window, update_timer_id);
                self->update_tick();
                return 0;
            }
            return DefWindowProcW(window, message, wparam, lparam);
        case WM_DESTROY:
            // A check still in flight never posts to this window again.
            state.forget_update_job();
            KillTimer(window, update_timer_id);
            state.tray_icon(NIM_DELETE);
            if (!state.options.probe && !state.quiet_destroy) PostQuitMessage(0);
            return 0;
        case WM_NCDESTROY:
            state.window = nullptr;
            SetWindowLongPtrW(window, GWLP_USERDATA, 0);
            return DefWindowProcW(window, message, wparam, lparam);
        default:
            return DefWindowProcW(window, message, wparam, lparam);
        }
    };
    type.hInstance = instance;
    type.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    type.lpszClassName = state_->options.window_class.c_str();
    if (!RegisterClassExW(&type) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return;
    const auto title = std::wstring(ui::text(Str::app_title));
    const auto window = CreateWindowExW(WS_EX_CONTROLPARENT, state_->options.window_class.c_str(), title.c_str(),
                                        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT, CW_USEDEFAULT,
                                        CW_USEDEFAULT, CW_USEDEFAULT, nullptr, nullptr, instance, this);
    if (!window) return;
    auto& state = *state_;
    const auto s = state.scale();
    RECT frame{0, 0, s.px(initial_width_dip), s.px(initial_height_dip)};
    AdjustWindowRectExForDpi(&frame, WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, FALSE, WS_EX_CONTROLPARENT, s.dpi);
    SetWindowPos(window, nullptr, 0, 0, frame.right - frame.left, frame.bottom - frame.top,
                 SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    // Creation order is the tab order: the tabs, then the content (its own
    // controls in visual order).
    for (const auto& [index, id, key] : {std::tuple{0, tab_connect_id, Str::tab_connect},
                                         std::tuple{1, tab_this_id, Str::tab_this}}) {
        state.tabs[index] = CreateWindowExW(0, L"BUTTON", std::wstring(ui::text(key)).c_str(),
                                            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW, 0, 0, 1, 1, window,
                                            reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance, nullptr);
    }
    // I3: the window's ⋯ (after the tabs in the tab order) and the 版本 line.
    state.more = CreateWindowExW(0, L"BUTTON", std::wstring(ui::text(Str::app_more_name)).c_str(),
                                 WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW, 0, 0, 1, 1, window,
                                 reinterpret_cast<HMENU>(static_cast<INT_PTR>(header_more_id)), instance, nullptr);
    state.version = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | SS_OWNERDRAW | SS_NOPREFIX, 0, 0, 1, 1, window,
                                    reinterpret_cast<HMENU>(static_cast<INT_PTR>(version_id)), instance, nullptr);
    // The update banner (hidden until a newer release is found): its text,
    // then 下載 and 略過這個版本, after the ⋯ and before the content in the tab order.
    state.banner_text = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | SS_OWNERDRAW | SS_NOPREFIX, 0, 0, 1, 1, window,
                                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(banner_text_id)), instance, nullptr);
    for (const auto& [handle, id] : {std::pair{&state.banner_download, banner_download_id},
                                     std::pair{&state.banner_skip, banner_skip_id}})
        *handle = CreateWindowExW(0, L"BUTTON", L"", WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, 0, 0, 1, 1, window,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance, nullptr);
    state.name_banner();
    WNDCLASSEXW content{};
    content.cbSize = sizeof(content);
    content.lpfnWndProc = [](const HWND pane, const UINT message, const WPARAM wparam, const LPARAM lparam) -> LRESULT {
        if (message == WM_NCCREATE)
            SetWindowLongPtrW(pane, GWLP_USERDATA,
                              reinterpret_cast<LONG_PTR>(reinterpret_cast<CREATESTRUCTW*>(lparam)->lpCreateParams));
        auto* owner = reinterpret_cast<State*>(GetWindowLongPtrW(pane, GWLP_USERDATA));
        if (!owner) return DefWindowProcW(pane, message, wparam, lparam);
        auto& view = *owner;
        const auto scale = view.scale();
        switch (message) {
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT paint{};
            const auto dc = BeginPaint(pane, &paint);
            RECT client{};
            GetClientRect(pane, &client);
            const auto buffer_dc = CreateCompatibleDC(dc);
            const auto bitmap = CreateCompatibleBitmap(dc, std::max(1L, client.right), std::max(1L, client.bottom));
            const auto old = SelectObject(buffer_dc, bitmap);
            view.paint_viewport(buffer_dc, client);
            BitBlt(dc, 0, 0, client.right, client.bottom, buffer_dc, 0, 0, SRCCOPY);
            SelectObject(buffer_dc, old);
            DeleteObject(bitmap);
            DeleteDC(buffer_dc);
            EndPaint(pane, &paint);
            return 0;
        }
        case WM_PRINTCLIENT: {  // --render-screens (Task 7)
            RECT client{};
            GetClientRect(pane, &client);
            view.paint_viewport(reinterpret_cast<HDC>(wparam), client);
            return 0;
        }
        case WM_DRAWITEM: {
            const auto& item = *reinterpret_cast<const DRAWITEMSTRUCT*>(lparam);
            if (!(view.connect && view.connect->draw_item(item, scale, view.theme)) && view.host)
                view.host->draw_item(item, scale, view.theme);
            return TRUE;
        }
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLOREDIT: {
            // The panel's label and address field on the card.
            const auto dc = reinterpret_cast<HDC>(wparam);
            SetTextColor(dc, view.theme.text);
            SetBkColor(dc, view.theme.surface);
            SetDCBrushColor(dc, view.theme.surface);
            return reinterpret_cast<LRESULT>(GetStockObject(DC_BRUSH));
        }
        case WM_VSCROLL: {
            SCROLLINFO info{};
            info.cbSize = sizeof(info);
            info.fMask = SIF_ALL;
            GetScrollInfo(pane, SB_VERT, &info);
            const int page = std::max(scale.px(line_scroll_dip), static_cast<int>(info.nPage) - scale.px(line_scroll_dip));
            int next = view.scroll;
            switch (LOWORD(wparam)) {
            case SB_LINEUP: next -= scale.px(line_scroll_dip); break;
            case SB_LINEDOWN: next += scale.px(line_scroll_dip); break;
            case SB_PAGEUP: next -= page; break;
            case SB_PAGEDOWN: next += page; break;
            case SB_THUMBTRACK:
            case SB_THUMBPOSITION: next = info.nTrackPos; break;
            case SB_TOP: next = 0; break;
            case SB_BOTTOM: next = view.content; break;
            default: break;
            }
            view.scroll_to(next);
            return 0;
        }
        case WM_MOUSEWHEEL: {
            const int notches = GET_WHEEL_DELTA_WPARAM(wparam);
            view.scroll_to(view.scroll - MulDiv(notches, scale.px(line_scroll_dip), WHEEL_DELTA));
            return 0;
        }
        case WM_COMMAND:
            // A control that takes the keyboard focus scrolls into view.
            if (HIWORD(wparam) == BN_SETFOCUS || HIWORD(wparam) == EN_SETFOCUS) {
                const auto child = reinterpret_cast<HWND>(lparam);
                auto rect = view.connect ? view.connect->content_rect_of(child) : std::nullopt;
                if (!rect && view.host) rect = view.host->content_rect_of(child);
                if (rect)
                    view.scroll_to(scroll_into_view(view.scroll, *rect, view.viewport_client().bottom,
                                                     scale.px(ui::grid_dip)));
                return 0;
            }
            break;
        case WM_NCDESTROY:
            SetWindowLongPtrW(pane, GWLP_USERDATA, 0);
            return DefWindowProcW(pane, message, wparam, lparam);
        default:
            break;
        }
        LRESULT result{};
        if (view.connect && view.connect->handle(message, wparam, lparam, &result)) return result;
        if (view.host && view.host->handle(message, wparam, lparam, &result)) return result;
        return DefWindowProcW(pane, message, wparam, lparam);
    };
    content.hInstance = instance;
    content.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    const auto content_class = state.options.window_class + L".Content";
    content.lpszClassName = content_class.c_str();
    if (RegisterClassExW(&content) || GetLastError() == ERROR_CLASS_ALREADY_EXISTS)
        state.viewport = CreateWindowExW(WS_EX_CONTROLPARENT, content_class.c_str(), L"",
                                         WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_CLIPCHILDREN, 0, 0, 1, 1, window,
                                         nullptr, instance, &state);
    if (state.viewport)
        state.connect = std::make_unique<ConnectTab>(ConnectTab::Options{
            .viewport = state.viewport,
            .probe = state.options.probe,
            .data_root = state.options.data_root,
            .launcher = state.options.launcher,
            .engine = state.options.pairing_engine,
            .resolver = state.options.resolver,
            .hosts = {},    // hosts.json
            .forget_host = state.options.forget_host,  // default: rwn::viewer::forget_paired_host (I3)
            .visible = {},  // IsWindowVisible(viewport)
            // This computer: its addresses, and the device code the 這台電腦
            // tab read from the service (read-only), once it has.
            .local_identity =
                [&state] {
                    LocalIdentity self;
                    if (state.options.probe) return self;
                    try {
                        self.ipv4 = cached_this_computer_ipv4();
                    } catch (const std::exception&) {
                    }
                    if (state.host && state.host->state())
                        self.device_code = device_code_prefix(state.host->state()->device_code);
                    return self;
                },
            .changed =
                [&state] {
                    state.layout_content();
                    if (state.viewport) InvalidateRect(state.viewport, nullptr, FALSE);
                },
        });
    // Created after the connect tab: its controls follow in the tab order,
    // and only the selected tab's controls show.
    if (state.viewport)
        state.host = std::make_unique<HostTab>(HostTab::Options{
            .viewport = state.viewport,
            .probe = state.options.probe,
            .transport = state.options.host_transport,
            .install = state.options.host_install,
            .data_root = state.options.data_root,
            .addresses = state.options.host_addresses,
            .computer_name = state.options.computer_name,
            .active = [&state] { return state.tab == Tab::this_pc && state.window && IsWindowVisible(state.window); },
            .changed =
                [&state] {
                    state.layout_content();
                    if (state.viewport) InvalidateRect(state.viewport, nullptr, FALSE);
                },
        });
    apply_title_bar(window, state.theme.dark);
    apply_scroll_theme(state.viewport, state.theme.dark);  // M2
    state.build_icons();
    state.name_tabs();
    state.layout_children();
    if (state.connect) state.connect->refresh();
    state.tray_icon(NIM_ADD);
    // The update reminder: the settings of this app's data root (a probe
    // without one keeps them in memory), GitHub unless a probe injects its
    // own fetch (a probe without one never checks), first tick in 10 s.
    if (!state.options.data_root.empty())
        state.update_file = std::filesystem::path(state.options.data_root) / update_settings_file;
    else if (!state.options.probe)
        if (const auto root = default_data_root(); !root.empty()) state.update_file = root / update_settings_file;
    if (!state.update_file.empty()) state.update_settings = load_update_settings(state.update_file);
    state.update_current = parse_version(std::wstring_view(LANPILOT_APP_VERSION));
    if (state.options.update_fetch)
        state.update_fetch = state.options.update_fetch;
    else if (!state.options.probe)
        state.update_fetch = github_release_fetch(LANPILOT_APP_VERSION);
    state.schedule_update(update_first_delay);
}

AppWindow::~AppWindow() {
    auto& state = *state_;
    if (state.window && IsWindow(state.window)) {
        // Not a quit from the menu (e.g. the probe): no WM_QUIT for anyone.
        state.quiet_destroy = true;
        DestroyWindow(state.window);
    }
    for (auto* icon : {&state.icon_normal, &state.icon_controlled, &state.icon_large})
        if (*icon) DestroyIcon(*icon);
}

HWND AppWindow::window() const { return state_->window; }

void AppWindow::show_tab(const Tab tab) {
    auto& state = *state_;
    if (state.tab != tab) state.scroll = 0;
    state.tab = tab;
    state.name_tabs();
    state.layout_children();
    state.redraw();
    // R4.3: the tab shows what the service says now.
    if (tab == Tab::this_pc && state.host) state.host->refresh();
}

void AppWindow::refresh() {
    auto& state = *state_;
    state.theme = ui::Theme::current();
    if (state.window) apply_title_bar(state.window, state.theme.dark);
    state.build_icons();
    state.tray_icon(NIM_MODIFY);
    apply_scroll_theme(state.viewport, state.theme.dark);  // M2
    if (state.more) SetWindowTextW(state.more, std::wstring(ui::text(Str::app_more_name)).c_str());
    state.name_banner();
    if (state.connect) state.connect->refresh();
    state.layout_children();
    state.redraw();
}

void AppWindow::set_devices(std::vector<DeviceEntry> entries) {
    auto& state = *state_;
    if (state.connect) state.connect->set_entries(std::move(entries));
    state.layout_content();
    state.redraw();
}

ConnectTab& AppWindow::connect_tab() { return *state_->connect; }
HostTab& AppWindow::host_tab() { return *state_->host; }
HWND AppWindow::viewport() const { return state_->viewport; }
int AppWindow::scroll() const { return state_->scroll; }
int AppWindow::content_height() const { return state_->content; }
void AppWindow::scroll_to(const int offset) { state_->scroll_to(offset); }
HWND AppWindow::tab_button(const Tab tab) const { return state_->tabs[tab == Tab::connect ? 0 : 1]; }
HWND AppWindow::more_button() const { return state_->more; }
HWND AppWindow::version_line() const { return state_->version; }
bool AppWindow::version_shown() const { return state_->version_shown; }

void AppWindow::show_app_menu() {
    auto& state = *state_;
    if (state.options.probe || !state.more) return;
    const auto menu = CreatePopupMenu();
    if (!menu) return;
    for (const auto command : app_menu_items()) {
        // 自動檢查更新 is a switch: checked while on.
        const UINT checked = command == AppCommand::auto_update && state.update_settings.enabled ? MF_CHECKED : MF_UNCHECKED;
        AppendMenuW(menu, MF_STRING | checked, static_cast<UINT>(command),
                    std::wstring(ui::text(app_command_label(command))).c_str());
    }
    RECT at{};
    GetWindowRect(state.more, &at);
    const auto choice = TrackPopupMenuEx(menu, TPM_RETURNCMD | TPM_RIGHTALIGN | TPM_TOPALIGN | TPM_NONOTIFY, at.right,
                                         at.bottom, state.window, nullptr);
    DestroyMenu(menu);
    if (choice > 0) app_command(static_cast<AppCommand>(choice));
}

void AppWindow::app_command(const AppCommand command) {
    auto& state = *state_;
    switch (command) {
    case AppCommand::version:
        // The version in a small line under the content (what is drawn is
        // its window text, so assistive technology reads it too).
        if (state.version) SetWindowTextW(state.version, ui::format(Str::app_version, LANPILOT_APP_VERSION).c_str());
        state.version_shown = true;
        state.layout_children();
        if (state.version) {
            InvalidateRect(state.version, nullptr, FALSE);
            NotifyWinEvent(EVENT_OBJECT_SHOW, state.version, OBJID_WINDOW, CHILDID_SELF);
        }
        break;
    case AppCommand::open_logs: {
        // The logs folder of this app's data root, in Explorer; its path is
        // never shown here.
        // A probe never touches the real data root.
        if (state.options.probe && state.options.data_root.empty()) break;
        const auto root = state.options.data_root.empty() ? default_data_root()
                                                          : std::filesystem::path(state.options.data_root);
        if (root.empty()) break;
        const auto logs = root / L"logs";
        std::error_code ignored;
        std::filesystem::create_directories(logs, ignored);
        // When this computer is the one being controlled, its log is only for
        // administrators: the service hands out a copy, saved next to the
        // app's own. Not waited for (a service that hangs holds its pipe for
        // seconds); the thread keeps nothing of this window.
        auto transport = state.options.host_transport ? *state.options.host_transport
                         : state.options.probe        ? HostAdminTransport{}
                                                      : system_host_admin_transport();
        try {
            platform::windows::start_detached([logs, transport = std::move(transport)]() mutable {
                try {
                    HostAdminClient client(std::move(transport));
                    static_cast<void>(save_host_log(client, logs));
                } catch (const std::exception&) {
                    // Only the copy is missing.
                }
            });
        } catch (const std::system_error&) {
            // No thread: the folder still opens.
        }
        if (state.options.open_folder)
            state.options.open_folder(logs);
        else if (!state.options.probe)
            ShellExecuteW(state.window, L"open", logs.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        break;
    }
    case AppCommand::auto_update:
        // Off: no request from now on (a check in flight is dropped) and no
        // banner. On: the next tick in 10 s, which checks when one is due.
        state.update_settings.enabled = !state.update_settings.enabled;
        state.save_update_settings_now();
        state.show_update();
        state.schedule_update(update_first_delay);
        break;
    }
}

void AppWindow::update_tick() {
    auto& state = *state_;
    if (!state.window) return;
    if (!state.update_settings.enabled || !state.update_fetch) {
        state.schedule_update(update_first_delay);  // clears the timer
        return;
    }
    if (state.update_job) {  // still in flight: look again later
        state.schedule_update(update_retry);
        return;
    }
    const auto now = state.now();
    const bool retry_due = state.update_failed_at && now - *state.update_failed_at >= update_failure_retry;
    if (update_check_due(state.update_settings.last_check, now) || retry_due) {
        state.update_failed_at.reset();
        state.start_update_check();
    }
    auto wait = std::max<std::chrono::milliseconds>(update_check_wait(state.update_settings.last_check, now), update_retry);
    if (state.update_failed_at) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            *state.update_failed_at + update_failure_retry - now);
        wait = std::min(wait, std::max<std::chrono::milliseconds>(left, update_retry));
    }
    state.schedule_update(wait);
}

bool AppWindow::update_checks_enabled() const { return state_->update_settings.enabled; }
bool AppWindow::update_check_running() const { return state_->update_job != nullptr; }
std::optional<std::chrono::milliseconds> AppWindow::next_update_check() const { return state_->update_next; }
std::optional<Version> AppWindow::update_banner_version() const { return state_->update_shown; }
HWND AppWindow::update_banner_text() const { return state_->banner_text; }
HWND AppWindow::update_download_button() const { return state_->banner_download; }
HWND AppWindow::update_skip_button() const { return state_->banner_skip; }
int AppWindow::update_notice_count() const { return state_->update_notices; }

void AppWindow::activate() {
    auto& state = *state_;
    ++state.activations;
    if (state.options.probe || !state.window) return;
    if (IsIconic(state.window))
        ShowWindow(state.window, SW_RESTORE);
    else
        ShowWindow(state.window, SW_SHOW);
    if (state.connect) state.connect->refresh();
    if (state.host && state.tab == Tab::this_pc) state.host->refresh();
    SetForegroundWindow(state.window);
    const auto focused = GetFocus();
    if (!focused || !IsChild(state.window, focused)) SetFocus(state.tabs[state.tab == Tab::connect ? 0 : 1]);
}

Tab AppWindow::tab() const { return state_->tab; }
int AppWindow::activation_count() const { return state_->activations; }

void AppWindow::set_controlled(const bool controlled, const std::wstring_view device_name) {
    auto& state = *state_;
    state.controlled = controlled;
    state.controlled_name = controlled ? std::wstring(device_name) : std::wstring();
    state.tray_icon(NIM_MODIFY);
}

bool AppWindow::controlled() const { return state_->controlled; }

void AppWindow::set_consent_route(ConsentRoute route) { state_->consent = std::move(route); }

std::vector<TrayMenuItem> AppWindow::tray_menu() const {
    const auto& consent = state_->consent;
    return tray_menu_items(consent.prompt_open && consent.prompt_open(), consent.bar_hidden && consent.bar_hidden());
}

void AppWindow::quit() {
    auto& state = *state_;
    if (!state.window) return;
    state.quitting = true;
    // M7: an elevated install this app started is in flight: the quit waits
    // for it (its administrator prompt is the user's to answer), so the
    // install's result is never lost with the window.
    if (state.host && state.host->installing()) {
        SetTimer(state.window, quit_timer_id, quit_poll_ms, nullptr);
        return;
    }
    // I2: a controlled session ends first, exactly as the bar's 中斷 ends it
    // (final, with the helper's 10 s cooldown), and the quit waits up to
    // 1 s for the helper's end notice. Never a quit that leaves the
    // session running without its bar.
    if (state.controlled && !state.ending) {
        state.ending = state.consent.end_session && state.consent.end_session();
        state.end_sent = std::chrono::steady_clock::now();
    }
    if (state.ending && state.consent.session_ending && state.consent.session_ending() &&
        std::chrono::steady_clock::now() - state.end_sent < quit_end_wait) {
        SetTimer(state.window, quit_timer_id, quit_poll_ms, nullptr);
        return;
    }
    KillTimer(state.window, quit_timer_id);
    DestroyWindow(state.window);
}

bool AppWindow::quitting() const { return state_->quitting; }

void AppWindow::tray_command(const TrayCommand command) {
    auto& state = *state_;
    switch (command) {
    case TrayCommand::open:
        activate();
        break;
    case TrayCommand::quit:
        quit();  // quit only from here (and the quit request)
        break;
    case TrayCommand::respond:
        // Only while a prompt is open (the menu lists it only then; a prompt
        // answered while the menu was up leaves nothing to do). The app
        // window stays as it is: the prompt is what needs the keyboard.
        if (state.consent.prompt_open && state.consent.respond && state.consent.prompt_open())
            static_cast<void>(state.consent.respond());
        break;
    case TrayCommand::show_bar:
        if (state.consent.show_bar) static_cast<void>(state.consent.show_bar());
        break;
    case TrayCommand::separator:
        break;
    }
}

// ---- the process --------------------------------------------------------------

int run_app_instance(const AppNames& names, const AppLaunch& launch) {
    const bool start_hidden = launch.start_hidden;
    // Like Plan 1's tray: no UI for SYSTEM, service accounts or session 0.
    if (!host_tray_session_allowed()) return 1;
    HANDLE mutex{};
    bool failed{};
    // A second launch brings the first window forward (a second sign-in
    // start stays quiet) and exits 0: one process, one icon, one prompt.
    if (!acquire_single_instance(names, !start_hidden, &mutex, &failed)) return failed ? 1 : 0;
    // Task 6 (Task 2 M1): an installed app holds the runtime lease while it
    // runs, so an update cannot swap the runtime under it; setup asks it to
    // quit first (app_quit_message). A development build holds none.
    HANDLE lease{};
    const auto production_names = production_app_names();
    if (names.mutex == production_names.mutex && names.window_class == production_names.window_class &&
        install_root_of(std::filesystem::path(own_image()))) {
        lease = open_runtime_lease(launch.data_root.empty() ? default_data_root()
                                                            : std::filesystem::path(launch.data_root));
    }
    int result = 1;
    try {
        AppWindow app({.window_class = names.window_class, .probe = false, .data_root = launch.data_root});
        if (app.window()) {
            // R2.5: Plan 1's consent client, unchanged, on this thread. Only
            // the production instance runs it (it also writes the Run value);
            // injected names (the probe) never do.
            const auto production = production_app_names();
            std::optional<EmbeddedHostTray> consent;
            if (names.mutex == production.mutex && names.window_class == production.window_class)
                consent.emplace(
                    [&app](const bool controlled, const std::wstring_view name) { app.set_controlled(controlled, name); },
                    std::filesystem::path(launch.data_root));
            // Task 7: the tray menu's 回應連線要求 reaches an open prompt.
            if (consent && consent->running())
                app.set_consent_route({.prompt_open = [&consent] { return consent->prompt_open(); },
                                       .respond = [&consent] { return consent->respond_to_prompt(); },
                                       // I2: the quit ends a session first.
                                       .end_session = [&consent] { return consent->end_session(); },
                                       .session_ending = [&consent] { return consent->session_ending(); },
                                       .bar_hidden = [&consent] { return consent->bar_hidden(); },
                                       .show_bar = [&consent] { return consent->show_bar(); }});
            if (!start_hidden) app.activate();
            MSG message{};
            while (GetMessageW(&message, nullptr, 0, 0) > 0) {
                const auto window = app.window();
                if (window && IsDialogMessageW(window, &message)) continue;
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
            result = static_cast<int>(message.wParam);
            app.set_consent_route({});  // before the consent client goes
        }
    } catch (const std::exception&) {
        result = 1;
    }
    ui::release_fonts();
    release_connect_fonts();
    if (lease) CloseHandle(lease);
    CloseHandle(mutex);
    return result;
}

int run_app(const AppLaunch& launch) { return run_app_instance(production_app_names(), launch); }
int run_app(const bool start_hidden) { return run_app({.start_hidden = start_hidden, .data_root = {}}); }

namespace {
// The same rule as LanPilot.exe's local_path: a drive-letter absolute path,
// no control characters, quotes or further colons, bounded length.
[[nodiscard]] bool local_path(const std::wstring_view value) {
    if (value.size() < 3 || value.size() > 16000 || value[1] != L':' || (value[2] != L'\\' && value[2] != L'/') ||
        !((value[0] >= L'A' && value[0] <= L'Z') || (value[0] >= L'a' && value[0] <= L'z')))
        return false;
    for (std::size_t i = 2; i < value.size(); ++i)
        if (value[i] < L' ' || value[i] == L'"' || value[i] == L':') return false;
    return true;
}
}  // namespace

std::optional<AppLaunch> parse_app_arguments(const std::vector<std::wstring_view>& arguments) {
    if (arguments.empty() || (arguments[0] != L"--app" && arguments[0] != L"--tray")) return std::nullopt;
    AppLaunch launch{.start_hidden = arguments[0] == L"--tray", .data_root = {}};
    if (arguments.size() == 1) return launch;
    if (arguments.size() != 3 || arguments[1] != L"--data-root" || !local_path(arguments[2])) return std::nullopt;
    launch.data_root = std::wstring(arguments[2]);
    return launch;
}
const std::wstring& AppWindow::data_root() const { return state_->options.data_root; }

// ---- --check-app-layout -----------------------------------------------------

namespace {

using rwn::ui::Language;
using rwn::ui::Scale;
using rwn::ui::Str;

bool overlaps(RECT a, RECT b) {
    RECT out{};
    return IntersectRect(&out, &a, &b) != FALSE;
}
bool contains(RECT outer, RECT inner) {
    return inner.left >= outer.left && inner.top >= outer.top && inner.right <= outer.right &&
           inner.bottom <= outer.bottom && inner.right > inner.left && inner.bottom > inner.top;
}
int width_of(RECT r) { return r.right - r.left; }
int height_of(RECT r) { return r.bottom - r.top; }
int line_height(HDC dc, HFONT font) {
    const auto old = SelectObject(dc, font);
    TEXTMETRICW metrics{};
    GetTextMetricsW(dc, &metrics);
    SelectObject(dc, old);
    return metrics.tmHeight;
}
std::size_t utf8_bytes(std::wstring_view text) {
    return static_cast<std::size_t>(
        WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr));
}
// ui::format in a given language (format uses the current one).
std::wstring fill_slot(const Str key, const Language language, const std::wstring_view value) {
    std::wstring out(rwn::ui::text(key, language));
    if (const auto at = out.find(L"{0}"); at != std::wstring::npos) out.replace(at, 3, value);
    return out;
}

// ---- Task 3: the connect tab in the real (hidden) window ----

using Expect = std::function<void(bool, const char*)>;
using ProbeClock = std::chrono::steady_clock;

// Stands in for the enrollment: the other computer's authenticated
// confirmation arrives at once, so only the local decision is left; it
// returns, once the probe releases it, 0 if that approved (ready to persist).
struct FakeEnrollment {
    std::atomic_int calls{0};
    std::atomic_int resolves{0};
    std::atomic_bool running{false};
    std::atomic_bool release{false};
    std::atomic_bool fail{false};  // M11 screens: the pairing ends without a pairing
    std::mutex mutex;
    std::shared_ptr<rwn::core::PairingConsent> model;
    Ipv4 address{};
    rwn::core::PairingConsent::Binding binding = [] {
        rwn::core::PairingConsent::Binding value{};
        for (std::size_t i = 0; i < value.size(); ++i) value[i] = static_cast<std::uint8_t>(0xa0U + i);
        return value;
    }();
    [[nodiscard]] std::shared_ptr<rwn::core::PairingConsent> current() {
        const std::lock_guard lock(mutex);
        return model;
    }
    [[nodiscard]] Ipv4 last_address() {
        const std::lock_guard lock(mutex);
        return address;
    }
    // I3: what 移除 (and a re-pair) asked to forget, on the UI thread, and the
    // answer the fake gives.
    std::vector<std::string> forgotten;
    rwn::viewer::ForgetHostResult forget_result{rwn::viewer::ForgetHostResult::removed};
    std::vector<std::filesystem::path> opened;  // 開啟記錄
};

PairingEngine fake_engine(const std::shared_ptr<FakeEnrollment>& fake) {
    return [fake](const Ipv4 address, const PairingEvents& events, const std::atomic_bool& cancelled) {
        using State = rwn::core::PairingConsent::State;
        ++fake->calls;
        fake->running = true;
        auto model = std::make_shared<rwn::core::PairingConsent>(fake->binding, ProbeClock::now());
        {
            const std::lock_guard lock(fake->mutex);
            fake->model = model;
            fake->address = address;
        }
        static_cast<void>(model->authenticated_peer_confirmed(fake->binding, ProbeClock::now()));
        events.progress("enrollment progress text the panel never shows");
        events.show_comparison(model);
        // PairingConsent fails a call whose time is older than the last one it
        // saw, so two threads must not race to it: this one reads the state only
        // once the probe, done with the panel, releases it.
        while (!cancelled && !fake->release) Sleep(5);
        fake->release = false;
        const int result =
            !cancelled && !fake->fail && model->state(ProbeClock::now()) == State::ready_to_persist ? 0 : 1;
        fake->running = false;
        return result;
    };
}

NameResolver fake_resolver(const std::shared_ptr<FakeEnrollment>& fake) {
    return [fake](const std::wstring_view name) -> std::vector<Ipv4> {
        ++fake->resolves;
        if (name == L"evil.example") return {Ipv4{std::byte{239}, std::byte{0}, std::byte{113}, std::byte{5}}};
        return {Ipv4{std::byte{100}, std::byte{101}, std::byte{1}, std::byte{2}}};
    };
}

[[nodiscard]] Ipv4 ipv4_of(const unsigned a, const unsigned b, const unsigned c, const unsigned d) {
    return {static_cast<std::byte>(a), static_cast<std::byte>(b), static_cast<std::byte>(c), static_cast<std::byte>(d)};
}

constexpr std::string_view office_id = "0123456789abcdef01234567";

// 我的裝置: Office-PC (online), the long name (offline), `extra` more, the
// Mac; 附近的裝置: Sneaky-Name (192.168.0.77) and Multicast (224.0.0.9, an
// entry no route accepts).
// The long-named paired device's host device id (its DNS-SD id).
constexpr std::string_view repair_device_id = "0123456789abcdef0123456789abcdef";

std::vector<DeviceEntry> probe_entries(const std::wstring& long_name, const int extra) {
    using Kind = DeviceEntry::Kind;
    std::vector<DeviceEntry> out{
        {Kind::windows, std::string(office_id), L"Office-PC", true, true, std::string("192.168.0.15")},
        {Kind::windows, "89abcdef0123456789abcdef", long_name, true, false, std::string("100.96.8.10"),
         std::string(repair_device_id)},
    };
    for (int i = 0; i < extra; ++i) {
        char key[32]{};
        std::snprintf(key, sizeof(key), "%024x", 0x1000 + i);
        out.push_back({Kind::windows, key, L"Extra-PC-" + std::to_wstring(i), true, false,
                       "10.0.0." + std::to_string(i + 1)});
    }
    out.push_back({Kind::mac, std::string(mac_device_key), L"", true, false, std::nullopt});
    out.push_back({Kind::windows, "00112233445566778899aabbccddeeff", L"Sneaky-Name", false, true,
                   std::string("192.168.0.77")});
    out.push_back({Kind::windows, "ffeeddccbbaa99887766554433221100", L"Multicast", false, true,
                   std::string("224.0.0.9")});
    return out;
}

[[nodiscard]] bool shows(const HWND control) {
    return control && (GetWindowLongPtrW(control, GWL_STYLE) & WS_VISIBLE) != 0;
}


[[nodiscard]] std::wstring window_text(const HWND control) {
    if (!control) return {};
    std::wstring out(static_cast<std::size_t>(GetWindowTextLengthW(control)) + 1U, L'\0');
    out.resize(static_cast<std::size_t>(GetWindowTextW(control, out.data(), static_cast<int>(out.size()))));
    return out;
}

// Task 7: the tray menu is the keyboard route to an open consent prompt
// (which never takes the keyboard by itself, R5.1). 回應連線要求 is listed,
// first and default, only while a prompt is open; choosing it asks the
// consent client once to give the prompt the keyboard (EmbeddedHostTray::
// respond_to_prompt: focus on 拒絕 / 取消, proved by lanpilot-consent-tray)
// and does not bring the app window over the prompt.
void probe_tray_menu(AppWindow& app, const Expect& expect) {
    const std::vector<TrayMenuItem> closed{
        {.command = TrayCommand::open, .label = Str::tray_open, .is_default = true},
        {.command = TrayCommand::separator, .label = {}, .is_default = false},
        {.command = TrayCommand::quit, .label = Str::tray_quit, .is_default = false}};
    expect(tray_menu_items(false) == closed, "the tray menu without a prompt: 開啟, separator, 結束");
    const auto open = tray_menu_items(true);
    expect(open.size() == 4U && open[0] == TrayMenuItem{.command = TrayCommand::respond, .label = Str::tray_respond,
                                                        .is_default = true},
           "with a prompt open, 回應連線要求 heads the menu as its default");
    expect(open.size() == 4U && std::ranges::count_if(open, [](const auto& item) { return item.is_default; }) == 1 &&
               open[1].command == TrayCommand::open && open[3].command == TrayCommand::quit,
           "the rest of the menu stays, one default item");
    for (const std::uint16_t language : {std::uint16_t{0x0404}, std::uint16_t{0x0409}}) {
        rwn::ui::force_language(language);
        expect(rwn::ui::text(Str::tray_respond) ==
                   (language == 0x0404 ? std::wstring_view(L"回應連線要求") : L"Respond to connection request"),
               "the item's words in zh-TW and en");
    }
    rwn::ui::clear_forced_language();

    // No consent client (a probe, or a session without one): no item, and
    // the command does nothing.
    expect(app.tray_menu() == closed, "no consent client: no 回應連線要求");
    bool prompt = false;
    int responds = 0;
    app.set_consent_route({.prompt_open = [&] { return prompt; },
                           .respond = [&] {
                               ++responds;
                               return prompt;
                           },
                           .end_session = {},
                           .session_ending = {}});
    expect(app.tray_menu() == closed, "no prompt open: no 回應連線要求");
    const auto activations = app.activation_count();
    app.tray_command(TrayCommand::respond);
    expect(responds == 0, "with no prompt open the item does nothing");
    prompt = true;
    expect(app.tray_menu() == tray_menu_items(true), "a prompt opens: the menu offers 回應連線要求");
    app.tray_command(TrayCommand::respond);
    expect(responds == 1, "choosing it asks the consent client once");
    expect(app.activation_count() == activations && IsWindow(app.window()) && !IsWindowVisible(app.window()),
           "choosing it neither opens the app window nor quits");
    prompt = false;
    expect(app.tray_menu() == closed, "the prompt is answered: the item goes");
    app.tray_command(TrayCommand::open);
    expect(app.activation_count() == activations + 1, "開啟 LanPilot still opens the window");
    bool hidden = true;
    app.set_consent_route({.prompt_open = [] { return false; },
                           .respond = [] { return false; },
                           .end_session = {},
                           .session_ending = {},
                           .bar_hidden = [&] { return hidden; },
                           .show_bar = [&] { return std::exchange(hidden, false); }});
    const auto with_bar = app.tray_menu();
    expect(with_bar.size() == 4U && with_bar[0].command == TrayCommand::open && with_bar[0].is_default &&
               with_bar[1] == TrayMenuItem{.command = TrayCommand::show_bar, .label = Str::tray_show_bar, .is_default = false} &&
               with_bar[3].command == TrayCommand::quit,
           "a hidden bar: the menu offers 顯示控制列");
    app.tray_command(TrayCommand::show_bar);
    expect(!hidden && app.tray_menu() == closed, "choosing it shows the bar and the item goes");
    app.set_consent_route({});
    expect(app.tray_menu() == closed, "the route can be cleared");
}

// How long the checks wait for what must happen. That takes milliseconds, but
// for one thing the stand-in service saves its list to the disk before it
// answers, and a busy computer can hold that up.
constexpr ULONGLONG check_patience_ms = 30000;

bool pump_until(const std::function<bool()>& done, const ULONGLONG milliseconds = check_patience_ms) {
    const auto deadline = GetTickCount64() + milliseconds;
    MSG message{};
    while (!done() && GetTickCount64() < deadline) {
        while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        Sleep(5);
    }
    return done();
}

// Final fix wave I2, M7: 結束 LanPilot and the quit request (an update's or
// the uninstaller's app_quit_message) end a controlled session first, as the
// bar's 中斷 does, wait up to 1 s for the helper's end notice, then quit;
// while an elevated install started here is in flight the quit waits for it.
void probe_quit(const Expect& expect) {
    const auto window_class = L"LanPilot.AppQuitProbe." + std::to_wstring(GetCurrentProcessId());
    using Clock = std::chrono::steady_clock;
    struct Session {
        int ends = 0;
        bool ending = false;
    };
    const auto route = [](Session& session, const bool sent) {
        return ConsentRoute{.prompt_open = [] { return false; },
                            .respond = [] { return false; },
                            .end_session =
                                [&session, sent] {
                                    ++session.ends;
                                    session.ending = sent;
                                    return sent;
                                },
                            .session_ending = [&session] { return session.ending; }};
    };
    for (const bool by_request : {false, true}) {
        const auto ask_quit = [by_request](AppWindow& app) {
            if (by_request)
                SendMessageW(app.window(), app_quit_message(), 0, 0);
            else
                app.tray_command(TrayCommand::quit);
        };
        const std::string how = by_request ? " (quit request)" : " (結束 LanPilot)";
        {   // Not controlled: the window goes at once, no 中斷.
            AppWindow app({.window_class = window_class, .probe = true, .data_root = {}});
            Session session;
            app.set_consent_route(route(session, true));
            const HWND window = app.window();
            ask_quit(app);
            expect(!IsWindow(window) && session.ends == 0, (std::string("not controlled: quit at once, nothing ended") + how).c_str());
        }
        {   // Controlled: 中斷 first; the quit waits for the end notice.
            AppWindow app({.window_class = window_class, .probe = true, .data_root = {}});
            Session session;
            app.set_consent_route(route(session, true));
            app.set_controlled(true, L"Office-PC");
            const HWND window = app.window();
            ask_quit(app);
            expect(session.ends == 1 && IsWindow(window), (std::string("controlled: the session's 中斷 is sent first") + how).c_str());
            ask_quit(app);  // asked again while waiting: still one 中斷
            expect(session.ends == 1, (std::string("a second quit sends no second 中斷") + how).c_str());
            const auto notice = Clock::now();
            session.ending = false;  // the helper's end notice
            app.set_controlled(false, {});
            pump_until([&] { return !IsWindow(window); });
            expect(!IsWindow(window) && Clock::now() - notice < std::chrono::milliseconds(800),
                   (std::string("the end notice lets the quit finish") + how).c_str());
        }
        {   // No end notice: the quit goes on after 1 s, the 中斷 sent.
            AppWindow app({.window_class = window_class, .probe = true, .data_root = {}});
            Session session;
            app.set_consent_route(route(session, true));
            app.set_controlled(true, L"Office-PC");
            const HWND window = app.window();
            const auto asked = Clock::now();
            ask_quit(app);
            pump_until([&] { return !IsWindow(window); });
            const auto waited = Clock::now() - asked;
            expect(session.ends == 1 && !IsWindow(window) && waited >= std::chrono::milliseconds(950) &&
                       waited < std::chrono::seconds(3),
                   (std::string("without an end notice the quit waits 1 s, then goes") + how).c_str());
        }
        {   // A 中斷 that could not be sent (the pipe is gone): nothing to wait for.
            AppWindow app({.window_class = window_class, .probe = true, .data_root = {}});
            Session session;
            app.set_consent_route(route(session, false));
            app.set_controlled(true, L"Office-PC");
            const HWND window = app.window();
            ask_quit(app);
            expect(session.ends == 1 && !IsWindow(window), (std::string("an unsent 中斷 does not hold the quit") + how).c_str());
        }
    }
    {   // M7: an install in flight holds the quit until it ends.
        auto hold = std::make_shared<std::atomic_bool>(true);
        auto started = std::make_shared<std::atomic_bool>(false);
        AppWindow app({.window_class = window_class,
                       .probe = true,
                       .data_root = {},
                       .host_transport = HostAdminTransport{.status = [] { return ServiceStatus::missing; },
                                                            .send = [](std::string_view) -> std::string {
                                                                throw std::runtime_error("probe");
                                                            }},
                       .host_install =
                           [hold, started](HWND, const std::atomic_bool& cancelled) {
                               *started = true;
                               while (*hold && !cancelled) Sleep(10);
                               return InstallResult::declined;
                           }});
        const HWND window = app.window();
        app.host_tab().refresh();
        pump_until([&] { return app.host_tab().view() == HostTab::View::missing; });
        app.host_tab().toggle_hosting();
        pump_until([&] { return started->load(); });
        expect(app.host_tab().installing(), "the install is in flight");
        app.tray_command(TrayCommand::quit);
        const auto held_until = Clock::now() + std::chrono::milliseconds(300);
        pump_until([&] { return Clock::now() >= held_until || !IsWindow(window); });
        expect(IsWindow(window) && app.quitting(), "the quit waits for the install in flight");
        *hold = false;
        pump_until([&] { return !IsWindow(window); });
        expect(!IsWindow(window), "the install ended: the quit goes on");
    }
}

// M3: the timer reads hosts.json only while the window shows, and never
// while a pairing is being promoted (hosts_file_mutex held elsewhere).
void probe_connect_refresh(const Expect& expect) {
    const HWND parent = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 200, 200, nullptr, nullptr,
                                        GetModuleHandleW(nullptr), nullptr);
    expect(parent != nullptr, "a window for the refresh probe");
    if (!parent) return;
    std::atomic_int reads{0};
    bool shown = false;
    {
        const auto missing = std::filesystem::temp_directory_path() / L"lanpilot-refresh-probe-no-profile";
        ConnectTab tab({.viewport = parent,
                        .probe = true,
                        .data_root = missing.wstring(),
                        .launcher = {},
                        .engine = {},
                        .resolver = {},
                        .hosts =
                            [&] {
                                ++reads;
                                return std::vector<rwn::viewer::PairedHost>{};
                            },
                        .forget_host = {},
                        .visible = [&] { return shown; },
                        .local_identity = {},
                        .changed = {}});
        const auto ticks = [&tab](const int count) {
            for (int i = 0; i < count; ++i) {
                LRESULT result{};
                static_cast<void>(tab.handle(WM_TIMER, ConnectTab::timer_id, 0, &result));
            }
        };
        // The file's lock is every LanPilot's on this computer: at a turn
        // that finds it taken (the app itself, another check) this window
        // reads on its next one. So: how many ticks until the next read?
        const auto ticks_to_read = [&] {
            const int before = reads;
            for (int count = 1; count <= 200; ++count) {
                ticks(1);
                if (reads > before) return count;
                Sleep(1);
            }
            return 0;
        };
        ticks(4);
        expect(reads == 0, "a hidden window never reads hosts.json");
        shown = true;
        static_cast<void>(ticks_to_read());
        const int next = ticks_to_read();
        expect(reads == 2 && next >= 2 && next % 2 == 0, "a shown window reads hosts.json every second tick");
        std::atomic_bool hold{true}, holding{false};
        std::thread promoter([&] {
            const std::unique_lock lock(rwn::viewer::hosts_file_mutex());
            holding = true;
            while (hold) Sleep(1);
        });
        while (!holding) Sleep(1);
        ticks(4);
        hold = false;
        promoter.join();
        expect(reads == 2, "no refresh while a pairing promotes hosts.json");
        expect(ticks_to_read() > 0 && reads == 3, "the refresh resumes once the pairing is saved");
    }
    DestroyWindow(parent);
}

void probe_connect_tab(AppWindow& app, FakeEnrollment& fake, const std::wstring& long_name, const Expect& expect) {
    using Panel = ConnectTab::Panel;
    using ConsentState = rwn::core::PairingConsent::State;
    auto& tab = app.connect_tab();
    const HWND viewport = app.viewport();
    const HWND window = app.window();
    // What a mouse click or Space on the control sends its parent.
    const auto click = [&](const HWND control) {
        SendMessageW(viewport, WM_COMMAND, MAKEWPARAM(GetDlgCtrlID(control), BN_CLICKED),
                     reinterpret_cast<LPARAM>(control));
    };
    const auto text = [](const Str key) { return std::wstring(rwn::ui::text(key)); };
    const auto panel_is = [&](const Panel panel) { return [&tab, panel] { return tab.panel() == panel; }; };

    // R3.5 / final fix wave M9: the Mac row, its error state and its ⋯ 診斷
    // (always there: the form opens without connecting).
    expect(tab.rows().mine.size() == 3 && tab.rows().mine[2].state == DeviceRow::State::paired &&
               tab.rows().mine[2].more && tab.more_buttons().size() >= 3 && tab.more_buttons()[2] &&
               shows(tab.more_buttons()[2]) && tab.rows().mine[2].name == text(Str::device_mac),
           "the Mac row is paired and named, with its ⋯ 診斷 always (M9)");
    // M12: the second line says the kind and route; the address left it.
    expect(tab.rows().mine[0].detail == text(Str::kind_windows_lan) &&
               tab.rows().mine[1].detail == text(Str::kind_windows_tailscale) &&
               tab.rows().mine[2].detail == text(Str::kind_mac) &&
               tab.rows().nearby[0].detail == text(Str::kind_windows_lan) &&
               tab.rows().mine[0].address == L"192.168.0.15" && tab.rows().mine[1].address == L"100.96.8.10" &&
               tab.rows().mine[2].address.empty(),
           "a row's second line is Windows · LAN, Windows · Tailscale or Mac (M12)");
    expect(tab.rows().mine[0].more && tab.rows().mine[1].more && tab.more_buttons()[0] && tab.more_buttons()[1] &&
               shows(tab.more_buttons()[0]),
           "a paired Windows row has its ⋯ (重新配對, 移除)");
    expect(row_menu_items(DeviceEntry::Kind::mac) == std::vector{RowCommand::diagnostics} &&
               row_menu_items(DeviceEntry::Kind::windows) == std::vector{RowCommand::repair, RowCommand::remove} &&
               row_command_label(RowCommand::diagnostics) == Str::diagnostics &&
               row_command_label(RowCommand::repair) == Str::row_repair &&
               row_command_label(RowCommand::remove) == Str::remove_action,
           "the row menus: the Mac 診斷; Windows 重新配對, 移除");
    auto buttons = tab.row_buttons();
    expect(buttons.size() == 5, "one action button per row");
    if (buttons.size() != 5) return;
    click(buttons[2]);  // no LanPilot.exe next to a development build
    expect(tab.failed(std::string(mac_device_key)) && tab.rows().mine[2].state == DeviceRow::State::error,
           "a Mac connect that fails shows the error state on its row");
    expect(tab.rows().mine[2].more && tab.more_buttons()[2] && shows(tab.more_buttons()[2]),
           "the failed Mac row keeps its more button (diagnostics)");
    buttons = tab.row_buttons();
    expect(buttons.size() == 5, "still one action button per row");
    if (buttons.size() != 5) return;
    // I1, M12: a row button's accessible name is its action, device, status
    // and (when it has one) address.
    const auto separator = std::wstring(rwn::ui::text(Str::status_separator));
    const auto status_of = [&](const DeviceRow::State state) {
        return separator + std::wstring(status_label(state, rwn::ui::current_language()));
    };
    const auto row_name = [&](const Str action, const std::wstring& device, const DeviceRow::State state,
                              const std::wstring& address) {
        return text(action) + L" " + device + status_of(state) + (address.empty() ? L"" : separator + address);
    };
    expect(window_text(buttons[0]) == row_name(Str::connect, L"Office-PC", DeviceRow::State::online, L"192.168.0.15") &&
               window_text(buttons[1]) == row_name(Str::connect, long_name, DeviceRow::State::offline, L"100.96.8.10") &&
               window_text(buttons[3]) == row_name(Str::pair, L"Sneaky-Name", DeviceRow::State::nearby, L"192.168.0.77") &&
               window_text(tab.more_buttons()[0]) ==
                   row_name(Str::row_more_name, L"Office-PC", DeviceRow::State::online, L"192.168.0.15"),
           "row buttons are named with their device, status and address");
    expect(window_text(buttons[2]) == row_name(Str::connect, text(Str::device_mac), DeviceRow::State::error, L"") &&
               window_text(tab.more_buttons()[2]) ==
                   row_name(Str::row_more_name, text(Str::device_mac), DeviceRow::State::error, L""),
           "a row's names follow its status (the failed Mac)");
    // M7: a name that is missing or not UTF-8 reads as an unnamed device.
    {
        using Kind = DeviceEntry::Kind;
        rwn::viewer::DiscoveredHost broken{.instance = "\xff\xfe-PC", .device_id = "00112233445566778899aabbccddee00",
                                           .ipv4 = ipv4_of(192, 168, 0, 9), .port = 45443};
        const auto merged = merge_device_lists({}, false, {broken});
        const auto unnamed = connect_rows(
            {{Kind::windows, "0123456789abcdef0123ffff", L"", true, false, std::string("192.168.0.8")},
             merged.empty() ? DeviceEntry{} : merged.front()},
            {});
        expect(merged.size() == 1 && merged.front().name.empty() && unnamed.mine.size() == 1 &&
                   unnamed.nearby.size() == 1 && unnamed.mine[0].name == text(Str::unnamed_device) &&
                   unnamed.nearby[0].name == text(Str::unnamed_device),
               "a device without a valid name is listed as unnamed, never blank");
    }
    expect(mac_command(L"C:\\Program Files\\LanPilot\\LanPilot.exe", L"", false) ==
                   L"\"C:\\Program Files\\LanPilot\\LanPilot.exe\" --connection tls" &&
               mac_command(L"C:\\Program Files\\LanPilot\\LanPilot.exe", L"D:\\Lan Pilot", true) ==
                   L"\"C:\\Program Files\\LanPilot\\LanPilot.exe\" --connection tls --data-root \"D:\\Lan Pilot\" "
                   L"--diagnostics",
           "the Mac connect is LanPilot.exe --connection tls; 診斷 adds --diagnostics (M9)");
    click(buttons[0]);  // Office-PC: a probe starts nothing, it only records the command
    expect(tab.last_command().ends_with(L" --connect-host 0123456789abcdef01234567 interactive") && !tab.busy() &&
               !tab.failed(std::string(office_id)),
           "a Windows host connects with --connect-host <pairing id> interactive");
    expect(windows_connect_command(L"C:\\LanPilot\\runtime\\rwn-viewer.exe", std::string(office_id)) ==
               L"\"C:\\LanPilot\\runtime\\rwn-viewer.exe\" --connect-host 0123456789abcdef01234567 interactive",
           "the Windows connect command line is fixed");

    // R3.3: ＋ 用位址新增.
    const HWND edit = tab.control(ConnectTab::edit_id);
    const HWND label = tab.control(ConnectTab::label_id);
    click(tab.add_button());
    expect(tab.panel() == Panel::address && shows(edit) && shows(label) && !shows(buttons[0]) &&
               !shows(tab.add_button()),
           "add by address opens the panel in place of the list");
    expect(GetWindow(edit, GW_HWNDPREV) == label && GetWindowTextLengthW(label) > 0,
           "the address field is named by the label before it");
    expect(GetFocus() == edit, "the address field takes the focus");
    const auto submit = [&](const wchar_t* typed) {
        SetWindowTextW(edit, typed);
        click(tab.control(ConnectTab::pair_id));
    };
    submit(L"224.0.0.1");
    expect(tab.panel() == Panel::address && tab.panel_message() == text(Str::pairing_refused) && fake.calls == 0 &&
               fake.resolves == 0,
           "a multicast address is refused before any lookup or connection");
    submit(L"evil.example");
    pump_until(panel_is(Panel::address));
    expect(tab.panel() == Panel::address && tab.panel_message() == text(Str::pairing_refused) && fake.calls == 0 &&
               fake.resolves == 1,
           "a name that resolves to no unicast address is refused and nothing connects");
    submit(L"no such name!");
    pump_until(panel_is(Panel::address));
    expect(tab.panel_message() == text(Str::pairing_malformed) && fake.calls == 0 && fake.resolves == 1,
           "a malformed address is refused without a lookup");
    expect(GetFocus() == edit, "a refused name puts the focus back in the address field");
    // M5: Enter in the address field submits it (the dialog keys reach it).
    // Each check starts from the other refusal, so only a submit changes it.
    submit(L"999.1.1.1");
    SetWindowTextW(edit, L"224.0.0.1");
    SendMessageW(edit, WM_KEYDOWN, VK_RETURN, 0);
    expect(tab.panel() == Panel::address && tab.panel_message() == text(Str::pairing_refused) && fake.calls == 0,
           "Enter in the address field submits the address");
    submit(L"224.0.0.1");
    SetWindowTextW(edit, L"999.1.1.1");
    SetFocus(edit);
    MSG typed_enter{edit, WM_KEYDOWN, VK_RETURN, 0, 0, {}};
    const bool dialog_key = IsDialogMessageW(window, &typed_enter) != FALSE;
    expect(dialog_key && tab.panel() == Panel::address && tab.panel_message() == text(Str::pairing_malformed) &&
               fake.calls == 0 && fake.resolves == 1,
           "Enter through the dialog keys submits the address field");

    // R3.2 / R3.4: a typed LAN address; the comparison is the transcript's.
    const HWND cancel = tab.control(ConnectTab::cancel_id);
    submit(L"192.168.0.15");
    expect(tab.panel() == Panel::connecting && GetFocus() == cancel, "connecting puts the focus on cancel");
    expect(pump_until(panel_is(Panel::compare)), "the comparison appears in the window");
    auto model = fake.current();
    expect(fake.calls == 1 && fake.last_address() == ipv4_of(192, 168, 0, 15), "it pairs with the typed address");
    const auto code = rwn::host::format_pairing_comparison(fake.binding);
    const auto lines = comparison_lines(fake.binding);
    auto texts = tab.panel_texts();
    expect(lines[0] + L" " + lines[1] == std::wstring(code.begin(), code.end()) && lines[0].size() == 39 &&
               std::ranges::count(texts, lines[0]) == 1 && std::ranges::count(texts, lines[1]) == 1,
           "the panel shows all 16 groups, 8 per line");
    expect(shows(tab.control(ConnectTab::match_id)) && shows(tab.control(ConnectTab::cancel_id)) && !shows(edit),
           "the comparison offers match and cancel");
    // I1: what the panel draws is what assistive technology reads; the
    // focus is on 取消, never on 相符，配對.
    const HWND code_line = tab.control(ConnectTab::code_first_id);
    const HWND second_line = tab.control(ConnectTab::code_first_id + 1);
    const HWND countdown = tab.control(ConnectTab::countdown_id);
    expect(shows(code_line) && shows(second_line) && shows(countdown) &&
               window_text(code_line) == lines[0] && window_text(second_line) == lines[1] &&
               window_text(tab.control(ConnectTab::message_id)) == text(Str::pairing_compare) &&
               window_text(tab.control(ConnectTab::heading_id)) == text(Str::pairing_title) &&
               window_text(countdown) == rwn::ui::format(Str::pairing_countdown, L"120"),
           "the comparison, message and countdown are named controls");
    expect(GetFocus() == cancel, "the comparison puts the focus on cancel, never on match");
    // Enter (the dialog manager's IDOK) never approves; only a click does.
    const HWND match = tab.control(ConnectTab::match_id);
    SendMessageW(window, WM_COMMAND, IDOK, 0);
    SendMessageW(viewport, WM_COMMAND, IDOK, 0);
    SendMessageW(viewport, WM_COMMAND, MAKEWPARAM(ConnectTab::match_id, BN_CLICKED), 0);
    SendMessageW(match, WM_KEYDOWN, VK_RETURN, 0);
    MSG enter{match, WM_KEYDOWN, VK_RETURN, 0, 0, {}};
    IsDialogMessageW(window, &enter);
    pump_until([] { return false; }, 100);
    expect(model && model->state(ProbeClock::now()) == ConsentState::awaiting_local && tab.panel() == Panel::compare,
           "Enter and IDOK never approve a pairing");
    click(match);
    expect(tab.panel() == Panel::waiting && GetFocus() == cancel &&
               window_text(tab.control(ConnectTab::message_id)) == text(Str::pairing_waiting_peer),
           "waiting for the other computer keeps the focus on cancel");
    fake.release = true;
    expect(pump_until([&] { return tab.panel() == Panel::closed && !fake.running; }),
           "match, pair completes the pairing and closes the panel");
    expect(GetFocus() == tab.add_button(), "a closed panel gives the focus back to add by address");
    expect(model && model->state(ProbeClock::now()) == ConsentState::ready_to_persist,
           "match, pair is the local approval");

    // R3.2: 配對 on a nearby device; its discovered name stays out of the panel.
    buttons = tab.row_buttons();
    click(buttons[3]);
    expect(pump_until(panel_is(Panel::compare)), "pairing a nearby device shows the comparison");
    expect(fake.last_address() == ipv4_of(192, 168, 0, 77), "a nearby device pairs at its discovered address");
    texts = tab.panel_texts();
    expect(!texts.empty() && std::ranges::none_of(texts, [](const std::wstring& shown) {
               return shown.find(L"Sneaky") != std::wstring::npos;
           }),
           "no discovered name inside the comparison panel");
    model = fake.current();
    click(tab.control(ConnectTab::cancel_id));
    expect(tab.panel() == Panel::closed && model && model->state(ProbeClock::now()) == ConsentState::denied,
           "cancel is the local decline");
    expect(GetFocus() == tab.row_buttons()[3], "a closed panel gives the focus back to the row it came from");
    pump_until([&] { return !fake.running; });

    // An entry whose address no route accepts (here multicast) is refused.
    const int before = fake.calls;
    click(tab.row_buttons()[4]);
    expect(tab.panel() == Panel::address && tab.panel_message() == text(Str::pairing_refused) && fake.calls == before,
           "a nearby device outside the routes is refused, nothing connects");
    expect(GetFocus() == edit, "a refused nearby address puts the focus in the address field");
    click(tab.control(ConnectTab::cancel_id));
    expect(GetFocus() == tab.row_buttons()[4], "cancel gives the focus back to the row");

    // The 120 s countdown; its end declines, and a late click cannot approve.
    click(tab.add_button());
    submit(L"10.0.0.7");
    expect(pump_until(panel_is(Panel::compare)), "a second comparison appears");
    model = fake.current();
    tab.tick(ProbeClock::now() + std::chrono::seconds{60});
    texts = tab.panel_texts();
    expect(std::ranges::count(texts, rwn::ui::format(Str::pairing_countdown, L"60")) +
                   std::ranges::count(texts, rwn::ui::format(Str::pairing_countdown, L"59")) ==
               1,
           "the countdown shows the seconds left");
    expect(window_text(countdown) == rwn::ui::format(Str::pairing_countdown, L"60") ||
               window_text(countdown) == rwn::ui::format(Str::pairing_countdown, L"59"),
           "the countdown control reads the seconds left");
    tab.tick(ProbeClock::now() + std::chrono::seconds{121});
    expect(tab.panel() == Panel::failed && tab.panel_message() == text(Str::pairing_failed) && !shows(match) &&
               shows(tab.control(ConnectTab::close_id)),
           "the end of the countdown declines the pairing");
    expect(GetFocus() == tab.control(ConnectTab::close_id) && !shows(code_line) && !shows(countdown),
           "a failed pairing puts the focus on close");
    const auto after_timeout = model ? model->state(ProbeClock::now()) : ConsentState::paired;
    click(match);
    expect(model && after_timeout != ConsentState::ready_to_persist && after_timeout != ConsentState::awaiting_local &&
               model->state(ProbeClock::now()) == after_timeout,
           "a late match click cannot approve");
    click(tab.control(ConnectTab::close_id));
    expect(tab.panel() == Panel::closed, "close returns to the list");
    expect(GetFocus() == tab.add_button(), "close gives the focus back to add by address");
    pump_until([&] { return !fake.running; });

    // Scrolling: a long list scrolls, by wheel, bar and keyboard focus.
    app.set_devices(probe_entries(long_name, 16));
    RECT client{};
    GetClientRect(viewport, &client);
    const auto in_view = [&](const HWND control) {
        RECT rect{};
        GetWindowRect(control, &rect);
        MapWindowPoints(nullptr, viewport, reinterpret_cast<POINT*>(&rect), 2);
        return rect.top >= 0 && rect.bottom <= client.bottom;
    };
    expect(app.content_height() > client.bottom, "a long list is taller than the content area");
    app.scroll_to(0);
    expect(app.scroll() == 0 && !in_view(tab.add_button()), "the add button starts below the fold");
    SendMessageW(viewport, WM_MOUSEWHEEL, MAKEWPARAM(0, static_cast<WORD>(-WHEEL_DELTA)), 0);
    expect(app.scroll() > 0, "the mouse wheel scrolls the list");
    SendMessageW(window, WM_MOUSEWHEEL, MAKEWPARAM(0, static_cast<WORD>(WHEEL_DELTA)), 0);
    expect(app.scroll() == 0, "the wheel over the tabs scrolls the list too");
    SendMessageW(viewport, WM_VSCROLL, SB_BOTTOM, 0);
    expect(app.scroll() == app.content_height() - client.bottom && in_view(tab.add_button()),
           "scrolled to the end, the add button is in view");
    SCROLLINFO info{};
    info.cbSize = sizeof(info);
    info.fMask = SIF_ALL;
    GetScrollInfo(viewport, SB_VERT, &info);
    expect(info.nMax + 1 == app.content_height() && static_cast<int>(info.nPage) == client.bottom &&
               info.nPos == app.scroll(),
           "the scroll bar matches the content");
    const HWND top_button = tab.row_buttons().front();
    const int bottom_scroll = app.scroll();
    SendMessageW(viewport, WM_COMMAND, MAKEWPARAM(ConnectTab::row_first_id, BN_SETFOCUS),
                 reinterpret_cast<LPARAM>(top_button));
    expect(app.scroll() < bottom_scroll && in_view(top_button), "a control that takes the focus scrolls into view");
    SendMessageW(viewport, WM_VSCROLL, SB_TOP, 0);
    expect(app.scroll() == 0 && in_view(top_button), "the scroll bar returns to the top");
    app.scroll_to(1 << 20);
    app.set_devices(probe_entries(long_name, 0));
    expect(app.scroll() == std::max(0, app.content_height() - static_cast<int>(client.bottom)),
           "a shorter list clamps the scroll");
    // Final fix wave M2: the bar shows only while the content is taller than
    // the view; M3: ＋ 用位址新增 is as wide as the cards (its ring inside).
    {
        const auto bar_shown = [&] { return (GetWindowLongPtrW(viewport, GWL_STYLE) & WS_VSCROLL) != 0; };
        RECT pane{};
        GetClientRect(viewport, &pane);
        expect(app.content_height() <= pane.bottom && !bar_shown(), "content that fits shows no scroll bar (M2)");
        const Scale scale = Scale::for_window(window);
        RECT add{};
        GetWindowRect(tab.add_button(), &add);
        MapWindowPoints(nullptr, viewport, reinterpret_cast<POINT*>(&add), 2);
        const auto list = layout_connect_tab(tab.rows().mine, tab.rows().nearby, scale, pane.right);
        const int ring = scale.px(4);  // the control is the button and its focus ring
        expect(add.left + ring == list.my_card.left && add.right - ring == list.my_card.right &&
                   add.left + ring == scale.px(24) && add.right - ring == pane.right - scale.px(24),
               "＋ 用位址新增 spans the card width, aligned with the cards (M3)");
        app.set_devices(probe_entries(long_name, 16));
        RECT narrower{};
        GetClientRect(viewport, &narrower);
        GetWindowRect(tab.add_button(), &add);
        MapWindowPoints(nullptr, viewport, reinterpret_cast<POINT*>(&add), 2);
        expect(bar_shown() && narrower.right < pane.right && add.right - ring == narrower.right - scale.px(24),
               "a long list shows the bar and lays out for the narrower width (M2)");
        app.set_devices(probe_entries(long_name, 0));
        expect(!bar_shown(), "the bar goes when the list fits again (M2)");
        // Follow-up: one refresh alone (the tab's own change, without a
        // second set_devices pass) lays out for the width the new bar leaves.
        tab.set_entries(probe_entries(long_name, 16));
        GetClientRect(viewport, &narrower);
        GetWindowRect(tab.add_button(), &add);
        MapWindowPoints(nullptr, viewport, reinterpret_cast<POINT*>(&add), 2);
        expect(bar_shown() && narrower.right < pane.right && add.right - ring == narrower.right - scale.px(24),
               "a single refresh that brings the bar lays out for the narrower width (M2)");
        tab.set_entries(probe_entries(long_name, 0));
        GetClientRect(viewport, &narrower);
        GetWindowRect(tab.add_button(), &add);
        MapWindowPoints(nullptr, viewport, reinterpret_cast<POINT*>(&add), 2);
        expect(!bar_shown() && narrower.right == pane.right && add.right - ring == pane.right - scale.px(24),
               "a single refresh that removes the bar lays out for the full width (M2)");
    }
    expect(clamp_scroll(-5, 100, 50) == 0 && clamp_scroll(80, 100, 50) == 50 && clamp_scroll(10, 40, 50) == 0 &&
               scroll_into_view(0, RECT{0, 120, 10, 160}, 100, 8) == 68 &&
               scroll_into_view(100, RECT{0, 50, 10, 90}, 100, 8) == 42 &&
               scroll_into_view(0, RECT{0, 10, 10, 20}, 100, 8) == 0,
           "scroll helpers clamp and bring a target into view");
    const auto shown_at = ProbeClock::now();
    expect(pairing_seconds_left(shown_at, shown_at) == 120 &&
               pairing_seconds_left(shown_at, shown_at + std::chrono::seconds{1}) == 119 &&
               pairing_seconds_left(shown_at, shown_at + std::chrono::seconds{120}) == 0 &&
               pairing_seconds_left(shown_at, shown_at + std::chrono::seconds{500}) == 0,
           "the countdown runs 120 s");
}


// ---- Task 4: the 這台電腦 tab in the real (hidden) window ----

constexpr std::string_view probe_device_id = "7f3a91c2d4e5f60718293a4b5c6d7e8f";

[[nodiscard]] std::string utf8_of(const std::wstring_view text) {
    const int size = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0,
                                         nullptr, nullptr);
    std::string out(static_cast<std::size_t>(std::max(0, size)), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size, nullptr, nullptr);
    return out;
}

[[nodiscard]] rwn::transport::PairingTag probe_tag(const unsigned seed) {
    rwn::transport::PairingTag tag{};
    for (std::size_t i = 0; i < tag.size(); ++i) tag[i] = static_cast<std::byte>((seed * 0x31U + i * 7U) & 0xffU);
    return tag;
}

// Stands in for the LanPilotHost service: the real management commands of an
// in-process HostServiceCore over a temporary registry, behind an SCM state,
// pipe failures, refusals and an install the probe chooses. Nothing here
// touches the SCM, the real pipe, %ProgramData% or elevation.
struct FakeHost {
    std::filesystem::path root;
    std::unique_ptr<rwn::host::HostServiceCore> core;
    std::atomic<ServiceStatus> status{ServiceStatus::missing};
    std::atomic_bool reachable{true}, refuse_changes{false}, oversize{false}, hold_install{false}, not_console{false},
        old_service{false};  // final fix wave M6: no `audio` or `code` command
    std::atomic_int installs{0};
    std::atomic<InstallResult> install_result{InstallResult::declined};
    std::mutex mutex;
    std::vector<std::string> sent;

    FakeHost(const FakeHost&) = delete;
    FakeHost& operator=(const FakeHost&) = delete;
    explicit FakeHost(const std::wstring& long_name)
        : root(std::filesystem::temp_directory_path() /
               (L"lanpilot-host-tab-probe-" + std::to_wstring(GetCurrentProcessId()))) {
        std::error_code ignored;
        std::filesystem::remove_all(root, ignored);
        std::filesystem::create_directories(root, ignored);
        rwn::host::TrustRegistry registry;
        registry.upsert({.tag = probe_tag(1), .name = "Laptop", .always_accept = false, .allow_input = true,
                         .allow_audio = false, .paired_at = std::chrono::sys_seconds{std::chrono::seconds{1766140800}}});
        registry.upsert({.tag = probe_tag(2), .name = utf8_of(long_name), .always_accept = true, .allow_input = false,
                         .allow_audio = true, .paired_at = std::chrono::sys_seconds{std::chrono::seconds{1766140801}}});
        registry.save(file());
        core = std::make_unique<rwn::host::HostServiceCore>(
            file(), rwn::host::HostServiceHooks{.events = {},
                                                .send_secure_attention = {},
                                                .forget_pairing = {},
                                                .device_id = [] { return std::string(probe_device_id); }});
    }
    ~FakeHost() {
        std::error_code ignored;
        std::filesystem::remove_all(root, ignored);
    }
    [[nodiscard]] std::filesystem::path file() const { return root / L"trusted-devices.json"; }
    [[nodiscard]] rwn::host::TrustRegistry registry() const { return rwn::host::TrustRegistry::load(file()); }
    [[nodiscard]] int count(const std::string_view prefix) {
        const std::lock_guard lock(mutex);
        return static_cast<int>(std::ranges::count_if(sent, [&](const std::string& command) {
            return command.starts_with(prefix);
        }));
    }
};

HostAdminTransport fake_host_transport(const std::shared_ptr<FakeHost>& fake) {
    return {
        .status = [fake] { return fake->status.load(); },
        .send = [fake](const std::string_view command) -> std::string {
            {
                const std::lock_guard lock(fake->mutex);
                fake->sent.emplace_back(command);
            }
            if (!fake->reachable) throw std::runtime_error("the LanPilot host service is not running");
            if (fake->oversize && command == "list") throw std::length_error("message over the cap");
            if (fake->not_console) return std::string(rwn::host::management_console_refusal);
            if (fake->old_service && (command == "audio" || command == "code" || command.starts_with("audio ")))
                return "error: unknown command";
            const bool change = command.starts_with("set ") || command.starts_with("rename ") ||
                                command.starts_with("remove ") || command.find(' ') != std::string_view::npos;
            if (fake->refuse_changes && change) return "error: the trusted devices could not be read or written";
            const auto asked = GetTickCount64();
            auto reply = fake->core->manage(command);
            // Nothing here asks for a refusal: say so, or a check that fails
            // for it later gives no hint why.
            if (reply.starts_with("error:") || GetTickCount64() - asked > 1000)
                std::printf("app_layout note=%.*s: %s after %llu ms\n", static_cast<int>(command.size()), command.data(),
                            reply.starts_with("error:") ? reply.c_str() : "answered", GetTickCount64() - asked);
            return reply;
        },
    };
}

ServiceInstaller fake_host_installer(const std::shared_ptr<FakeHost>& fake) {
    return [fake](HWND, const std::atomic_bool& cancelled) {
        ++fake->installs;
        while (fake->hold_install && !cancelled) Sleep(5);
        const auto result = fake->install_result.load();
        if (result == InstallResult::installed) fake->status = ServiceStatus::running;
        return result;
    };
}

// Paints the tab and draws every shown owner-drawn control on a memory DC.
bool host_tab_draws(AppWindow& app) {
    auto& tab = app.host_tab();
    RECT client{};
    GetClientRect(app.viewport(), &client);
    const HDC screen = GetDC(nullptr);
    const HDC dc = CreateCompatibleDC(screen);
    const HBITMAP bitmap = CreateCompatibleBitmap(screen, std::max(1L, client.right), std::max(1, app.content_height()));
    ReleaseDC(nullptr, screen);
    const auto old = SelectObject(dc, bitmap);
    const Scale scale = Scale::for_window(app.window());
    const auto theme = rwn::ui::Theme::current();
    tab.paint(dc, scale, theme, client.right, app.scroll());
    bool drawn = true;
    for (const HWND control : tab.controls()) {
        if (!shows(control)) continue;
        wchar_t type[16]{};
        GetClassNameW(control, type, 16);
        const auto style = GetWindowLongPtrW(control, GWL_STYLE);
        const bool button = _wcsicmp(type, L"BUTTON") == 0;
        const bool owner_static = _wcsicmp(type, L"STATIC") == 0 && (style & SS_TYPEMASK) == SS_OWNERDRAW;
        if (!button && !owner_static) continue;
        DRAWITEMSTRUCT item{};
        item.CtlType = button ? ODT_BUTTON : ODT_STATIC;
        item.CtlID = static_cast<UINT>(GetDlgCtrlID(control));
        item.hwndItem = control;
        item.hDC = dc;
        GetClientRect(control, &item.rcItem);
        item.itemState = (GetFocus() == control ? ODS_FOCUS : 0U) | (IsWindowEnabled(control) ? 0U : ODS_DISABLED);
        drawn = tab.draw_item(item, scale, theme) && drawn;
    }
    SelectObject(dc, old);
    DeleteObject(bitmap);
    DeleteDC(dc);
    return drawn;
}

// Final fix wave I3: a row's ⋯ (移除 after a confirmation whose focus is
// 取消; 重新配對 replacing the old record only after the new pairing), and
// the window's ⋯ (版本).
void probe_row_menus(AppWindow& app, FakeEnrollment& fake, const std::wstring& long_name, const Expect& expect) {
    using Panel = ConnectTab::Panel;
    using rwn::viewer::ForgetHostResult;
    auto& tab = app.connect_tab();
    const HWND viewport = app.viewport();
    const HWND window = app.window();
    const auto click = [&](const HWND control) {
        SendMessageW(viewport, WM_COMMAND, MAKEWPARAM(GetDlgCtrlID(control), BN_CLICKED),
                     reinterpret_cast<LPARAM>(control));
    };
    const auto text = [](const Str key) { return std::wstring(rwn::ui::text(key)); };
    app.set_devices(probe_entries(long_name, 0));
    fake.forgotten.clear();
    const HWND cancel = tab.control(ConnectTab::cancel_id);
    const HWND remove = tab.control(ConnectTab::remove_id);
    const HWND heading = tab.control(ConnectTab::heading_id);
    const HWND message = tab.control(ConnectTab::message_id);

    // 移除: a confirmation naming the device; the focus on 取消.
    tab.row_command(0, RowCommand::remove);
    expect(tab.panel() == Panel::remove && shows(remove) && shows(cancel) &&
               !shows(tab.control(ConnectTab::edit_id)) && !shows(tab.add_button()) &&
               window_text(heading) == L"Office-PC" &&
               window_text(message) == rwn::ui::format(Str::row_remove_confirm, L"Office-PC") &&
               window_text(remove) == text(Str::remove_action),
           "移除 asks first, naming the device");
    expect(GetFocus() == cancel, "the removal question puts the focus on 取消");
    SendMessageW(window, WM_COMMAND, IDOK, 0);
    SendMessageW(viewport, WM_COMMAND, IDOK, 0);
    SendMessageW(viewport, WM_COMMAND, MAKEWPARAM(ConnectTab::remove_id, BN_CLICKED), 0);  // not from the button
    MSG enter{cancel, WM_KEYDOWN, VK_RETURN, 0, 0, {}};
    IsDialogMessageW(window, &enter);
    SendMessageW(remove, WM_KEYDOWN, VK_RETURN, 0);
    pump_until([] { return false; }, 50);
    expect(fake.forgotten.empty() && tab.panel() == Panel::remove, "Enter and IDOK never remove a device");
    click(cancel);
    expect(tab.panel() == Panel::closed && fake.forgotten.empty() && tab.rows().mine.size() == 3,
           "取消 keeps the device");
    expect(GetFocus() == tab.row_buttons()[0], "取消 gives the focus back to the row");
    // A removal that could not finish says so; nothing is claimed.
    fake.forget_result = ForgetHostResult::incomplete;
    tab.row_command(0, RowCommand::remove);
    click(remove);
    expect(tab.panel() == Panel::remove && fake.forgotten == std::vector<std::string>{std::string(office_id)} &&
               window_text(message) == rwn::ui::format(Str::row_remove_failed, L"Office-PC") && GetFocus() == cancel,
           "a removal that fails says so and keeps the focus on 取消");
    click(cancel);
    fake.forget_result = ForgetHostResult::removed;
    fake.forgotten.clear();
    tab.row_command(0, RowCommand::remove);
    click(remove);
    expect(tab.panel() == Panel::closed && fake.forgotten == std::vector<std::string>{std::string(office_id)},
           "移除 after the confirmation forgets the record and its pairing");
    // The Mac row offers no 移除; a nearby row has no menu.
    fake.forgotten.clear();
    tab.row_command(2, RowCommand::remove);
    tab.row_command(3, RowCommand::remove);
    expect(tab.panel() == Panel::closed && fake.forgotten.empty(), "no 移除 on the Mac or a nearby device");

    // 重新配對: the pairing panel with the last address; the old record goes
    // only once the new pairing is listed.
    const HWND edit = tab.control(ConnectTab::edit_id);
    tab.row_command(1, RowCommand::repair);
    expect(tab.panel() == Panel::address && window_text(edit) == L"100.96.8.10" &&
               tab.panel_message() == rwn::ui::format(Str::repair_message, long_name) && GetFocus() == edit,
           "重新配對 opens the pairing panel with the device's address");
    click(cancel);
    expect(tab.panel() == Panel::closed && fake.forgotten.empty(), "a cancelled 重新配對 removes nothing");
    tab.row_command(1, RowCommand::repair);
    click(tab.control(ConnectTab::pair_id));
    expect(pump_until([&] { return tab.panel() == Panel::compare; }), "重新配對 pairs at that address");
    click(tab.control(ConnectTab::match_id));
    expect(fake.forgotten.empty(), "the old record stays while the new pairing runs");
    // Follow-up: a new pairing of ANOTHER device (another host device id,
    // e.g. paired meanwhile elsewhere) is listed first: both records stay.
    auto entries = probe_entries(long_name, 0);
    entries.insert(entries.begin() + 2, DeviceEntry{DeviceEntry::Kind::windows, "0a0a0a0a0a0a0a0a0a0a0a0a", L"Other-PC",
                                                    true, false, std::string("100.96.8.10"),
                                                    "fedcba9876543210fedcba9876543210"});
    app.set_devices(entries);
    fake.release = true;
    expect(pump_until([&] { return tab.panel() == Panel::closed && !fake.running; }),
           "the re-pair completes while another device is listed");
    expect(fake.forgotten.empty(), "a new pairing of another device never replaces the old record");
    // The same with a new pairing whose device id is unknown: kept too.
    app.set_devices(probe_entries(long_name, 0));
    tab.row_command(1, RowCommand::repair);
    click(tab.control(ConnectTab::pair_id));
    expect(pump_until([&] { return tab.panel() == Panel::compare; }), "重新配對 pairs again");
    click(tab.control(ConnectTab::match_id));
    entries = probe_entries(long_name, 0);
    entries.insert(entries.begin() + 2, DeviceEntry{DeviceEntry::Kind::windows, "0b0b0b0b0b0b0b0b0b0b0b0b", long_name,
                                                    true, false, std::string("100.96.8.10"), ""});
    app.set_devices(entries);
    fake.release = true;
    expect(pump_until([&] { return tab.panel() == Panel::closed && !fake.running; }),
           "the re-pair completes with an unidentified new record");
    expect(fake.forgotten.empty(), "a new pairing not known to be the same device never replaces the old record");
    // The new pairing of the same device (same host device id) is listed
    // (hosts.json, as a refresh would read it): it replaces the old record.
    app.set_devices(probe_entries(long_name, 0));
    tab.row_command(1, RowCommand::repair);
    click(tab.control(ConnectTab::pair_id));
    expect(pump_until([&] { return tab.panel() == Panel::compare; }), "重新配對 pairs a third time");
    click(tab.control(ConnectTab::match_id));
    entries = probe_entries(long_name, 0);
    entries.insert(entries.begin() + 2, DeviceEntry{DeviceEntry::Kind::windows, "fedcba9876543210fedcba98", long_name,
                                                    true, false, std::string("100.96.8.10"),
                                                    std::string(repair_device_id)});
    app.set_devices(entries);
    fake.release = true;
    expect(pump_until([&] { return tab.panel() == Panel::closed && !fake.running; }),
           "the new pairing completes");
    expect(fake.forgotten == std::vector<std::string>{"89abcdef0123456789abcdef"},
           "after the new pairing the old record is replaced");
    app.set_devices(probe_entries(long_name, 0));

    // The window's ⋯: 版本 and 開啟記錄.
    expect(app_menu_items() == std::vector{AppCommand::version, AppCommand::open_logs, AppCommand::auto_update} &&
               app_command_label(AppCommand::version) == Str::app_menu_version &&
               app_command_label(AppCommand::open_logs) == Str::app_menu_logs &&
               app_command_label(AppCommand::auto_update) == Str::update_auto_check,
           "the window's ⋯ offers 版本, 開啟記錄 and 自動檢查更新");
    RECT before{};
    GetWindowRect(viewport, &before);
    expect(!app.version_shown() && !shows(app.version_line()), "the version line waits for 版本");
    app.app_command(AppCommand::open_logs);  // a probe without a data root opens nothing
    expect(fake.opened.empty(), "開啟記錄 in a probe never touches the real data root");
    app.app_command(AppCommand::version);
    RECT after{}, line{};
    GetWindowRect(viewport, &after);
    GetWindowRect(app.version_line(), &line);
    expect(app.version_shown() && shows(app.version_line()) &&
               window_text(app.version_line()) == rwn::ui::format(Str::app_version, LANPILOT_APP_VERSION) &&
               after.bottom < before.bottom && line.top >= after.bottom,
           "版本 shows the version under the content");
    const auto shown_version = std::wstring_view(LANPILOT_APP_VERSION);
    expect(!shown_version.empty() && shown_version != L"0.0.0", "the version comes from the build");
}

void probe_host_tab(AppWindow& app, FakeHost& fake, const std::wstring& long_name, const Expect& expect) {
    using View = HostTab::View;
    using Panel = HostTab::Panel;
    auto& tab = app.host_tab();
    const HWND viewport = app.viewport();
    const HWND window = app.window();
    const auto click = [&](const HWND control) {
        SendMessageW(viewport, WM_COMMAND, MAKEWPARAM(GetDlgCtrlID(control), BN_CLICKED),
                     reinterpret_cast<LPARAM>(control));
    };
    const auto settle = [&] { return pump_until([&] { return !tab.busy(); }); };
    const auto text = [](const Str key) { return std::wstring(rwn::ui::text(key)); };
    const auto separator = text(Str::status_separator);
    const auto switch_name = [&](const Str label, const std::wstring& device, const bool on) {
        return text(label) + L" " + device + separator + text(on ? Str::toggle_on : Str::toggle_off);
    };
    const HWND hosting = tab.control(HostTab::hosting_id);
    const HWND retry = tab.control(HostTab::retry_id);
    const HWND audio = tab.control(HostTab::audio_id);
    const HWND message = tab.control(HostTab::message_id);
    const auto hosting_named = [&](const Str state) {
        return window_text(hosting) == text(Str::allow_remote) + separator + text(state);
    };
    const auto device = [&](const unsigned seed) {
        // Named, not a temporary: find_by_tag points into it.
        const auto registry = fake.registry();
        const auto* found = registry.find_by_tag(probe_tag(seed));
        return found ? std::optional<rwn::host::TrustedDevice>(*found) : std::nullopt;
    };

    expect(!shows(hosting) && !shows(retry), "the 這台電腦 tab's controls hide on the connect tab");

    // R4.1 / Review Focus 1: the service is missing (a standard user, or UAC declined).
    fake.status = ServiceStatus::missing;
    app.show_tab(Tab::this_pc);
    expect(settle() && tab.view() == View::missing, "a missing service is the missing state");
    expect(shows(hosting) && IsWindowEnabled(hosting) && hosting_named(Str::host_state_missing),
           "missing: 允許遠端控制 shows off and offers the install");
    expect(tab.status_message() == text(Str::host_missing) && window_text(message) == text(Str::host_missing),
           "missing: an explanation, read by assistive technology");
    expect(shows(retry) && window_text(retry) == text(Str::host_retry), "missing: a retry");
    expect(tab.device_count() == 0 && !shows(audio) && !shows(tab.control(HostTab::code_id)),
           "missing: no trust edits, no sound switch, no device code");
    expect(fake.count("") == 0, "a missing service is never asked through the pipe");
    expect(host_tab_draws(app), "missing: the tab draws");
    expect(window_text(tab.control(HostTab::name_id)) == text(Str::info_name) + L" DESKTOP-PROBE" &&
               window_text(tab.control(HostTab::address_first_id)) == text(Str::info_addresses) + L" 192.168.0.15" &&
               window_text(tab.control(HostTab::address_first_id + 1)) ==
                   text(Str::info_addresses) + L" " + rwn::ui::format(Str::detail_tailscale, L"100.96.8.10"),
           "this computer's name and LAN and Tailscale addresses are named lines");
    const int before_retry = fake.count("");
    click(retry);
    expect(settle() && tab.view() == View::missing && fake.count("") == before_retry,
           "retry reads the state again");

    // R4.4: a declined UAC prompt leaves the switch off with a message; one
    // install at a time.
    fake.install_result = InstallResult::declined;
    fake.hold_install = true;
    click(hosting);
    click(hosting);
    pump_until([] { return false; }, 50);
    expect(tab.notice() == text(Str::install_running), "the install says it waits for the administrator prompt");
    fake.hold_install = false;
    expect(settle() && fake.installs == 1, "the elevated install runs once");
    expect(tab.view() == View::missing && hosting_named(Str::host_state_missing) &&
               tab.notice() == text(Str::install_declined) &&
               window_text(tab.control(HostTab::notice_id)) == text(Str::install_declined),
           "a declined install leaves the switch off with a message");
    fake.install_result = InstallResult::unavailable;
    click(hosting);
    expect(settle() && fake.installs == 2 && tab.notice() == text(Str::install_unavailable) &&
               tab.view() == View::missing,
           "no installed host program: reported, nothing installed");
    {
        std::atomic_bool cancelled{false};
        expect(!installed_agent() && launch_service_install(nullptr, cancelled) == InstallResult::unavailable,
               "a development build has no installed agent and elevates nothing");
        // Fix round 1 (M1): the wait for the install ends within its limit.
        expect(install_wait_limit == std::chrono::minutes(3), "the install wait is capped at 3 minutes");
        const HANDLE never = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        const auto started = GetTickCount64();
        expect(never && wait_for_install(never, cancelled, std::chrono::milliseconds(150)) == InstallResult::failed &&
                   GetTickCount64() - started < 3000,
               "an install that never ends is reported failed after the limit");
        if (never) CloseHandle(never);
#if defined(LANPILOT_PROCESS_PROBES)
        // M5: the exits come from cmd.exe, so only in a process-probe build.
        const auto exited = [](const wchar_t* code) -> HANDLE {
            std::wstring command = std::wstring(L"cmd.exe /d /c exit ") + code;
            STARTUPINFOW startup{};
            startup.cb = sizeof(startup);
            PROCESS_INFORMATION process{};
            if (!CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr,
                                &startup, &process))
                return nullptr;
            CloseHandle(process.hThread);
            return process.hProcess;
        };
        const HANDLE ok = exited(L"0");
        const HANDLE bad = exited(L"3");
        expect(ok && wait_for_install(ok, cancelled) == InstallResult::installed, "exit code 0 is installed");
        expect(bad && wait_for_install(bad, cancelled) == InstallResult::failed, "another exit code is failed");
        if (ok) CloseHandle(ok);
        if (bad) CloseHandle(bad);
#endif
    }
    expect(host_tab_draws(app), "missing with a notice: the tab draws");
    // Installed: the fresh list shows the running service (hosting on by default).
    fake.install_result = InstallResult::installed;
    click(hosting);
    expect(settle() && fake.installs == 3 && tab.view() == View::on && tab.notice().empty() &&
               hosting_named(Str::host_state_on),
           "an accepted install is reported by the fresh state");

    // R4.1: installed, but stopped or not answering.
    fake.status = ServiceStatus::stopped;
    click(retry);
    expect(settle() && tab.view() == View::stopped, "a stopped service is the stopped state");
    expect(shows(hosting) && IsWindowEnabled(hosting) && hosting_named(Str::host_state_stopped) &&
               tab.status_message() == text(Str::host_stopped) && shows(retry) && tab.device_count() == 0 &&
               !shows(audio),
           "stopped: the switch offers the repair, an explanation and a retry, no trust edits");
    expect(host_tab_draws(app), "stopped: the tab draws");
    // Task 6 (Task 4 M4): a stopped or disabled service gets the same elevated
    // install (it repairs and starts the service), not only Retry.
    fake.install_result = InstallResult::installed;
    click(hosting);
    expect(settle() && fake.installs == 4 && tab.view() == View::on && tab.notice().empty(),
           "stopped: the switch runs the elevated install once and the fresh state shows it running");
    fake.status = ServiceStatus::stopped;
    click(retry);
    expect(settle() && tab.view() == View::stopped, "stopped again");
    fake.status = ServiceStatus::running;
    fake.reachable = false;
    click(retry);
    expect(settle() && tab.view() == View::stopped, "a service that does not answer is the stopped state");
    fake.reachable = true;
    fake.oversize = true;
    click(retry);
    expect(settle() && tab.view() == View::unreadable && tab.status_message() == text(Str::host_unreadable) &&
               shows(retry) && tab.device_count() == 0 && !IsWindowEnabled(hosting),
           "a reply over 64 KiB is refused: unreadable, nothing shown from it");
    expect(host_tab_draws(app), "unreadable: the tab draws");
    fake.oversize = false;

    // Fix round 1 (M2): not the console's signed-in user: said so, no retry
    // promised, nothing to change.
    fake.not_console = true;
    click(retry);
    expect(settle() && tab.view() == View::refused, "a refused caller is the refused state");
    expect(tab.status_message() == text(Str::host_refused) && window_text(message) == text(Str::host_refused) &&
               hosting_named(Str::host_state_refused) && !IsWindowEnabled(hosting) && !shows(retry) &&
               tab.device_count() == 0 && !shows(audio) && !shows(tab.control(HostTab::code_id)),
           "refused: only the person at this computer can change host settings");
    expect(rwn::ui::text(Str::host_refused, Language::zh_tw) == L"只有在這台電腦前登入的使用者可以變更主機設定" &&
               rwn::ui::text(Str::host_refused, Language::en) ==
                   L"Only the person signed in at this computer can change host settings",
           "refused: the agreed copy");
    expect(host_tab_draws(app), "refused: the tab draws");
    fake.not_console = false;

    // R4.1: hosting off, then on through the switch (R4.3: never optimistic).
    static_cast<void>(fake.core->manage("hosting 0"));
    tab.refresh();
    expect(settle() && tab.view() == View::off, "hosting off is the off state");
    expect(shows(hosting) && IsWindowEnabled(hosting) && hosting_named(Str::host_state_off) &&
               tab.status_message() == text(Str::host_off) && !shows(retry) && shows(audio),
           "off: the switch turns hosting on");
    expect(tab.device_count() == 2, "the trusted devices are listed");
    expect(host_tab_draws(app), "off: the tab draws");
    SetFocus(hosting);
    click(hosting);
    expect(tab.view() == View::off && hosting_named(Str::host_state_off),
           "the switch does not change before the service answers");
    expect(settle() && tab.view() == View::on && fake.registry().hosting() && hosting_named(Str::host_state_on) &&
               tab.status_message() == text(Str::host_on),
           "on: hosting 1 went through the pipe and the fresh list shows it");
    expect(GetFocus() == hosting, "the switch keeps the focus");
    expect(host_tab_draws(app), "on: the tab draws");

    // The trusted devices and their switches.
    auto laptop = tab.device_controls(0);
    auto other = tab.device_controls(1);
    expect(window_text(laptop[0]) == text(Str::row_more_name) + L" Laptop" &&
               window_text(laptop[1]) == switch_name(Str::always_accept, L"Laptop", false) &&
               window_text(laptop[2]) == switch_name(Str::keyboard_mouse, L"Laptop", true) &&
               window_text(laptop[3]) == switch_name(Str::sound, L"Laptop", false) &&
               window_text(other[1]) == switch_name(Str::always_accept, long_name, true),
           "each switch is named with its device and state");
    click(laptop[1]);
    expect(window_text(laptop[1]) == switch_name(Str::always_accept, L"Laptop", false),
           "a device switch waits for the service");
    expect(settle() && device(1) && device(1)->always_accept &&
               window_text(tab.device_controls(0)[1]) == switch_name(Str::always_accept, L"Laptop", true),
           "一律接受 is set through the pipe");
    click(tab.device_controls(1)[2]);
    expect(settle() && device(2) && device(2)->allow_input, "鍵鼠 is set through the pipe");
    // R4.3: a refused write is visible: the fresh list, and a message.
    fake.refuse_changes = true;
    click(tab.device_controls(0)[2]);
    expect(settle() && device(1) && device(1)->allow_input &&
               window_text(tab.device_controls(0)[2]) == switch_name(Str::keyboard_mouse, L"Laptop", true) &&
               tab.notice() == text(Str::change_refused),
           "a refused change shows the current setting and says so");
    fake.refuse_changes = false;
    static_cast<void>(fake.core->manage("set " + rwn::transport::pairing_id(probe_tag(1)) + " allow_audio 1"));
    click(tab.device_controls(0)[1]);
    expect(settle() && window_text(tab.device_controls(0)[3]) == switch_name(Str::sound, L"Laptop", true) &&
               tab.notice().empty(),
           "every answer redraws the list as the service has it");

    // 分享系統聲音: the global switch; a device's 聲音 applies only while it is on.
    expect(window_text(audio) == text(Str::share_system_audio) + separator + text(Str::toggle_on),
           "the sound switch is named with its state");
    click(audio);
    expect(settle() && !fake.registry().audio() && fake.count("audio 0") == 1 &&
               window_text(audio) == text(Str::share_system_audio) + separator + text(Str::toggle_off) &&
               !IsWindowEnabled(tab.device_controls(0)[3]) && !IsWindowEnabled(tab.device_controls(1)[3]),
           "sound off: no device's 聲音 applies");
    expect(fake.registry().find_by_tag(probe_tag(1))->allow_audio, "the devices keep their own sound choice");
    // Fix round 1 (M3): the device's 聲音 says the system sound is off.
    expect(window_text(tab.device_controls(0)[3]) ==
                   switch_name(Str::sound, L"Laptop", true) + text(Str::sound_off_qualifier) &&
               window_text(tab.device_controls(1)[3]) ==
                   switch_name(Str::sound, long_name, true) + text(Str::sound_off_qualifier) &&
               window_text(tab.device_controls(0)[2]) == switch_name(Str::keyboard_mouse, L"Laptop", true),
           "sound off: each 聲音 name says the system sound is off");
    expect(rwn::ui::text(Str::sound_off_qualifier, Language::zh_tw) == L"（系統聲音已關閉）" &&
               rwn::ui::text(Str::sound_off_qualifier, Language::en) == L" (system sound off)",
           "sound off: the agreed qualifier");
    // Fix round 1 (I1): the detail promises only what is enforced.
    expect(rwn::ui::text(Str::audio_off_detail, Language::zh_tw) == L"從下一次連線開始，所有裝置都不會收到這台電腦的聲音" &&
               rwn::ui::text(Str::audio_off_detail, Language::en) ==
                   L"Starting with the next connection, no device hears this computer.",
           "sound off: the detail says it applies from the next connection");
    expect(host_tab_draws(app), "sound off: the tab draws");
    click(audio);
    expect(settle() && fake.registry().audio() && IsWindowEnabled(tab.device_controls(0)[3]), "sound on again");
    expect(window_text(tab.device_controls(0)[3]) == switch_name(Str::sound, L"Laptop", true),
           "sound on: no qualifier");

    // R4.5: only the 8-digit device code; no full id, pairing id or key.
    const auto code = window_text(tab.control(HostTab::code_id));
    expect(shows(tab.control(HostTab::code_id)) && code == text(Str::info_code) + L" 7F3A-91C2",
           "the device code is XXXX-XXXX");
    // 剪貼簿: on unless turned off, and only with 鍵鼠.
    expect(window_text(tab.device_controls(0)[4]) == switch_name(Str::clipboard, L"Laptop", true) &&
               IsWindowEnabled(tab.device_controls(0)[4]), "剪貼簿 is on for a device with 鍵鼠");
    click(tab.device_controls(0)[4]);
    expect(settle() && device(1) && !device(1)->allow_clipboard &&
               window_text(tab.device_controls(0)[4]) == switch_name(Str::clipboard, L"Laptop", false),
           "剪貼簿 is set through the pipe");
    static_cast<void>(fake.core->manage("set " + rwn::transport::pairing_id(probe_tag(1)) + " allow_input 0"));
    tab.refresh();
    expect(settle() && !IsWindowEnabled(tab.device_controls(0)[4]) &&
               window_text(tab.device_controls(0)[4]) ==
                   switch_name(Str::clipboard, L"Laptop", false) + text(Str::clipboard_off_qualifier),
           "剪貼簿 needs 鍵鼠, and says so");
    static_cast<void>(fake.core->manage("set " + rwn::transport::pairing_id(probe_tag(1)) + " allow_input 1"));
    tab.refresh();
    settle();
    // Final fix wave M6: an older service without `audio` or `code` is not
    // unreadable: those two say 請更新主機服務, everything else stays.
    expect(!shows(tab.control(HostTab::audio_update_id)), "a current service: no 請更新主機服務");
    fake.old_service = true;
    tab.refresh();
    expect(settle() && tab.view() == View::on && tab.device_count() == 2, "an older service is still readable");
    expect(!shows(audio) && shows(tab.control(HostTab::audio_update_id)) &&
               window_text(tab.control(HostTab::audio_update_id)) == text(Str::host_update_service),
           "no 分享系統聲音 switch: 請更新主機服務 in its card");
    expect(shows(tab.control(HostTab::code_id)) &&
               window_text(tab.control(HostTab::code_id)) ==
                   text(Str::info_code) + L" " + text(Str::host_update_service),
           "no device code: 請更新主機服務 in its place");
    expect(rwn::ui::text(Str::host_update_service, Language::zh_tw) == L"請更新主機服務" &&
               rwn::ui::text(Str::host_update_service, Language::en) == L"Update the host service",
           "the agreed words in zh-TW and en");
    expect(host_tab_draws(app), "an older service: the tab draws");
    fake.old_service = false;
    tab.refresh();
    expect(settle() && shows(audio) && !shows(tab.control(HostTab::audio_update_id)),
           "an updated service: the switch is back");
    std::vector<std::wstring> shown;
    for (const HWND control : tab.controls()) shown.push_back(window_text(control));
    shown.push_back(tab.status_message());
    shown.push_back(tab.notice());
    const std::vector<std::string> secrets{std::string(probe_device_id), std::string(probe_device_id.substr(8)),
                                           "D4E5F607", rwn::transport::pairing_id(probe_tag(1)),
                                           rwn::transport::pairing_id(probe_tag(2))};
    const auto leaks = [&] {
        for (const auto& value : shown) {
            std::wstring upper = value;
            for (auto& ch : upper) ch = static_cast<wchar_t>(towupper(ch));
            for (const auto& secret : secrets) {
                std::wstring wide(secret.begin(), secret.end());
                for (auto& ch : wide) ch = static_cast<wchar_t>(towupper(ch));
                if (upper.find(wide) != std::wstring::npos) return true;
            }
        }
        return false;
    };
    expect(!leaks(), "no full device id or pairing id on the tab");

    // Rename through ⋯ (valid_device_name rules, checked before sending).
    laptop = tab.device_controls(0);
    click(laptop[0]);
    const HWND edit = tab.control(HostTab::edit_id);
    expect(tab.panel() == Panel::edit && shows(edit) && window_text(edit) == L"Laptop" && GetFocus() == edit,
           "⋯ opens the device panel with its name in the field");
    expect(GetWindow(edit, GW_HWNDPREV) == tab.control(HostTab::panel_label_id) &&
               window_text(tab.control(HostTab::panel_label_id)) == text(Str::rename_label) &&
               window_text(tab.control(HostTab::panel_heading_id)) == L"Laptop",
           "the name field is named by the label before it");
    expect(!shows(hosting) && !shows(laptop[1]) && !shows(audio), "the panel shows in place of the list");
    expect(host_tab_draws(app), "the device panel draws");
    SetWindowTextW(edit, std::wstring(65, L'n').c_str());
    click(tab.control(HostTab::save_id));
    expect(tab.panel() == Panel::edit && tab.panel_message() == text(Str::name_invalid) && fake.count("rename ") == 0,
           "a bad name is refused before anything is sent");
    SetWindowTextW(edit, L"Front desk");
    click(tab.control(HostTab::save_id));
    expect(settle() && tab.panel() == Panel::closed && device(1) && device(1)->name == "Front desk" &&
               fake.count("rename ") == 1,
           "save renames through the pipe and closes the panel");
    expect(GetFocus() == tab.device_controls(0)[0] &&
               window_text(tab.device_controls(0)[0]) == text(Str::row_more_name) + L" Front desk",
           "the focus returns to the device's ⋯");

    // R4.2: remove asks first.
    click(tab.device_controls(1)[0]);
    click(tab.control(HostTab::remove_id));
    const HWND cancel = tab.control(HostTab::cancel_id);
    const HWND confirm = tab.control(HostTab::confirm_id);
    expect(tab.panel() == Panel::confirm && tab.panel_message() == text(Str::remove_confirm) &&
               window_text(tab.control(HostTab::panel_message_id)) == text(Str::remove_confirm) && shows(confirm) &&
               shows(cancel) && !shows(edit),
           "remove asks for confirmation (移除後對方需要重新配對)");
    pump_until([] { return false; }, 100);
    expect(!tab.busy() && fake.count("remove ") == 0 && device(2), "nothing is removed before the confirmation");
    expect(GetFocus() == cancel, "the confirmation puts the focus on cancel");
    SendMessageW(window, WM_COMMAND, IDOK, 0);
    SendMessageW(viewport, WM_COMMAND, IDOK, 0);
    SendMessageW(viewport, WM_COMMAND, MAKEWPARAM(HostTab::confirm_id, BN_CLICKED), 0);
    MSG enter{confirm, WM_KEYDOWN, VK_RETURN, 0, 0, {}};
    IsDialogMessageW(window, &enter);
    pump_until([] { return false; }, 100);
    expect(settle() && fake.count("remove ") == 0 && device(2) && tab.panel() == Panel::confirm,
           "Enter and IDOK never remove");
    click(cancel);
    expect(tab.panel() == Panel::closed && device(2) && GetFocus() == tab.device_controls(1)[0],
           "cancel keeps the device and returns to its ⋯");
    click(tab.device_controls(1)[0]);
    click(tab.control(HostTab::remove_id));
    click(tab.control(HostTab::confirm_id));
    expect(settle() && tab.panel() == Panel::closed && !device(2) && fake.count("remove ") == 1 &&
               tab.device_count() == 1,
           "remove goes through the pipe after the confirmation");
    expect(GetFocus() != nullptr && IsChild(window, GetFocus()) && shows(GetFocus()),
           "the focus stays on a shown control after a removal");

    // G5: names and the tab order on this tab.
    int stops = 0;
    POINT previous{-1, -1};
    bool named = true, ordered = true;
    const HWND first = GetNextDlgTabItem(window, nullptr, FALSE);
    for (HWND item = first; item;) {
        ++stops;
        named = named && GetWindowTextLengthW(item) > 0;
        RECT rect{};
        GetWindowRect(item, &rect);
        ordered = ordered && (rect.top > previous.y || (rect.top == previous.y && rect.left > previous.x));
        previous = {rect.left, rect.top};
        item = GetNextDlgTabItem(window, item, FALSE);
        if (item == first || stops > 40) break;
    }
    // 2 tabs and the window's ⋯ (I3); 允許遠端控制; one device's ⋯ and 4 switches;
    // 分享系統聲音.
    expect(stops == 10 && named && ordered, "this tab's controls are named tab stops in visual order");

    // A long list scrolls; a focused switch comes into view.
    static_cast<void>(fake.core->manage("hosting 1"));
    {
        rwn::host::TrustRegistry registry = fake.registry();
        for (unsigned seed = 10; seed < 16; ++seed)
            registry.upsert({.tag = probe_tag(seed), .name = "Extra-" + std::to_string(seed), .always_accept = false,
                             .allow_input = true, .allow_audio = false,
                             .paired_at = std::chrono::sys_seconds{std::chrono::seconds{1766140900}}});
        registry.save(fake.file());
    }
    tab.refresh();
    expect(settle() && tab.device_count() == 7, "a fresh list shows devices added elsewhere");
    RECT client{};
    GetClientRect(viewport, &client);
    expect(app.content_height() > client.bottom, "a long trusted list is taller than the content area");
    app.scroll_to(0);
    const HWND last = tab.device_controls(6)[4];
    SendMessageW(viewport, WM_COMMAND, MAKEWPARAM(GetDlgCtrlID(last), BN_SETFOCUS), reinterpret_cast<LPARAM>(last));
    RECT at{};
    GetWindowRect(last, &at);
    MapWindowPoints(nullptr, viewport, reinterpret_cast<POINT*>(&at), 2);
    expect(app.scroll() > 0 && at.top >= 0 && at.bottom <= client.bottom, "a focused switch scrolls into view");
    expect(host_tab_draws(app), "a long list draws");
    app.show_tab(Tab::connect);
    settle();
    expect(!shows(hosting) && !shows(tab.device_controls(0)[1]), "the connect tab hides this tab's controls");
}

// G3: the 這台電腦 tab's rectangles at one DPI and language, at the content
// width of the minimum window (scroll bar included) and a wide one, for every
// shape the four states take; every text it draws fits its box.
void check_host_layout(const HDC dc, const Scale scale, const Language language, const std::wstring& long_name,
                       const Expect& expect) {
    const int ring = scale.px(4);
    const auto ringed = [&](RECT r) {
        InflateRect(&r, ring, ring);
        return r;
    };
    const auto text = [&](const Str key) { return std::wstring(rwn::ui::text(key, language)); };
    const auto line_fits = [&](const HFONT font, const std::wstring& value, const RECT box) {
        return rwn::ui::measure_text(dc, font, value).cx <= width_of(box) && line_height(dc, font) <= height_of(box);
    };
    const auto wrapped_height = [&](const HFONT font, const std::wstring_view value, const int box_width) {
        const auto old = SelectObject(dc, font);
        RECT box{0, 0, box_width, 0};
        DrawTextW(dc, value.data(), static_cast<int>(value.size()), &box,
                  DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX | DT_LEFT);
        SelectObject(dc, old);
        return std::pair{static_cast<int>(box.right), static_cast<int>(box.bottom)};
    };
    const auto wrapped_fits = [&](const HFONT font, const std::wstring& value, const RECT box, const int lines) {
        const auto old = SelectObject(dc, font);
        RECT calc{0, 0, width_of(box), 0};
        DrawTextW(dc, value.data(), static_cast<int>(value.size()), &calc,
                  DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX | DT_LEFT);
        SelectObject(dc, old);
        return calc.right <= width_of(box) && calc.bottom <= height_of(box) &&
               calc.bottom <= line_height(dc, font) * lines;
    };
    const HFONT heading_font = rwn::ui::font(scale, 16, FW_SEMIBOLD);
    const HFONT body_font = rwn::ui::font(scale, 14, FW_NORMAL);
    const HFONT small_font = rwn::ui::font(scale, rwn::ui::FontRole::caption);
    const HFONT button_font = rwn::ui::font(scale, 14, FW_SEMIBOLD);
    const int bar = GetSystemMetricsForDpi(SM_CXVSCROLL, scale.dpi);
    for (const int width : {scale.px(rwn::ui::min_window_width_dip) - bar, scale.px(900)}) {
        for (const bool running : {false, true}) {
            for (const std::size_t addresses : {std::size_t{0}, std::size_t{1}, maximum_shown_addresses}) {
                for (const std::size_t devices : {std::size_t{0}, std::size_t{3}}) {
                    const HostTabShape shape{.retry = !running, .notice = devices == 0, .code = running,
                                             .addresses = addresses, .devices = running ? devices : 0,
                                             .audio = running};
                    const auto l = layout_host_tab(shape, scale, width);
                    const RECT area{0, 0, width, l.height};
                    expect(l.height > 0 && contains(area, l.hosting_title) && contains(area, ringed(l.hosting_toggle)),
                           "host: the 允許遠端控制 row inside the content with focus-ring room");
                    expect(!overlaps(l.hosting_title, ringed(l.hosting_toggle)),
                           "host: the switch never overlaps its title");
                    expect(contains(area, l.status_card) && l.hosting_title.bottom <= l.status_card.top &&
                               l.status_card.bottom <= l.trusted_heading.top &&
                               l.trusted_heading.bottom <= l.trusted_card.top && contains(area, l.trusted_card),
                           "host: sections stack in visual order");
                    std::vector<RECT> in_status{l.status_dot, l.status_label, l.message, l.name_label, l.name_value,
                                                l.addresses_label};
                    if (shape.notice) in_status.push_back(l.notice);
                    if (shape.retry) in_status.push_back(ringed(l.retry));
                    if (shape.code) {
                        in_status.push_back(l.code_label);
                        in_status.push_back(l.code_value);
                    }
                    for (const auto& r : l.addresses) in_status.push_back(r);
                    for (const auto part : in_status)
                        expect(contains(l.status_card, part), "host: status parts inside their card");
                    for (std::size_t i = 0; i < in_status.size(); ++i)
                        for (std::size_t j = i + 1; j < in_status.size(); ++j)
                            expect(!overlaps(in_status[i], in_status[j]), "host: status parts never overlap");
                    expect(l.addresses.size() == std::max<std::size_t>(1, addresses),
                           "host: one line per address (or the no-address line)");
                    expect(shape.retry == (width_of(l.retry) > 0) && shape.notice == (width_of(l.notice) > 0) &&
                               shape.code == (width_of(l.code_value) > 0) && shape.audio == (width_of(l.audio_card) > 0),
                           "host: a part exactly when its state has it");
                    expect(line_fits(heading_font, text(Str::allow_remote), l.hosting_title),
                           "host: 允許遠端控制 fits");
                    for (const auto key : {Str::host_state_checking, Str::host_state_missing, Str::host_state_stopped,
                                           Str::host_state_unreadable, Str::host_state_off, Str::host_state_on})
                        expect(line_fits(small_font, text(key), l.status_label), "host: status label fits");
                    expect(l.status_label.left >= l.status_dot.right &&
                               l.status_label.left - l.status_dot.right <= scale.px(8) &&
                               l.status_dot.top >= l.status_label.top && l.status_dot.bottom <= l.status_label.bottom,
                           "host: the status dot sits beside its label");
                    for (const auto key : {Str::host_checking, Str::host_missing, Str::host_stopped,
                                           Str::host_unreadable, Str::host_off, Str::host_on})
                        expect(wrapped_fits(body_font, text(key), l.message, host_message_lines),
                               "host: state message fits its lines");
                    if (shape.notice)
                        for (const auto key : {Str::install_running, Str::install_declined, Str::install_failed,
                                               Str::install_unavailable, Str::change_refused})
                            expect(wrapped_fits(body_font, text(key), l.notice, host_notice_lines),
                                   "host: notice fits its lines");
                    // Final fix wave M1: sized to the measured lines, the boxes hold
                    // the text and leave no empty line under it.
                    const int text_width = host_text_width(scale, width);
                    const int line = line_height(dc, body_font);
                    for (const auto key : {Str::host_checking, Str::host_missing, Str::host_stopped,
                                           Str::host_unreadable, Str::host_off, Str::host_on}) {
                        auto measured = shape;
                        measured.message_lines = rwn::ui::wrapped_lines(body_font, text(key), text_width);
                        const auto m = layout_host_tab(measured, scale, width);
                        expect(width_of(m.message) == text_width &&
                                   wrapped_fits(body_font, text(key), m.message, measured.message_lines) &&
                                   height_of(m.message) - wrapped_height(body_font, text(key), text_width).second <
                                       std::max(line, scale.px(20)) &&
                                   contains(m.status_card, m.addresses.back()),
                               "host: the explanation box is as tall as its wrapped lines (M1)");
                    }
                    if (shape.notice)
                        for (const auto key : {Str::install_running, Str::install_failed, Str::change_refused}) {
                            auto measured = shape;
                            measured.notice_lines = rwn::ui::wrapped_lines(body_font, text(key), text_width);
                            const auto m = layout_host_tab(measured, scale, width);
                            expect(wrapped_fits(body_font, text(key), m.notice, measured.notice_lines) &&
                                       height_of(m.notice) - wrapped_height(body_font, text(key), text_width).second <
                                           std::max(line, scale.px(20)),
                                   "host: the notice box is as tall as its wrapped lines (M1)");
                        }
                    if (shape.retry)
                        expect(rwn::ui::measure_text(dc, button_font, text(Str::host_retry)).cx <=
                                   width_of(l.retry) - 2 * scale.px(rwn::ui::grid_dip),
                               "host: retry label fits its button");
                    for (const auto& [box, key] : {std::pair{l.name_label, Str::info_name},
                                                   std::pair{l.addresses_label, Str::info_addresses},
                                                   std::pair{l.code_label, Str::info_code}})
                        if (width_of(box) > 0) expect(line_fits(body_font, text(key), box), "host: info label fits");
                    expect(line_fits(body_font, L"DESKTOP-ABCDEFGHIJK", l.name_value) &&
                               line_fits(body_font, text(Str::addresses_none), l.addresses[0]) &&
                               line_fits(body_font, fill_slot(Str::detail_tailscale, language, L"100.101.102.103"),
                                         l.addresses[0]),
                           "host: name and address values fit");
                    if (shape.code)
                        expect(line_fits(body_font, L"7F3A-91C2", l.code_value), "host: device code fits");
                    expect(line_fits(heading_font, text(Str::trusted_devices), l.trusted_heading),
                           "host: 信任的裝置 fits");
                    RECT inner = l.trusted_card;
                    InflateRect(&inner, -scale.px(16), -scale.px(8));
                    if (shape.devices == 0)
                        for (const auto key : {Str::trusted_empty, Str::trusted_unavailable})
                            expect(wrapped_fits(body_font, text(key), inner, 2), "host: empty trusted card text fits");
                    expect(l.devices.size() == shape.devices, "host: one block per device");
                    for (std::size_t i = 0; i < l.devices.size(); ++i) {
                        const auto& d = l.devices[i];
                        expect(contains(l.trusted_card, d.block) && (i == 0 || d.block.top >= l.devices[i - 1].block.bottom),
                               "host: device blocks stack inside the card");
                        std::vector<RECT> parts{d.name, ringed(d.more)};
                        for (std::size_t k = 0; k < host_device_switches; ++k) {
                            parts.push_back(d.label[k]);
                            parts.push_back(ringed(d.toggle[k]));
                        }
                        for (std::size_t a = 0; a < parts.size(); ++a) {
                            expect(contains(d.block, parts[a]), "host: device parts inside the block with ring room");
                            for (std::size_t b = a + 1; b < parts.size(); ++b)
                                expect(!overlaps(parts[a], parts[b]), "host: device parts never overlap");
                        }
                        for (std::size_t k = 0; k < host_device_switches; ++k)
                            expect(d.toggle[k].top >= d.more.bottom && (k == 0 || d.toggle[k].top >= d.toggle[k - 1].bottom),
                                   "host: ⋯ then the switches, top to bottom");
                        const Str labels[host_device_switches]{Str::always_accept, Str::keyboard_mouse, Str::sound,
                                                               Str::clipboard};
                        for (std::size_t k = 0; k < host_device_switches; ++k)
                            expect(line_fits(body_font, text(labels[k]), d.label[k]), "host: switch label fits");
                        const auto shown = ellipsize(dc, row_name_font(scale), long_name, width_of(d.name));
                        expect(rwn::ui::measure_text(dc, row_name_font(scale), shown).cx <= width_of(d.name) &&
                                   line_height(dc, row_name_font(scale)) <= height_of(d.name),
                               "host: a 64-byte device name fits (ellipsized)");
                        expect(rwn::ui::measure_text(dc, button_font, rwn::ui::text(Str::row_more, language)).cx <=
                                   width_of(d.more) - 2 * scale.px(rwn::ui::grid_dip),
                               "host: ⋯ fits its button");
                    }
                    if (shape.audio) {
                        expect(contains(area, l.audio_card) && l.audio_card.top >= l.trusted_card.bottom,
                               "host: the sound card after the trusted devices");
                        for (const auto part : {l.audio_title, l.audio_detail, ringed(l.audio_toggle)})
                            expect(contains(l.audio_card, part), "host: sound parts inside their card");
                        expect(!overlaps(l.audio_title, ringed(l.audio_toggle)) &&
                                   !overlaps(l.audio_detail, ringed(l.audio_toggle)) &&
                                   !overlaps(l.audio_title, l.audio_detail),
                               "host: sound parts never overlap");
                        expect(line_fits(row_name_font(scale), text(Str::share_system_audio), l.audio_title) &&
                                   wrapped_fits(small_font, text(Str::audio_on_detail), l.audio_detail, 2) &&
                                   wrapped_fits(small_font, text(Str::audio_off_detail), l.audio_detail, 2),
                               "host: sound texts fit");
                    }
                }
            }
        }
        // The ⋯ panel.
        const auto p = layout_host_panel(scale, width);
        expect(p.height > 0 && contains(RECT{0, 0, width, p.height}, p.card), "host panel inside the content");
        const std::vector<RECT> parts{p.heading, p.message, p.label, p.edit, ringed(p.save), ringed(p.close),
                                      ringed(p.remove)};
        for (std::size_t a = 0; a < parts.size(); ++a) {
            expect(contains(p.card, parts[a]), "host panel parts inside the card with ring room");
            for (std::size_t b = a + 1; b < parts.size(); ++b)
                expect(!overlaps(parts[a], parts[b]), "host panel parts never overlap");
        }
        expect(p.close.right <= p.remove.left && p.edit.right <= p.save.left,
               "host panel: close/cancel left of remove/confirm, the field left of save");
        expect(line_height(dc, heading_font) <= height_of(p.heading), "host panel heading holds a line");
        for (const auto key : {Str::remove_confirm, Str::name_invalid, Str::change_refused})
            expect(wrapped_fits(body_font, text(key), p.message, host_panel_message_lines), "host panel message fits");
        expect(line_fits(body_font, text(Str::rename_label), p.label), "host panel label fits");
        expect(line_height(dc, body_font) + 2 * GetSystemMetricsForDpi(SM_CYEDGE, scale.dpi) + 2 <= height_of(p.edit),
               "host panel field holds a line");
        for (const auto& [box, key] :
             {std::pair{p.save, Str::rename_save}, std::pair{p.close, Str::pairing_close},
              std::pair{p.close, Str::pairing_cancel}, std::pair{p.remove, Str::remove_device},
              std::pair{p.remove, Str::remove_action}})
            expect(rwn::ui::measure_text(dc, button_font, text(key)).cx <= width_of(box) - 2 * scale.px(rwn::ui::grid_dip),
                   "host panel button label fits");
    }
}

// ---- the update reminder ----

// Stands in for GitHub: what each check gets back (a body, nothing, or a
// throw), whether it is held (a slow server), how often it ran and on
// which thread. Shared with the worker threads, so it outlives every window.
struct FakeReleases {
    std::mutex mutex;
    std::string body;
    bool none{};    // the network is down: no answer
    bool throws{};  // the fetch fails outright
    std::thread::id thread{};
    std::atomic_int calls{0};
    std::atomic_int in_flight{0};
    std::atomic_bool hold{false};
};

UpdateFetch fake_release_fetch(const std::shared_ptr<FakeReleases>& fake) {
    return [fake]() -> std::optional<std::string> {
        ++fake->in_flight;
        ++fake->calls;
        while (fake->hold) Sleep(5);
        std::optional<std::string> out;
        bool fail{};
        {
            const std::lock_guard lock(fake->mutex);
            fake->thread = std::this_thread::get_id();
            if (!fake->none) out = fake->body;
            fail = fake->throws;
        }
        --fake->in_flight;
        if (fail) throw std::runtime_error("probe");
        return out;
    };
}

[[nodiscard]] std::string release_json(const Version& version, const bool draft = false, const bool prerelease = false) {
    return R"({"url":"https://api.github.com/repos/HayronHgh/LanPilot/releases/1","html_url":"https://evil.example/",)"
           R"("tag_name":"v)" +
           version_string(version) + R"(","draft":)" + (draft ? "true" : "false") + R"(,"prerelease":)" +
           (prerelease ? "true" : "false") +
           R"(,"assets":[{"name":"LanPilot-Setup.exe","tag_name":"v999.0.0","uploader":{"id":1}}],"body":"notes"})";
}

// The banner's rectangles at every DPI, both languages, the minimum window
// and a wide one: inside the window, below the tabs, rings apart, texts fit.
void check_update_banner_layout(const HDC dc, const Expect& expect) {
    for (const auto language : {Language::zh_tw, Language::en}) {
        for (const UINT dpi : {96U, 144U, 192U}) {
            const Scale scale{dpi};
            const int ring = scale.px(focus_room_dip);
            const auto ringed = [ring](RECT r) {
                InflateRect(&r, ring, ring);
                return r;
            };
            const HFONT font = rwn::ui::font(scale, 14, FW_SEMIBOLD);
            const auto tabs = layout_tabs(scale);
            for (const int width : {scale.px(rwn::ui::min_window_width_dip), scale.px(900)}) {
                const auto b = layout_update_banner(scale, width);
                expect(contains(RECT{0, 0, width, scale.px(rwn::ui::min_window_height_dip)}, b.card) &&
                           b.card.top >= ringed(tabs.connect).bottom &&
                           b.card.top >= ringed(layout_header_more(scale, width)).bottom,
                       "update banner inside the window, below the tabs and the ⋯");
                for (const auto part : {b.text, ringed(b.download), ringed(b.skip)})
                    expect(contains(b.card, part), "update banner parts inside its card with focus-ring room");
                expect(!overlaps(ringed(b.download), ringed(b.skip)) && b.download.right <= b.skip.left &&
                           !overlaps(b.text, ringed(b.download)),
                       "update banner: text, 下載 and 略過這個版本 never overlap");
                for (const auto& [box, key] :
                     {std::pair{b.download, Str::update_download}, std::pair{b.skip, Str::update_skip}})
                    expect(rwn::ui::measure_text(dc, font, rwn::ui::text(key, language)).cx <=
                               width_of(box) - 2 * scale.px(rwn::ui::grid_dip),
                           "update banner button label fits");
                expect(rwn::ui::measure_text(dc, font, fill_slot(Str::update_available, language, L"10.10.10")).cx <=
                               width_of(b.text) &&
                           line_height(dc, font) <= height_of(b.text),
                       "update banner text fits at the minimum window");
            }
        }
    }
}

// Review focus 1, 3 and 4 in the real (hidden) window with a fake GitHub:
// the 10 s first check, the banner and its buttons, one tray notice per
// version, 略過這個版本 and a newer release, the switch (off = no request),
// the persisted last check, odd answers, and a quit or close while a check
// is still in flight.
void probe_update(const Expect& expect) {
    namespace fs = std::filesystem;
    using namespace std::chrono_literals;
    using SystemClock = std::chrono::system_clock;
    const auto current = parse_version(std::wstring_view(LANPILOT_APP_VERSION));
    expect(current.has_value(), "the build's version parses");
    if (!current) return;
    const Version newer{current->major, current->minor, current->patch + 1};
    const Version newest{current->major, current->minor + 1, 0};
    const auto window_class = L"LanPilot.AppUpdateProbe." + std::to_wstring(GetCurrentProcessId());
    std::error_code ignored;
    const auto root = fs::temp_directory_path(ignored) / (L"LanPilotUpdateProbe." + std::to_wstring(GetCurrentProcessId()));
    fs::remove_all(root, ignored);
    fs::create_directories(root, ignored);
    const auto file = root / update_settings_file;
    auto fake = std::make_shared<FakeReleases>();
    fake->body = release_json(newer);
    // Whole seconds, as the settings file keeps the last check.
    auto at = std::make_shared<SystemClock::time_point>(std::chrono::floor<std::chrono::seconds>(SystemClock::now()));
    std::vector<std::wstring> opened;
    const auto options = [&](const std::shared_ptr<FakeReleases>& source, const std::wstring& data_root) {
        return AppWindow::Options{.window_class = window_class,
                                  .probe = true,
                                  .data_root = data_root,
                                  .launcher = std::nullopt,
                                  .pairing_engine = {},
                                  .resolver = {},
                                  .host_transport = {},
                                  .host_install = {},
                                  .host_addresses = {},
                                  .computer_name = {},
                                  .open_folder = {},
                                  .forget_host = {},
                                  .update_fetch = fake_release_fetch(source),
                                  .clock = [at] { return *at; },
                                  .open_url = [&opened](const std::wstring& url) { opened.push_back(url); }};
    };
    const auto settle = [](AppWindow& app) { return pump_until([&] { return !app.update_check_running(); }); };
    const auto tick = [&](AppWindow& app) {
        app.update_tick();
        settle(app);
    };
    const auto click = [](AppWindow& app, const HWND button, const int id) {
        SendMessageW(app.window(), WM_COMMAND, MAKEWPARAM(id, BN_CLICKED), reinterpret_cast<LPARAM>(button));
    };
    const auto seconds = [](const SystemClock::time_point t) { return std::chrono::floor<std::chrono::seconds>(t); };
    {
        AppWindow app(options(fake, root.wstring()));
        expect(app.next_update_check() == std::chrono::milliseconds(update_first_delay) && fake->calls == 0 &&
                   !app.update_banner_version() && !shows(app.update_download_button()),
               "the first update check waits 10 s after start, with no banner");
        const auto asked = ProbeClock::now();
        app.update_tick();
        const auto returned = ProbeClock::now() - asked;
        expect(returned < 200ms, "update_tick returns at once");
        settle(app);
        {
            const std::lock_guard lock(fake->mutex);
            expect(fake->calls == 1 && fake->thread != std::thread::id{} && fake->thread != std::this_thread::get_id(),
                   "the check runs once, off the UI thread");
        }
        const auto expected_text = rwn::ui::format(Str::update_available, version_text(newer));
        expect(app.update_banner_version() == newer && shows(app.update_banner_text()) &&
                   shows(app.update_download_button()) && shows(app.update_skip_button()) &&
                   window_text(app.update_banner_text()) == expected_text &&
                   window_text(app.update_download_button()) == rwn::ui::text(Str::update_download) &&
                   window_text(app.update_skip_button()) == rwn::ui::text(Str::update_skip),
               "a newer release shows the banner 「有新版本 X.Y.Z」 [下載] [略過這個版本]");
        expect(app.update_notice_count() == 1, "the tray announces the new version once");
        RECT content{}, skip{}, download{};
        GetWindowRect(app.viewport(), &content);
        GetWindowRect(app.update_skip_button(), &skip);
        GetWindowRect(app.update_download_button(), &download);
        expect(content.top >= skip.bottom && download.right <= skip.left, "the banner sits above the content");
        expect(GetNextDlgTabItem(app.window(), app.more_button(), FALSE) == app.update_download_button() &&
                   GetNextDlgTabItem(app.window(), app.update_download_button(), FALSE) == app.update_skip_button(),
               "下載 and 略過這個版本 follow the ⋯ in the tab order");
        auto saved = load_update_settings(file);
        expect(saved.enabled && saved.last_check == seconds(*at) && saved.notified == newer,
               "the last check time and the announced version are saved");
        expect(app.next_update_check() == std::chrono::milliseconds(update_check_interval), "the next check in 24 h");
        tick(app);
        *at += 23h;
        tick(app);
        expect(fake->calls == 1, "no second check within 24 h");
        *at += 2h;
        tick(app);
        expect(fake->calls == 2 && app.update_banner_version() == newer && app.update_notice_count() == 1,
               "24 h later it checks again; the same version is not announced twice");
        click(app, nullptr, banner_download_id);  // not from the button itself
        expect(opened.empty(), "only the 下載 button opens the release page");
        click(app, app.update_download_button(), banner_download_id);
        expect(opened == std::vector<std::wstring>{L"https://github.com/HayronHgh/LanPilot/releases/tag/v" +
                                                   version_text(newer)} &&
                   opened.front() == release_page_url(newer),
               "下載 opens the release page built from the validated tag (never html_url)");
        click(app, app.update_skip_button(), banner_skip_id);
        saved = load_update_settings(file);
        expect(!app.update_banner_version() && !shows(app.update_banner_text()) && !shows(app.update_skip_button()) &&
                   saved.skipped == newer,
               "略過這個版本 hides the banner and is saved");
        *at += 25h;
        tick(app);
        expect(fake->calls == 3 && !app.update_banner_version() && app.update_notice_count() == 1,
               "a skipped version stays hidden");
        {
            const std::lock_guard lock(fake->mutex);
            fake->body = release_json(newest);
        }
        *at += 25h;
        tick(app);
        expect(fake->calls == 4 && app.update_banner_version() == newest && app.update_notice_count() == 2,
               "a release newer than the skipped one shows (and is announced) again");
        app.app_command(AppCommand::auto_update);
        saved = load_update_settings(file);
        expect(!app.update_checks_enabled() && !saved.enabled && !app.update_banner_version() &&
                   !app.next_update_check(),
               "自動檢查更新 off: saved, no banner, no timer");
        for (int i = 0; i < 3; ++i) {
            *at += 25h;
            tick(app);
        }
        expect(fake->calls == 4, "with checks off, the fetch is never called");
        app.app_command(AppCommand::auto_update);
        expect(app.update_checks_enabled() && load_update_settings(file).enabled &&
                   app.next_update_check() == std::chrono::milliseconds(update_first_delay),
               "自動檢查更新 on again: the next check in 10 s");
        app.app_command(AppCommand::auto_update);  // off, for the restart below
    }
    {   // A restart keeps the switch off: still no request.
        AppWindow app(options(fake, root.wstring()));
        *at += 25h;
        tick(app);
        expect(!app.update_checks_enabled() && !app.next_update_check() && fake->calls == 4,
               "checks stay off across a restart");
        app.app_command(AppCommand::auto_update);
        tick(app);
        expect(fake->calls == 5, "turned on again, a due check runs");
    }
    {   // A restart within 24 h of the last check does not check again.
        AppWindow app(options(fake, root.wstring()));
        *at += 1h;
        tick(app);
        expect(fake->calls == 5 && app.next_update_check() == std::chrono::milliseconds(23h),
               "the last check time survives a restart");
    }
    fs::remove_all(root, ignored);

    {   // No network at sign-in: tried again an hour later, not a day later.
        fs::create_directories(root, ignored);
        auto offline = std::make_shared<FakeReleases>();
        offline->body = release_json(newer);
        offline->none = true;
        AppWindow app(options(offline, root.wstring()));
        tick(app);
        expect(offline->calls == 1 && !app.update_banner_version(), "a check without an answer shows nothing");
        *at += 30min;
        tick(app);
        expect(offline->calls == 1, "no retry within the hour");
        {
            const std::lock_guard lock(offline->mutex);
            offline->none = false;
        }
        *at += 31min;
        tick(app);
        expect(offline->calls == 2 && app.update_banner_version() == newer,
               "an hour after a failed check it is tried again, and the banner shows");
        *at += 2h;
        tick(app);
        expect(offline->calls == 2, "after an answer, the next check waits the full 24 h again");
        fs::remove_all(root, ignored);
    }

    // Review focus 1: odd answers (and none at all) show nothing.
    auto odd = std::make_shared<FakeReleases>();
    std::string truncated = release_json(newer);
    truncated.resize(truncated.size() / 2);
    for (const auto& [body, none, throws] : std::vector<std::tuple<std::string, bool, bool>>{
             {"<!DOCTYPE html><html><body>502 Bad Gateway</body></html>", false, false},
             {R"({"message":"API rate limit exceeded for 203.0.113.9.","documentation_url":"https://docs.github.com/rest"})",
              false, false},
             {truncated, false, false},
             {R"({"draft":false,"prerelease":false,"assets":[{"tag_name":"v)" + version_string(newer) + R"("}]})",
              false, false},
             {release_json(newer, true), false, false},
             {release_json(newer, false, true), false, false},
             {R"({"tag_name":"v)" + version_string(newer) + R"(-beta","draft":false,"prerelease":false})", false, false},
             {std::string(update_response_limit + 1, ' '), false, false},
             {std::string(), true, false},
             {release_json(newer), false, true}}) {
        {
            const std::lock_guard lock(odd->mutex);
            odd->body = body;
            odd->none = none;
            odd->throws = throws;
        }
        AppWindow app(options(odd, {}));
        tick(app);
        expect(!app.update_check_running() && !app.update_banner_version() && app.update_notice_count() == 0,
               "an unexpected answer, no answer or a failed fetch shows nothing");
    }

    // Review focus 3: a slow server never holds the window; quitting or
    // closing while the check is in flight neither waits nor crashes.
    auto slow = std::make_shared<FakeReleases>();
    slow->body = release_json(newer);
    for (const int how : {0, 1, 2}) {  // 結束 LanPilot, the window object going, 自動檢查更新 off
        slow->hold = true;
        auto app = std::make_unique<AppWindow>(options(slow, {}));
        const HWND window = app->window();
        app->update_tick();
        pump_until([&] { return slow->in_flight == 1; });
        MSG message{};
        while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
        expect(app->update_check_running() && slow->in_flight == 1, "a slow check stays in flight while the window works");
        const auto asked = ProbeClock::now();
        if (how == 0) {
            app->tray_command(TrayCommand::quit);
            expect(!IsWindow(window) && ProbeClock::now() - asked < 500ms,
                   "結束 LanPilot does not wait for a check in flight");
        } else if (how == 1) {
            app.reset();
            expect(!IsWindow(window) && ProbeClock::now() - asked < 500ms,
                   "closing the window does not wait for a check in flight");
        } else {
            app->app_command(AppCommand::auto_update);
        }
        slow->hold = false;
        pump_until([&] { return slow->in_flight == 0; });
        Sleep(50);  // the worker posts (or, with the window gone, does not)
        pump_until([] { return false; }, 100);
        if (how == 2) {
            settle(*app);
            expect(!app->update_banner_version() && app->update_notice_count() == 0,
                   "an answer that arrives after 自動檢查更新 is off is dropped");
        }
        app.reset();
    }
    expect(slow->calls == 3, "one fetch per check");

    {   // A probe without a fetch never checks.
        AppWindow app({.window_class = window_class, .probe = true, .data_root = {}});
        app.update_tick();
        expect(!app.next_update_check() && !app.update_check_running(), "a probe without a fetch never checks");
    }
}
}  // namespace

int check_app_layout() {
    bool ok = true;
    std::set<std::string_view> reported;
    const auto expect = [&](const bool condition, const char* what) {
        if (!condition) {
            // Each distinct failure once (a check repeats per row, DPI and language).
            if (reported.insert(what).second) std::printf("app_layout failure=%s\n", what);
            ok = false;
        }
    };
    const HDC dc = CreateCompatibleDC(nullptr);
    // 21 CJK characters: 63 bytes of UTF-8, the longest a 64-byte name holds.
    const std::wstring long_name =
        L"\u9019\u662f\u4e00\u53f0\u540d\u5b57\u975e\u5e38\u975e\u5e38\u9577\u7684\u684c\u4e0a\u578b"
        L"\u96fb\u8166\u7528\u4f86\u6e2c\u8a66";
    expect(utf8_bytes(long_name) > 60 && utf8_bytes(long_name) <= 64, "long name is a 64-byte CJK name");
    int truncated_at_200 = 0;
    for (const auto language : {Language::zh_tw, Language::en}) {
        const auto connect = std::wstring(rwn::ui::text(Str::connect, language));
        const auto pair = std::wstring(rwn::ui::text(Str::pair, language));
        const std::vector<DeviceRow> rows{
            {L"Office-PC", L"192.168.1.20", DeviceRow::State::online, connect},
            {L"MacBook Air", L"100.96.8.10 (Tailscale)", DeviceRow::State::offline, connect},
            {L"Studio", L"10.0.0.7", DeviceRow::State::error, connect},
            {long_name, L"192.168.1.44", DeviceRow::State::nearby, pair},
            // Task 3: the Mac row (paired, with "⋯"), also with the long name.
            {std::wstring(rwn::ui::text(Str::device_mac, language)), L"", DeviceRow::State::paired, connect, true},
            {long_name, L"10.0.0.8", DeviceRow::State::error, connect, true},
        };
        for (const UINT dpi : {96U, 144U, 192U}) {
            const Scale scale{dpi};
            const int ring = scale.px(4);
            const HFONT name_font = row_name_font(scale);
            const HFONT small_font = row_small_font(scale);
            const HFONT button_font = rwn::ui::font(scale, 14, FW_SEMIBOLD);
            // The list at the minimum window width, a narrow list and a wide one.
            for (const int width_dip : {rwn::ui::min_window_width_dip - 48, 360, 900}) {
                const int width = scale.px(width_dip);
                const auto result = layout_device_list(rows, scale, width);
                expect(result.rows.size() == rows.size(), "one layout per row");
                if (result.rows.size() != rows.size()) continue;
                for (std::size_t i = 0; i < rows.size(); ++i) {
                    const auto& row = rows[i];
                    const auto& at = result.rows[i];
                    expect(at.row.left >= 0 && at.row.right <= width, "row inside the list width");
                    expect(i == 0 || at.row.top >= result.rows[i - 1].row.bottom, "rows stack without overlap");
                    for (const auto part : {at.name, at.dot, at.status, at.detail, at.action})
                        expect(contains(at.row, part), "row parts inside the row");
                    RECT ringed = at.action;
                    InflateRect(&ringed, ring, ring);
                    expect(contains(at.row, ringed), "focus ring room around the action button");
                    for (const auto part : {at.name, at.dot, at.status, at.detail})
                        expect(!overlaps(ringed, part), "action button never overlaps text");
                    expect(row.more == (width_of(at.more) > 0), "a more button exactly where the row has one");
                    if (row.more) {
                        RECT more = at.more;
                        InflateRect(&more, ring, ring);
                        expect(contains(at.row, more), "focus ring room around the more button");
                        expect(!overlaps(more, ringed), "more and action rings never touch");
                        for (const auto part : {at.name, at.dot, at.status, at.detail})
                            expect(!overlaps(more, part), "more button never overlaps text");
                        WORD glyph{};
                        const auto old_font = SelectObject(dc, button_font);
                        const auto more_label = rwn::ui::text(Str::row_more, language);
                        expect(more_label.size() == 1 &&
                                   GetGlyphIndicesW(dc, more_label.data(), 1, &glyph, GGI_MARK_NONEXISTING_GLYPHS) == 1 &&
                                   glyph != 0xFFFF,
                               "the more label has a glyph in the kit font");
                        SelectObject(dc, old_font);
                        expect(rwn::ui::measure_text(dc, button_font, rwn::ui::text(Str::row_more, language)).cx <=
                                   width_of(at.more) - 2 * scale.px(rwn::ui::grid_dip),
                               "more label fits its button");
                    }
                    expect(!overlaps(at.name, at.status) && !overlaps(at.name, at.detail) &&
                               !overlaps(at.name, at.dot) && !overlaps(at.dot, at.status) &&
                               !overlaps(at.status, at.detail),
                           "row texts do not overlap");
                    expect(at.status.left >= at.dot.right && at.status.left - at.dot.right <= scale.px(8) &&
                               at.dot.top >= at.status.top && at.dot.bottom <= at.status.bottom,
                           "status dot sits beside its label");
                    expect(line_height(dc, name_font) <= height_of(at.name), "name line not clipped vertically");
                    expect(line_height(dc, small_font) <= height_of(at.status) &&
                               line_height(dc, small_font) <= height_of(at.detail),
                           "small lines not clipped vertically");
                    expect(rwn::ui::measure_text(dc, button_font, row.action).cx <=
                               width_of(at.action) - 2 * scale.px(rwn::ui::grid_dip),
                           "action label fits its button");
                    expect(rwn::ui::measure_text(dc, small_font, status_label(row.state, language)).cx <=
                               width_of(at.status),
                           "status label fits");
                    const auto shown = ellipsize(dc, name_font, row.name, width_of(at.name));
                    expect(rwn::ui::measure_text(dc, name_font, shown).cx <= width_of(at.name),
                           "drawn name fits its box");
                    if (rwn::ui::measure_text(dc, name_font, row.name).cx > width_of(at.name)) {
                        expect(!shown.empty() && shown.back() == L'\u2026' && shown.size() < row.name.size(),
                               "long name ends in an ellipsis");
                        if (dpi == 192U && row.name == long_name) ++truncated_at_200;
                    } else {
                        expect(shown == row.name, "short name drawn whole");
                    }
                }
                expect(result.height >= result.rows.back().row.bottom, "list height covers its rows");
            }
            const auto tabs = layout_tabs(scale);
            RECT a = tabs.connect, b = tabs.this_pc;
            InflateRect(&a, ring - 1, ring - 1);
            InflateRect(&b, ring - 1, ring - 1);
            expect(width_of(tabs.connect) > 0 && !overlaps(a, b) && tabs.connect.right <= tabs.this_pc.left,
                   "tabs side by side with focus-ring room");
            expect(a.left >= 0 && a.top >= 0 && b.right <= scale.px(rwn::ui::min_window_width_dip),
                   "tabs inside the minimum window");
            for (const auto& [rect, key] : {std::pair{tabs.connect, Str::tab_connect}, std::pair{tabs.this_pc, Str::tab_this}})
                expect(rwn::ui::measure_text(dc, button_font, rwn::ui::text(key, language)).cx <=
                           width_of(rect) - 2 * scale.px(rwn::ui::grid_dip),
                       "tab label fits");
            // Task 3 (G3): the connect tab and its pairing panel at the
            // content width of the minimum window (scroll bar included) and a
            // wide one, filled and empty.
            const int bar = GetSystemMetricsForDpi(SM_CXVSCROLL, dpi);
            const HFONT heading_font = rwn::ui::font(scale, 16, FW_SEMIBOLD);
            const HFONT body_font = rwn::ui::font(scale, 14, FW_NORMAL);
            const auto ringed = [&](RECT r) {
                InflateRect(&r, ring, ring);
                return r;
            };
            const auto wrapped_height = [&](const HFONT font, const std::wstring_view text, const int width) {
                const auto old = SelectObject(dc, font);
                RECT box{0, 0, width, 0};
                DrawTextW(dc, text.data(), static_cast<int>(text.size()), &box,
                          DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX | DT_LEFT);
                SelectObject(dc, old);
                return std::pair{static_cast<int>(box.right), static_cast<int>(box.bottom)};
            };
            const std::vector<DeviceRow> mine(rows.begin(), rows.begin() + 3);
            const std::vector<DeviceRow> nearby{rows[3]};
            for (const int width : {scale.px(rwn::ui::min_window_width_dip) - bar, scale.px(900)}) {
                for (const bool filled : {true, false}) {
                    const auto& m = filled ? mine : std::vector<DeviceRow>{};
                    const auto& n = filled ? nearby : std::vector<DeviceRow>{};
                    const auto c = layout_connect_tab(m, n, scale, width);
                    const RECT area{0, 0, width, c.height};
                    for (const auto part : {c.my_heading, c.my_card, c.nearby_heading, c.nearby_card})
                        expect(contains(area, part), "connect sections inside the content");
                    expect(c.my_heading.bottom <= c.my_card.top && c.my_card.bottom <= c.nearby_heading.top &&
                               c.nearby_heading.bottom <= c.nearby_card.top,
                           "connect sections stack in visual order");
                    expect(contains(area, ringed(c.add)) && ringed(c.add).top >= c.nearby_card.bottom,
                           "add button below the lists with focus-ring room");
                    expect(rwn::ui::measure_text(dc, button_font, rwn::ui::text(Str::add_by_address, language)).cx <=
                               width_of(c.add) - 2 * scale.px(rwn::ui::grid_dip),
                           "add label fits its button");
                    for (const auto& [box, key] : {std::pair{c.my_heading, Str::section_my_devices},
                                                   std::pair{c.nearby_heading, Str::section_nearby}})
                        expect(rwn::ui::measure_text(dc, heading_font, rwn::ui::text(key, language)).cx <=
                                       width_of(box) &&
                                   line_height(dc, heading_font) <= height_of(box),
                               "section heading fits");
                    expect(c.mine.rows.size() == m.size() && c.nearby.rows.size() == n.size(),
                           "one row layout per device");
                    if (filled) {
                        expect(height_of(c.my_card) == c.mine.height && height_of(c.nearby_card) == c.nearby.height,
                               "cards hold their rows");
                    } else {
                        for (const auto key : {Str::devices_empty, Str::hosts_unreadable, Str::nearby_empty})
                            expect(rwn::ui::measure_text(dc, body_font, rwn::ui::text(key, language)).cx <=
                                           width_of(c.my_card) - 2 * scale.px(16) &&
                                       line_height(dc, body_font) <= height_of(c.my_card),
                                   "empty-list message fits its card");
                    }
                }
                // The pairing panel: one rectangle per part; a mode shows a subset.
                const auto p = layout_pairing_panel(scale, width);
                expect(contains(RECT{0, 0, width, p.height}, p.card), "pairing panel inside the content");
                for (const auto part : {p.heading, p.message, p.label, p.edit, p.code[0], p.code[1], p.countdown,
                                        ringed(p.cancel), ringed(p.primary)})
                    expect(contains(p.card, part), "panel parts inside the card with focus-ring room");
                expect(!overlaps(ringed(p.cancel), ringed(p.primary)) && p.cancel.right <= p.primary.left,
                       "cancel left of the primary action, rings apart");
                const std::vector<RECT> address{p.heading, p.message, p.label, p.edit, ringed(p.cancel)};
                const std::vector<RECT> compare{p.heading, p.message, p.code[0], p.code[1], p.countdown,
                                                ringed(p.cancel)};
                for (const auto* parts : {&address, &compare})
                    for (std::size_t i = 0; i < parts->size(); ++i)
                        for (std::size_t j = i + 1; j < parts->size(); ++j)
                            expect(!overlaps((*parts)[i], (*parts)[j]), "panel parts of one mode never overlap");
                for (const auto part : {p.label, p.edit, p.code[0], p.code[1], p.countdown})
                    expect(!overlaps(part, ringed(p.primary)), "panel parts clear of the primary action");
                expect(rwn::ui::measure_text(dc, heading_font, rwn::ui::text(Str::pairing_title, language)).cx <=
                               width_of(p.heading) &&
                           line_height(dc, heading_font) <= height_of(p.heading),
                       "pairing title fits");
                const auto message_font = pairing_message_font(scale);
                for (const auto& message :
                     {std::wstring(rwn::ui::text(Str::pairing_compare, language)),
                      std::wstring(rwn::ui::text(Str::pairing_waiting_peer, language)),
                      std::wstring(rwn::ui::text(Str::pairing_failed, language)),
                      std::wstring(rwn::ui::text(Str::pairing_refused, language)),
                      std::wstring(rwn::ui::text(Str::pairing_not_found, language)),
                      std::wstring(rwn::ui::text(Str::pairing_malformed, language)),
                      fill_slot(Str::pairing_connecting, language, L"office-pc.tail1234.ts.net"),
                      // Final fix wave I3: 重新配對's prompt and 移除's question and failure.
                      fill_slot(Str::repair_message, language, long_name),
                      fill_slot(Str::row_remove_confirm, language, long_name),
                      fill_slot(Str::row_remove_failed, language, long_name)}) {
                    // M1: the box is as tall as this message wraps to, no taller.
                    const int lines = rwn::ui::wrapped_lines(message_font, message, width_of(p.message));
                    const auto sized = layout_pairing_panel(scale, width, lines);
                    const auto [w, h] = wrapped_height(message_font, message, width_of(sized.message));
                    expect(w <= width_of(sized.message) && h <= height_of(sized.message) &&
                               height_of(sized.message) - h < scale.px(20),
                           "panel message fits its own lines, without an empty one");
                    expect(!overlaps(sized.message, sized.label) && !overlaps(sized.message, sized.code[0]) &&
                               sized.card.bottom >= ringed(sized.primary).bottom,
                           "a taller message moves the rest of the panel down");
                    // M1: a mode without the field, codes or countdown (connecting,
                    // failed, 移除) ends at its message and buttons.
                    const auto bare = layout_pairing_panel(scale, width, lines, false, false);
                    const auto entry = layout_pairing_panel(scale, width, lines, true, false);
                    expect(bare.cancel.top > bare.message.bottom &&
                               bare.cancel.top - bare.message.bottom <= scale.px(40) &&
                               bare.card.bottom < sized.card.bottom && entry.cancel.top > entry.edit.bottom &&
                               entry.card.bottom < sized.card.bottom && !overlaps(ringed(entry.cancel), entry.edit),
                           "the panel holds only the parts its mode shows (M1)");
                }
                expect(rwn::ui::measure_text(dc, message_font, rwn::ui::text(Str::address_label, language)).cx <=
                               width_of(p.label) &&
                           line_height(dc, message_font) <= height_of(p.label),
                       "address label fits");
                expect(line_height(dc, message_font) + 2 * GetSystemMetricsForDpi(SM_CYEDGE, dpi) + 2 <=
                           height_of(p.edit),
                       "address field holds a line");
                rwn::core::PairingConsent::Binding widest{};
                widest.fill(0xdb);  // "dbdb" groups: wide glyphs in any font; monospace anyway
                const auto code_font = pairing_code_font(scale);
                for (std::size_t i = 0; i < 2; ++i)
                    expect(rwn::ui::measure_text(dc, code_font, comparison_lines(widest)[i]).cx <= width_of(p.code[i]) &&
                               line_height(dc, code_font) <= height_of(p.code[i]),
                           "8 comparison groups fit one line");
                const auto countdown = fill_slot(Str::pairing_countdown, language, L"120");
                expect(rwn::ui::measure_text(dc, small_font, countdown).cx <= width_of(p.countdown) &&
                           line_height(dc, small_font) <= height_of(p.countdown),
                       "countdown fits");
                expect(rwn::ui::measure_text(dc, button_font, rwn::ui::text(Str::pairing_cancel, language)).cx <=
                           width_of(p.cancel) - 2 * scale.px(rwn::ui::grid_dip),
                       "cancel label fits");
                for (const auto key : {Str::pairing_match, Str::pair, Str::pairing_close})
                    expect(rwn::ui::measure_text(dc, button_font, rwn::ui::text(key, language)).cx <=
                               width_of(p.primary) - 2 * scale.px(rwn::ui::grid_dip),
                           "primary label fits");
            }
            // Task 4 (G3): the 這台電腦 tab and its ⋯ panel.
            check_host_layout(dc, scale, language, long_name, expect);
        }
    }
    expect(truncated_at_200 >= 2, "64-byte CJK name truncates in a narrow list at 200% (both languages)");
    check_update_banner_layout(dc, expect);
    DeleteDC(dc);

    // The real window, never shown: accessible names, tab order, close = hide.
    const auto probe_class = L"LanPilot.AppProbe." + std::to_wstring(GetCurrentProcessId());
    {
        auto fake = std::make_shared<FakeEnrollment>();
        // Task 4: the service behind the 這台電腦 tab (outlives the window).
        auto fake_host = std::make_shared<FakeHost>(long_name);
        AppWindow app({.window_class = probe_class,
                       .probe = true,
                       .data_root = {},
                       .launcher = std::nullopt,
                       .pairing_engine = fake_engine(fake),
                       .resolver = fake_resolver(fake),
                       .host_transport = fake_host_transport(fake_host),
                       .host_install = fake_host_installer(fake_host),
                       .host_addresses =
                           [] {
                               return std::vector<LocalAddress>{{L"192.168.0.15", L"Wi-Fi"},
                                                                {L"100.96.8.10", L"Tailscale"}};
                           },
                       .computer_name = [] { return std::wstring(L"DESKTOP-PROBE"); },
                       .open_folder = [fake](const std::filesystem::path& folder) { fake->opened.push_back(folder); },
                       .forget_host =
                           [fake](const std::string& id) {
                               fake->forgotten.push_back(id);
                               return fake->forget_result;
                           }});
        const HWND window = app.window();
        expect(window != nullptr && !IsWindowVisible(window), "probe window exists and stays hidden");
        expect(app.host_tab().view() == HostTab::View::checking && fake_host->count("") == 0,
               "the 這台電腦 tab asks nothing until it is shown");
        if (window) {
            app.set_devices(probe_entries(long_name, 0));
            MINMAXINFO limits{};
            SendMessageW(window, WM_GETMINMAXINFO, 0, reinterpret_cast<LPARAM>(&limits));
            const Scale scale = Scale::for_window(window);
            expect(limits.ptMinTrackSize.x >= scale.px(rwn::ui::min_window_width_dip) &&
                       limits.ptMinTrackSize.y >= scale.px(rwn::ui::min_window_height_dip),
                   "minimum window size 560x640 DIP");
            int stops = 0;
            POINT previous{-1, -1};
            std::vector<std::wstring> stop_names;
            const HWND first = GetNextDlgTabItem(window, nullptr, FALSE);
            for (HWND item = first; item;) {
                ++stops;
                wchar_t name[256]{};
                expect(GetWindowTextW(item, name, 256) > 0, "every control has an accessible name");
                stop_names.emplace_back(name);
                RECT rect{};
                GetWindowRect(item, &rect);
                const POINT at{rect.left, rect.top};
                expect(at.y > previous.y || (at.y == previous.y && at.x > previous.x), "tab order follows visual order");
                previous = at;
                item = GetNextDlgTabItem(window, item, FALSE);
                if (item == first || stops > 32) break;
            }
            // 2 tabs and the window's ⋯ (I3); per paired row ⋯ and 連線 (×3: the Mac's
            // ⋯ always, M9); 配對 ×2; ＋ 用位址新增.
            expect(stops == 12, "tabs, the window's ⋯, row buttons and the add button are tab stops");
            const auto connect_name = std::wstring(rwn::ui::text(Str::tab_connect));
            expect(stop_names.size() == 12 && stop_names[0] == rwn::ui::format(Str::tab_selected, connect_name) &&
                       stop_names[1] == rwn::ui::text(Str::tab_this),
                   "the selected tab says so in its accessible name");
            expect(stop_names.size() == 12 && stop_names[2] == rwn::ui::text(Str::app_more_name) &&
                       app.more_button() && window_text(app.more_button()) == rwn::ui::text(Str::app_more_name),
                   "the window's ⋯ follows the tabs and is named 更多選項");
            const auto separator = std::wstring(rwn::ui::text(Str::status_separator));
            const auto mac_status = separator + std::wstring(rwn::ui::text(Str::status_paired));
            // M12: the address left the row but stays in its controls' names.
            expect(stop_names.size() == 12 &&
                       stop_names[4] == std::wstring(rwn::ui::text(Str::connect)) + L" Office-PC" + separator +
                                            std::wstring(rwn::ui::text(Str::status_online)) + separator +
                                            L"192.168.0.15" &&
                       stop_names[8] == std::wstring(rwn::ui::text(Str::connect)) + L" " +
                                            std::wstring(rwn::ui::text(Str::device_mac)) + mac_status &&
                       stop_names[11] == rwn::ui::text(Str::add_by_address),
                   "row buttons are named after their action, device, status and address");
            app.show_tab(Tab::this_pc);
            expect(app.tab() == Tab::this_pc, "show_tab switches tabs");
            wchar_t tab_name[128]{};
            GetWindowTextW(app.tab_button(Tab::this_pc), tab_name, 128);
            expect(tab_name == rwn::ui::format(Str::tab_selected, rwn::ui::text(Str::tab_this)) &&
                       GetWindowTextLengthW(app.tab_button(Tab::connect)) == static_cast<int>(connect_name.size()),
                   "the selected state follows the tab");
            app.show_tab(Tab::connect);
            probe_connect_tab(app, *fake, long_name, expect);
            probe_row_menus(app, *fake, long_name, expect);
            probe_host_tab(app, *fake_host, long_name, expect);
            probe_connect_refresh(expect);
            app.set_controlled(true, L"Office-PC");
            expect(app.controlled(), "controlled icon during a session");
            app.set_controlled(false, {});
            expect(!app.controlled(), "normal icon after the session");
            probe_tray_menu(app, expect);
            probe_quit(expect);
            probe_update(expect);
            SendMessageW(window, WM_CLOSE, 0, 0);
            expect(IsWindow(window) && !IsWindowVisible(window), "close hides, never quits");

            // Single instance: the first owns the mutex, a second exits 0 and signals.
            // M4: run_app_instance is only reached while this probe provably
            // holds the probe mutex, so a broken acquire can never start a
            // real app (window, consent client, Run value) from the probe.
            // (The tray menu probe above activated it once already.)
            const int launches_before = app.activation_count();
            const AppNames names{.mutex = L"Local\\LanPilot.AppProbe." + std::to_wstring(GetCurrentProcessId()),
                                 .window_class = probe_class};
            HANDLE mutex{};
            bool failed{};
            const bool owns = acquire_single_instance(names, false, &mutex, &failed) && mutex && !failed;
            const HANDLE held = owns ? OpenMutexW(SYNCHRONIZE, FALSE, names.mutex.c_str()) : nullptr;
            expect(owns && held, "first instance owns the mutex");
            if (held) {
                CloseHandle(held);
                HANDLE second{};
                bool signalled{};
                expect(!acquire_single_instance(names, true, &second, &failed, &signalled) && !failed && signalled,
                       "second instance finds and signals the first");
                expect(run_app_instance(names, {.start_hidden = false, .data_root = {}}) == 0,
                       "second instance exits with 0");
                expect(run_app_instance(names, {.start_hidden = true, .data_root = {}}) == 0,
                       "second hidden instance exits with 0");
                MSG message{};
                const auto deadline = GetTickCount64() + 2000;
                while (app.activation_count() < launches_before + 2 && GetTickCount64() < deadline) {
                    while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
                    Sleep(10);
                }
                expect(app.activation_count() == launches_before + 2, "first instance activated once per visible second launch");
            }
            expect(!IsWindowVisible(window), "probe activation never shows UI");
            if (mutex) CloseHandle(mutex);
        }
    }
    {   // Final fix wave I3: 開啟記錄 opens <data root>\logs (made if missing),
        // through the injected opener; its path is never shown in the window.
        std::error_code ignored;
        const auto root = std::filesystem::temp_directory_path(ignored) /
                          (L"LanPilotLogsProbe." + std::to_wstring(GetCurrentProcessId()));
        std::filesystem::remove_all(root, ignored);
        std::filesystem::create_directories(root, ignored);
        std::vector<std::filesystem::path> opened;
        {
            AppWindow logs_app({.window_class = probe_class + L".Logs",
                                .probe = true,
                                .data_root = root.wstring(),
                                .launcher = std::nullopt,
                                .pairing_engine = {},
                                .resolver = {},
                                .host_transport = {},
                                .host_install = {},
                                .host_addresses = {},
                                .computer_name = {},
                                .open_folder = [&opened](const std::filesystem::path& folder) { opened.push_back(folder); },
                                .forget_host = {}});
            logs_app.app_command(AppCommand::open_logs);
            bool path_shown = false;
            for (HWND child = GetWindow(logs_app.window(), GW_CHILD); child; child = GetWindow(child, GW_HWNDNEXT))
                path_shown = path_shown || window_text(child).find(root.wstring()) != std::wstring::npos;
            expect(opened.size() == 1 && opened.front() == root / L"logs" &&
                       std::filesystem::is_directory(root / L"logs", ignored) && !path_shown,
                   "開啟記錄 opens the data root's logs folder without showing its path");
        }
        {   // The controlled computer's own log, handed out by its service in
            // parts, is saved there too, whole and in order.
            std::string host_log;
            for (int line = 0; line < 3000; ++line) host_log += "host line " + std::to_string(line) + " of the log\r\n";
            const auto core = std::make_shared<rwn::host::HostServiceCore>(
                root / L"trusted-devices.json",
                rwn::host::HostServiceHooks{
                    .events = {},
                    .send_secure_attention = {},
                    .forget_pairing = {},
                    .device_id = {},
                    .log_part = [host_log](const std::uint64_t end) {
                        const auto last = end == 0 ? host_log.size() : std::min<std::size_t>(end, host_log.size());
                        auto start = last - std::min<std::size_t>(last, 20000);
                        if (start != 0) start = host_log.find('\n', start) + 1U;
                        return rwn::host::HostLogPart{start, host_log.substr(start, last - start)};
                    }});
            AppWindow logs_app({.window_class = probe_class + L".HostLog",
                                .probe = true,
                                .data_root = root.wstring(),
                                .launcher = std::nullopt,
                                .pairing_engine = {},
                                .resolver = {},
                                .host_transport = HostAdminTransport{
                                    .status = [] { return ServiceStatus::running; },
                                    .send = [core](const std::string_view command) { return core->manage(command); }},
                                .host_install = {},
                                .host_addresses = {},
                                .computer_name = {},
                                .open_folder = [](const std::filesystem::path&) {},
                                .forget_host = {}});
            logs_app.app_command(AppCommand::open_logs);
            const auto saved = root / L"logs" / L"host.log";
            const auto deadline = GetTickCount64() + 5000;
            while (!std::filesystem::exists(saved, ignored) && GetTickCount64() < deadline) Sleep(10);
            std::ifstream in(saved, std::ios::binary);
            const std::string text{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
            expect(text == host_log, "開啟記錄 saves the host's log whole");
        }
        std::filesystem::remove_all(root, ignored);
    }
    {   // M3: the app's own command line (what LanPilot.exe forwards).
        const auto parse = [](std::initializer_list<std::wstring_view> words) {
            return parse_app_arguments(std::vector<std::wstring_view>(words));
        };
        const auto app = parse({L"--app"});
        expect(app && !app->start_hidden && app->data_root.empty(), "--app parses");
        const auto tray = parse({L"--tray"});
        expect(tray && tray->start_hidden && tray->data_root.empty(), "--tray parses");
        const auto rooted = parse({L"--app", L"--data-root", L"C:\\Users\\me\\LanPilot data"});
        expect(rooted && !rooted->start_hidden && rooted->data_root == L"C:\\Users\\me\\LanPilot data",
               "--data-root is forwarded");
        for (const auto& bad : std::vector<std::vector<std::wstring_view>>{
                 {}, {L"--app", L"--tray"}, {L"--app", L"--data-root"}, {L"--app", L"--data-root", L"relative"},
                 {L"--app", L"--data-root", L"C:\\a\"b"}, {L"--app", L"--data-root", L"C:\\a:b"},
                 {L"--app", L"--data-root", L"\\\\server\\share"}, {L"--app", L"--data-root", L"C:\\a\nb"},
                 {L"--app", L"--data-root", L"C:\\x", L"--data-root", L"C:\\y"},
                 {L"--data-root", L"C:\\x", L"--app"}, {L"--app", L"--connect-host"}})
            expect(!parse_app_arguments(bad), "malformed app arguments are refused");
    }
    {   // M6: the controlled tile is the theme's error colour, the normal one the accent.
        auto theme = rwn::ui::Theme::light();
        theme.error = RGB(0x12, 0x34, 0x56);
        theme.accent = RGB(0x65, 0x43, 0x21);
        for (const bool controlled : {false, true}) {
            const HICON icon = make_tray_icon(controlled, theme, 32);
            expect(icon != nullptr, "tray icon drawn");
            if (!icon) continue;
            ICONINFO info{};
            GetIconInfo(icon, &info);
            BITMAPINFO bits{};
            bits.bmiHeader = {sizeof(BITMAPINFOHEADER), 32, -32, 1, 32, BI_RGB, 0, 0, 0, 0, 0};
            std::vector<std::uint32_t> pixels(32U * 32U);
            const HDC screen = GetDC(nullptr);
            GetDIBits(screen, info.hbmColor, 0, 32, pixels.data(), &bits, DIB_RGB_COLORS);
            ReleaseDC(nullptr, screen);
            const auto pixel = pixels[2U * 32U + 16U];  // top edge, inside the tile
            const COLORREF seen = RGB((pixel >> 16) & 0xFF, (pixel >> 8) & 0xFF, pixel & 0xFF);
            expect(seen == (controlled ? theme.error : theme.accent), "tray tile colour comes from the theme");
            if (info.hbmColor) DeleteObject(info.hbmColor);
            if (info.hbmMask) DeleteObject(info.hbmMask);
            DestroyIcon(icon);
        }
    }
    // Task 5: the consent prompt and the controlled bar (R5.1, R5.4, G3),
    // drawn off screen; the prompt's comparison is the controller's.
    check_host_tray_layout(expect);
    {
        rwn::core::PairingConsent::Binding binding{};
        for (std::size_t i = 0; i < binding.size(); ++i) binding[i] = static_cast<std::uint8_t>(0x5aU + 7U * i);
        expect(host_tray_comparison_lines(rwn::host::format_pairing_comparison(binding)) == comparison_lines(binding),
               "the prompt shows the controller's comparison, 8 groups per line");
    }
    release_connect_fonts();
    rwn::ui::release_fonts();
    std::printf("app_layout=%s dpi_checked=96,144,192 languages=zh-TW,en window_shown=0\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}


#if defined(LANPILOT_PROCESS_PROBES)
// Final fix wave M5: it starts the given LanPilot.exe, so it exists only in a
// RWN_VIEWER_PROCESS_PROBES test build.
int check_app_mac_connect(const std::wstring& launcher, const std::wstring& data_root) {
    // Only a LanPilot.exe and a data root at absolute local paths.
    if (!local_path(launcher) || !local_path(data_root) ||
        _wcsicmp(std::filesystem::path(launcher).filename().c_str(), L"LanPilot.exe") != 0)
        return 64;
    int result = 1;
    {
        AppWindow app({.window_class = L"LanPilot.AppMacProbe." + std::to_wstring(GetCurrentProcessId()),
                       .probe = true,
                       .data_root = data_root,
                       .launcher = std::filesystem::path(launcher),
                       .pairing_engine = {},
                       .resolver = {}});
        auto& tab = app.connect_tab();
        app.set_devices(merge_device_lists({}, mac_profile_present(data_root), {}));
        const auto& mine = tab.rows().mine;
        // M9: the Mac row always has its ⋯ 診斷.
        if (mine.size() != 1 || !mine[0].more || tab.row_buttons().size() != 1) {
            std::printf("app_mac_connect=FAIL reason=no_mac_row\n");
        } else {
            const auto wait = [&tab] {
                const auto deadline = GetTickCount64() + 90000;
                while (tab.busy() && GetTickCount64() < deadline) {
                    pump_until([] { return false; }, 20);
                    tab.poll_processes();
                }
                return !tab.busy();
            };
            // 連線 on the Mac row: what a click (or Space) sends.
            const HWND connect = tab.row_buttons()[0];
            SendMessageW(app.viewport(), WM_COMMAND, MAKEWPARAM(GetDlgCtrlID(connect), BN_CLICKED),
                         reinterpret_cast<LPARAM>(connect));
            const bool started = tab.busy();
            const bool finished = wait();
            const auto state = tab.rows().mine[0].state;
            std::printf("app_mac_connect started=%d finished=%d row=%s\n", started ? 1 : 0, finished ? 1 : 0,
                        state == DeviceRow::State::error    ? "error"
                        : state == DeviceRow::State::paired ? "paired"
                                                            : "other");
            // ⋯ 診斷 (M9): the existing form with its Diagnostics, without connecting.
            tab.row_command(0, RowCommand::diagnostics);
            const bool diagnostics = tab.busy() && wait();
            std::printf("app_mac_connect diagnostics=%d more_button=%d\n", diagnostics ? 1 : 0,
                        tab.more_buttons()[0] ? 1 : 0);
            std::printf("app_mac_connect=DONE\n");
            result = started && finished && diagnostics ? 0 : 1;
        }
    }
    rwn::ui::release_fonts();
    release_connect_fonts();
    return result;
}
#endif

// ---- --render-screens <dir> (Task 7, R7.1) ------------------------------------

namespace {

// An absolute local directory that exists, with no link or junction on the way.
[[nodiscard]] bool plain_directory(const std::filesystem::path& directory) {
    if (!directory.is_absolute() || !local_path(directory.native())) return false;
    for (auto path = directory; !path.empty(); path = path.parent_path()) {
        const auto attributes = GetFileAttributesW(path.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
            return false;
        if (path.parent_path() == path) break;
    }
    return true;
}

// The connect tab's sample devices: two paired Windows computers (one on the
// LAN, online; one over Tailscale, offline), the Mac and one nearby computer.
[[nodiscard]] std::vector<DeviceEntry> sample_devices() {
    using Kind = DeviceEntry::Kind;
    return {{Kind::windows, std::string(office_id), L"Office-PC", true, true, std::string("192.168.0.15")},
            {Kind::windows, "89abcdef0123456789abcdef", L"Studio-PC", true, false, std::string("100.96.8.10")},
            {Kind::mac, std::string(mac_device_key), L"", true, false, std::nullopt},
            {Kind::windows, "00112233445566778899aabbccddeeff", L"Living-Room-PC", false, true,
             std::string("192.168.0.77")}};
}


// Final fix wave M11: a picture of one of the app's popup menus (the tray
// menu, the window's ⋯, a row's ⋯). The system draws the real menus, which
// cannot be printed off-screen; this draws the SAME item list (labels from
// strings.hpp, separators where the menu has them) in the theme's colours.
// An empty label is a separator; the default item is bold, as in the real menu.
struct MenuLine {
    std::wstring label;
    bool is_default{};
};
[[nodiscard]] rwn::ui::Bitmap render_menu_picture(const std::vector<MenuLine>& labels, const UINT dpi,
                                                  const bool dark) {
    const Scale scale{dpi};
    const auto theme = dark ? rwn::ui::Theme::dark_theme() : rwn::ui::Theme::light();
    const auto font = rwn::ui::font(scale, 14, FW_NORMAL);
    const auto bold = rwn::ui::font(scale, 14, FW_BOLD);
    const int item_h = scale.px(32), separator_h = scale.px(9), pad = scale.px(4), text_left = scale.px(16);
    int width = scale.px(160), height = 2 * pad;
    {
        rwn::ui::MemoryCanvas measure(1, 1);
        for (const auto& [label, is_default] : labels) {
            height += label.empty() ? separator_h : item_h;
            if (!label.empty())
                width = std::max(width, static_cast<int>(rwn::ui::measure_text(measure.dc(), is_default ? bold : font,
                                                                               label).cx) +
                                            text_left + scale.px(48));
        }
    }
    // A margin of the window colour around the menu, as it floats.
    const int margin = scale.px(12);
    rwn::ui::MemoryCanvas canvas(width + 2 * margin, height + 2 * margin);
    if (!canvas.ready()) return {};
    const HDC dc = canvas.dc();
    fill(dc, RECT{0, 0, width + 2 * margin, height + 2 * margin}, theme.background);
    const RECT menu{margin, margin, margin + width, margin + height};
    fill(dc, menu, theme.surface);
    const auto pen = CreatePen(PS_SOLID, std::max(1, scale.px(1)), theme.border);
    const auto old_pen = SelectObject(dc, pen);
    const auto old_brush = SelectObject(dc, GetStockObject(NULL_BRUSH));
    Rectangle(dc, menu.left, menu.top, menu.right, menu.bottom);
    int y = menu.top + pad;
    for (const auto& [label, is_default] : labels) {
        if (label.empty()) {
            const int mid = y + separator_h / 2;
            MoveToEx(dc, menu.left + scale.px(8), mid, nullptr);
            LineTo(dc, menu.right - scale.px(8), mid);
            y += separator_h;
            continue;
        }
        rwn::ui::draw_text(dc, RECT{menu.left + text_left, y, menu.right - scale.px(8), y + item_h}, label,
                           is_default ? bold : font, theme.text);
        y += item_h;
    }
    SelectObject(dc, old_brush);
    SelectObject(dc, old_pen);
    DeleteObject(pen);
    return canvas.bitmap();
}

// The messages over the remote picture, one under the other as they appear.
[[nodiscard]] rwn::ui::Bitmap render_notice_picture(const std::vector<std::wstring>& texts, const UINT dpi) {
    const Scale scale{dpi};
    const int width = scale.px(560), margin = scale.px(16);
    std::vector<SIZE> sizes;
    int height = margin;
    for (const auto& text : texts) {
        sizes.push_back(rwn::viewer::session_notice_size(text, scale, width));
        height += sizes.back().cy + margin;
    }
    rwn::ui::MemoryCanvas canvas(width, height);
    if (!canvas.ready()) return {};
    fill(canvas.dc(), RECT{0, 0, width, height}, RGB(96, 125, 139));  // some remote desktop
    int y = margin;
    for (std::size_t i = 0; i < texts.size(); ++i) {
        const int x = (width - sizes[i].cx) / 2;
        rwn::viewer::paint_session_notice(canvas.dc(), RECT{x, y, x + sizes[i].cx, y + sizes[i].cy}, texts[i], scale);
        y += sizes[i].cy + margin;
    }
    return canvas.bitmap();
}

// The sample release the update banner's picture shows: one minor version
// past this build.
[[nodiscard]] std::string render_release_json() {
    auto version = parse_version(std::wstring_view(LANPILOT_APP_VERSION)).value_or(Version{});
    version = {version.major, version.minor + 1, 0};
    return R"({"tag_name":"v)" + version_string(version) + R"(","draft":false,"prerelease":false})";
}

[[nodiscard]] std::vector<MenuLine> menu_labels(const std::vector<TrayMenuItem>& items) {
    std::vector<MenuLine> out;
    for (const auto& item : items)
        out.push_back(item.command == TrayCommand::separator
                          ? MenuLine{}
                          : MenuLine{std::wstring(rwn::ui::text(item.label)), item.is_default});
    return out;
}

}  // namespace

int render_screens(const std::wstring& directory) {
    namespace fs = std::filesystem;
    const fs::path folder(directory);
    if (!plain_directory(folder)) {
        std::printf("render_screens=FAIL reason=directory\n");
        return 64;
    }
    const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const auto window_class = L"LanPilot.AppRender." + std::to_wstring(GetCurrentProcessId());
    struct Variant {
        std::uint16_t langid;
        const wchar_t* language;
        bool dark;
        UINT dpi;
    };
    // zh-TW in light and dark at 100% and 200%; en at 100% light.
    constexpr Variant variants[]{{0x0404, L"zh-TW", false, 96},
                                 {0x0404, L"zh-TW", true, 96},
                                 {0x0404, L"zh-TW", false, 192},
                                 {0x0404, L"zh-TW", true, 192},
                                 {0x0409, L"en", false, 96}};
    int written = 0, failed = 0;
    for (const auto& variant : variants) {
        rwn::ui::force_language(variant.langid);
        rwn::ui::force_theme(variant.dark);
        rwn::ui::force_dpi(variant.dpi);
        const std::wstring suffix = L"_" + std::wstring(variant.language) + (variant.dark ? L"_dark_" : L"_light_") +
                                    std::to_wstring(variant.dpi) + L"dpi.png";
        const auto save = [&](const std::wstring& name, const rwn::ui::Bitmap& image) {
            const auto file = folder / (name + suffix);
            if (rwn::ui::write_png(file, image)) {
                ++written;
                std::printf("render_screens file=%ls %dx%d\n", file.filename().c_str(), image.width, image.height);
            } else {
                ++failed;
                std::printf("render_screens=FAIL file=%ls\n", file.filename().c_str());
            }
        };
        // Each screen in a fresh hidden window (never shown, never focused by
        // the user) with the probes' fakes: no discovery, hosts.json, pipe,
        // program start, elevation, Run value or data root.
        const auto with_app = [&](const std::function<void(AppWindow&, FakeEnrollment&, FakeHost&)>& prepare,
                                  const std::wstring& name,
                                  const std::function<void(AppWindow&, FakeEnrollment&, FakeHost&)>& finish = {}) {
            auto fake = std::make_shared<FakeEnrollment>();
            auto host = std::make_shared<FakeHost>(L"Office-Laptop");
            {
                AppWindow app({.window_class = window_class,
                               .probe = true,
                               .data_root = {},
                               .launcher = std::nullopt,
                               .pairing_engine = fake_engine(fake),
                               .resolver = fake_resolver(fake),
                               .host_transport = fake_host_transport(host),
                               .host_install = fake_host_installer(host),
                               .host_addresses =
                                   [] {
                                       return std::vector<LocalAddress>{{L"192.168.0.15", L"Wi-Fi"},
                                                                        {L"100.96.8.10", L"Tailscale"}};
                                   },
                               .computer_name = [] { return std::wstring(L"DESKTOP-HOME"); },
                               .open_folder = {},
                               .forget_host = {},
                               // The update banner's sample release (only app-update-available ticks).
                               .update_fetch = [release = render_release_json()] { return std::optional<std::string>(release); }});
                if (!app.window()) {
                    ++failed;
                    return;
                }
                // The client area the app opens with (600 x 720 DIP) at this
                // DPI; the frame around it is the real monitor's.
                const HWND window = app.window();
                RECT frame{0, 0, MulDiv(initial_width_dip, static_cast<int>(variant.dpi), 96),
                           MulDiv(initial_height_dip, static_cast<int>(variant.dpi), 96)};
                AdjustWindowRectExForDpi(&frame, static_cast<DWORD>(GetWindowLongPtrW(window, GWL_STYLE)), FALSE,
                                         static_cast<DWORD>(GetWindowLongPtrW(window, GWL_EXSTYLE)),
                                         GetDpiForWindow(window));
                SetWindowPos(window, nullptr, 0, 0, frame.right - frame.left, frame.bottom - frame.top,
                             SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
                prepare(app, *fake, *host);
                save(name, rwn::ui::render_client(app.window()));
                if (finish) finish(app, *fake, *host);
                // A pairing still waiting ends before the window goes.
                if (fake->running) {
                    app.connect_tab().cancel_pairing();
                    fake->release = true;
                    pump_until([&] { return !fake->running; });
                }
            }
            MSG message{};
            while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
        };
        const auto settle = [](AppWindow& app) { pump_until([&] { return !app.host_tab().busy(); }); };
        // 連到其他電腦.
        with_app([](AppWindow& app, FakeEnrollment&, FakeHost&) { app.set_devices({}); }, L"app-connect-empty");
        with_app([](AppWindow& app, FakeEnrollment&, FakeHost&) { app.set_devices(sample_devices()); },
                 L"app-connect-devices");
        with_app(
            [](AppWindow& app, FakeEnrollment&, FakeHost&) {
                app.set_devices(sample_devices());
                auto& tab = app.connect_tab();
                tab.open_address_entry();
                SetWindowTextW(tab.control(ConnectTab::edit_id), L"192.168.0.23");
                tab.submit_address();
                pump_until([&] { return tab.panel() == ConnectTab::Panel::compare; });
            },
            L"app-connect-pairing-compare");
        with_app(
            [](AppWindow& app, FakeEnrollment&, FakeHost&) {
                app.set_devices(sample_devices());
                app.connect_tab().activate_row(2);  // the Mac: no LanPilot.exe here, so its connect fails
            },
            L"app-connect-error");
        // 這台電腦.
        with_app(
            [&](AppWindow& app, FakeEnrollment&, FakeHost& host) {
                host.status = ServiceStatus::missing;
                app.show_tab(Tab::this_pc);
                settle(app);
            },
            L"app-this-pc-service-missing");
        with_app(
            [&](AppWindow& app, FakeEnrollment&, FakeHost& host) {
                host.status = ServiceStatus::running;
                app.show_tab(Tab::this_pc);
                settle(app);
            },
            L"app-this-pc-hosting-on");
        with_app(
            [&](AppWindow& app, FakeEnrollment&, FakeHost& host) {
                host.status = ServiceStatus::running;
                static_cast<void>(host.core->manage("hosting 0"));
                app.show_tab(Tab::this_pc);
                settle(app);
            },
            L"app-this-pc-hosting-off");
        with_app(
            [&](AppWindow& app, FakeEnrollment&, FakeHost& host) {
                host.status = ServiceStatus::running;
                host.not_console = true;
                app.show_tab(Tab::this_pc);
                settle(app);
            },
            L"app-this-pc-refused");
        // Final fix wave M11: the other states of both tabs.
        const auto to_compare = [](AppWindow& app, const wchar_t* address) {
            auto& tab = app.connect_tab();
            tab.open_address_entry();
            SetWindowTextW(tab.control(ConnectTab::edit_id), address);
            tab.submit_address();
            pump_until([&] { return tab.panel() == ConnectTab::Panel::compare; });
        };
        with_app(
            [](AppWindow& app, FakeEnrollment&, FakeHost&) {
                app.set_devices(sample_devices());
                auto& tab = app.connect_tab();
                tab.open_address_entry();
                SetWindowTextW(tab.control(ConnectTab::edit_id), L"192.168.0.23");
            },
            L"app-connect-address-entry");
        with_app(
            [](AppWindow& app, FakeEnrollment&, FakeHost&) {
                app.set_devices(sample_devices());
                auto& tab = app.connect_tab();
                tab.open_address_entry();
                SetWindowTextW(tab.control(ConnectTab::edit_id), L"8.8.8.8");
                tab.submit_address();  // outside the private ranges: refused before anything connects
            },
            L"app-connect-pairing-refused");
        with_app(
            [&](AppWindow& app, FakeEnrollment&, FakeHost&) {
                app.set_devices(sample_devices());
                to_compare(app, L"192.168.0.23");
                app.connect_tab().approve();
            },
            L"app-connect-pairing-waiting");
        with_app(
            [&](AppWindow& app, FakeEnrollment& fake, FakeHost&) {
                app.set_devices(sample_devices());
                to_compare(app, L"192.168.0.23");
                app.connect_tab().approve();
                fake.fail = true;
                fake.release = true;
                pump_until([&] { return app.connect_tab().panel() == ConnectTab::Panel::failed; });
            },
            L"app-connect-pairing-failed");
        with_app(
            [](AppWindow& app, FakeEnrollment&, FakeHost&) {
                app.set_devices(sample_devices());
                app.connect_tab().row_command(0, RowCommand::remove);
            },
            L"app-connect-remove-confirm");
        with_app(
            [](AppWindow& app, FakeEnrollment&, FakeHost&) {
                app.set_devices(sample_devices());
                app.connect_tab().row_command(1, RowCommand::repair);
            },
            L"app-connect-repair");
        with_app(
            [](AppWindow& app, FakeEnrollment&, FakeHost&) {
                app.set_devices(sample_devices());
                app.app_command(AppCommand::version);
            },
            L"app-version");
        // The update reminder's banner (a newer release than this build).
        with_app(
            [](AppWindow& app, FakeEnrollment&, FakeHost&) {
                app.set_devices(sample_devices());
                app.update_tick();
                pump_until([&] { return app.update_banner_version().has_value(); });
            },
            L"app-update-available");
        with_app(
            [&](AppWindow& app, FakeEnrollment&, FakeHost& host) {
                host.status = ServiceStatus::stopped;
                app.show_tab(Tab::this_pc);
                settle(app);
            },
            L"app-this-pc-service-stopped");
        with_app(
            [&](AppWindow& app, FakeEnrollment&, FakeHost& host) {
                host.status = ServiceStatus::running;
                host.oversize = true;  // a reply it cannot read
                app.show_tab(Tab::this_pc);
                settle(app);
            },
            L"app-this-pc-unreadable");
        with_app(
            [&](AppWindow& app, FakeEnrollment&, FakeHost& host) {
                host.install_result = InstallResult::declined;
                host.hold_install = true;  // the administrator prompt is open
                app.show_tab(Tab::this_pc);
                settle(app);
                app.host_tab().toggle_hosting();
                pump_until([&] { return app.host_tab().notice() == rwn::ui::text(Str::install_running); });
            },
            L"app-this-pc-install-running",
            [&](AppWindow& app, FakeEnrollment&, FakeHost& host) {
                host.hold_install = false;
                settle(app);
            });
        for (const auto& [result, name] : {std::pair{InstallResult::declined, L"app-this-pc-install-declined"},
                                           std::pair{InstallResult::failed, L"app-this-pc-install-failed"}}) {
            with_app(
                [&, result](AppWindow& app, FakeEnrollment&, FakeHost& host) {
                    host.install_result = result;
                    app.show_tab(Tab::this_pc);
                    settle(app);
                    app.host_tab().toggle_hosting();
                    settle(app);
                },
                name);
        }
        with_app(
            [&](AppWindow& app, FakeEnrollment&, FakeHost& host) {
                host.status = ServiceStatus::running;
                app.show_tab(Tab::this_pc);
                settle(app);
                app.host_tab().open_device(0);
            },
            L"app-this-pc-rename");
        with_app(
            [&](AppWindow& app, FakeEnrollment&, FakeHost& host) {
                host.status = ServiceStatus::running;
                app.show_tab(Tab::this_pc);
                settle(app);
                app.host_tab().open_device(0);
                app.host_tab().ask_remove();
            },
            L"app-this-pc-remove-confirm");
        // The popup menus (drawn from their item lists; see render_menu_picture).
        const auto labels_of = [](const auto& commands, const auto& label) {
            std::vector<MenuLine> out;  // no default item (Enter never picks one, I3)
            for (const auto command : commands) out.push_back({std::wstring(rwn::ui::text(label(command))), false});
            return out;
        };
        save(L"menu-tray", render_menu_picture(menu_labels(tray_menu_items(false)), variant.dpi, variant.dark));
        save(L"menu-tray-prompt", render_menu_picture(menu_labels(tray_menu_items(true)), variant.dpi, variant.dark));
        save(L"menu-app-more",
             render_menu_picture(labels_of(app_menu_items(), app_command_label), variant.dpi, variant.dark));
        save(L"menu-row-windows",
             render_menu_picture(labels_of(row_menu_items(DeviceEntry::Kind::windows), row_command_label), variant.dpi,
                                 variant.dark));
        save(L"menu-row-mac", render_menu_picture(labels_of(row_menu_items(DeviceEntry::Kind::mac), row_command_label),
                                                  variant.dpi, variant.dark));
        // They look the same in both themes.
        save(L"session-notices",
             render_notice_picture({rwn::viewer::reconnecting_notice(3, false), rwn::viewer::reconnecting_notice(14, true),
                                    std::wstring(rwn::ui::text(Str::session_network_silent)),
                                    std::wstring(rwn::ui::text(Str::session_reconnected_click))},
                                   variant.dpi));
        // The consent prompt and the controlled bar.
        for (auto& picture : render_host_tray_screens(variant.dpi, variant.dark))
            save(picture.name, {.width = picture.width, .height = picture.height, .pixels = std::move(picture.pixels)});
    }
    rwn::ui::clear_forced_display();
    rwn::ui::clear_forced_language();
    rwn::ui::release_fonts();
    release_connect_fonts();
    if (SUCCEEDED(com)) CoUninitialize();
    std::printf("render_screens=%s files=%d\n", failed == 0 ? "PASS" : "FAIL", written);
    return failed == 0 ? 0 : 1;
}
}  // namespace rwn::app

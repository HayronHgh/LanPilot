// The one LanPilot window: tabs, device rows, the notification-area icon and
// single instance. Owner-drawn with the UI kit (viewer/ui); every visible
// string comes from viewer/ui/strings.hpp. Controls are real child BUTTONs
// (BS_OWNERDRAW) so each has an accessible name (its window text), takes
// keyboard focus in visual order (creation order) and shows the kit's focus
// ring; each child is 4 DIP larger than the button it draws, so the ring
// that the kit draws outside the button is never clipped.
#include "app_window.hpp"

#include "host_tray.hpp"

#include <shellapi.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <cstdint>
#include <iterator>
#include <set>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace rwn::app {

namespace {

namespace ui = rwn::ui;
using ui::Scale;
using ui::Str;

// Layout grid (DIP). Tabs on top, then one section heading and a card.
constexpr int margin_dip = 24;
constexpr int tab_top_dip = 16;
constexpr int tab_width_dip = 240;
constexpr int tab_height_dip = 40;
constexpr int tab_gap_dip = 8;
constexpr int heading_top_dip = 80;
constexpr int heading_height_dip = 24;
constexpr int list_top_dip = 112;
constexpr int row_height_dip = 64;
constexpr int row_padding_dip = 16;
constexpr int line_height_dip = 24;
constexpr int dot_dip = 8;
constexpr int status_width_dip = 64;
constexpr int action_width_dip = 88;
constexpr int action_height_dip = 32;
constexpr int focus_room_dip = 4;  // the kit's focus ring: 2 DIP outset + 2 DIP wide
constexpr int initial_width_dip = 600;
constexpr int initial_height_dip = 720;

constexpr int tab_connect_id = 100;
constexpr int tab_this_id = 101;
constexpr int row_first_id = 200;
constexpr UINT tray_callback = WM_APP + 61;
constexpr UINT tray_icon_id = 1;
constexpr UINT menu_open = 1;
constexpr UINT menu_quit = 2;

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
    }
    return theme.text;
}

[[nodiscard]] Str status_key(const DeviceRow::State state) {
    switch (state) {
    case DeviceRow::State::online: return Str::status_online;
    case DeviceRow::State::offline: return Str::status_offline;
    case DeviceRow::State::error: return Str::status_error;
    case DeviceRow::State::nearby: return Str::status_nearby;
    }
    return Str::status_offline;
}

}  // namespace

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
        // Text stops a full grid step before the button (4 DIP of it is the ring).
        const int text_right = std::max(left + 1, static_cast<int>(at.action.left) - scale.px(row_padding_dip));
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
HFONT row_small_font(const Scale scale) { return ui::font(scale, ui::FontRole::small); }

AppNames production_app_names() { return {L"Local\\LanPilot.App", L"LanPilot.App.v1"}; }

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

struct AppWindow::State {
    Options options;
    HWND window{};
    HWND tabs[2]{};
    std::vector<HWND> row_buttons;
    std::vector<DeviceRow> rows;
    Tab tab{Tab::connect};
    ui::Theme theme{ui::Theme::current()};
    int activations{};
    bool controlled{};
    std::wstring controlled_name;
    HICON icon_normal{}, icon_controlled{}, icon_large{};
    bool tray_added{};
    bool quiet_destroy{};
    UINT taskbar_created{RegisterWindowMessageW(L"TaskbarCreated")};

    [[nodiscard]] Scale scale() const { return Scale::for_window(window); }

    void build_icons() {
        for (auto* icon : {&icon_normal, &icon_controlled, &icon_large})
            if (*icon) DestroyIcon(std::exchange(*icon, nullptr));
        const UINT dpi = scale().dpi;
        const int small = GetSystemMetricsForDpi(SM_CXSMICON, dpi);
        icon_normal = make_tray_icon(false, theme, small);
        icon_controlled = make_tray_icon(true, theme, small);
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

    [[nodiscard]] int list_width() const {
        RECT client{};
        GetClientRect(window, &client);
        return std::max(1, static_cast<int>(client.right) - 2 * scale().px(margin_dip));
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
        const auto list = layout_device_list(rows, s, list_width());
        for (std::size_t i = 0; i < row_buttons.size() && i < list.rows.size(); ++i) {
            const auto outer = grown(offset(list.rows[i].action, s.px(margin_dip), s.px(list_top_dip)), room);
            SetWindowPos(row_buttons[i], nullptr, outer.left, outer.top, outer.right - outer.left,
                         outer.bottom - outer.top, SWP_NOZORDER | SWP_NOACTIVATE);
            ShowWindow(row_buttons[i], tab == Tab::connect ? SW_SHOWNA : SW_HIDE);
        }
    }

    void rebuild_row_buttons() {
        for (const auto button : row_buttons) DestroyWindow(button);
        row_buttons.clear();
        const auto instance = GetModuleHandleW(nullptr);
        for (std::size_t i = 0; i < rows.size(); ++i) {
            // Accessible name: the action and the device it acts on.
            const auto name = rows[i].action + L" " + rows[i].name;
            const auto button = CreateWindowExW(0, L"BUTTON", name.c_str(),
                                                WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, 0, 0, 1, 1, window,
                                                reinterpret_cast<HMENU>(static_cast<INT_PTR>(row_first_id + i)),
                                                instance, nullptr);
            if (button) row_buttons.push_back(button);
        }
        layout_children();
    }

    void paint(const HDC dc, const RECT& client) const {
        const auto s = scale();
        const auto& t = theme;
        fill(dc, client, t.background);
        const int left = s.px(margin_dip), right = client.right - s.px(margin_dip);
        const RECT heading{left, s.px(heading_top_dip), right, s.px(heading_top_dip + heading_height_dip)};
        const auto heading_font = ui::font(s, 16, FW_SEMIBOLD);
        if (tab == Tab::this_pc) {
            // Task 4 fills this tab (hosting switch, trusted devices).
            ui::draw_text(dc, heading, ui::text(Str::allow_remote), heading_font, t.text);
            return;
        }
        ui::draw_text(dc, heading, ui::text(Str::section_my_devices), heading_font, t.text);
        const int top = s.px(list_top_dip);
        if (rows.empty()) {
            const RECT card{left, top, right, top + s.px(row_height_dip)};
            ui::draw_card(dc, card, t, s);
            RECT inner = card;
            InflateRect(&inner, -s.px(row_padding_dip), 0);
            ui::draw_text(dc, inner, ui::text(Str::devices_empty), ui::font(s, 14, FW_NORMAL), t.muted);
            return;
        }
        const auto list = layout_device_list(rows, s, right - left);
        ui::draw_card(dc, {left, top, right, top + list.height}, t, s);
        const auto name_font = row_name_font(s);
        const auto small_font = row_small_font(s);
        for (std::size_t i = 0; i < rows.size(); ++i) {
            const auto& row = rows[i];
            const auto& at = list.rows[i];
            if (i > 0) {
                const RECT divider{left + s.px(row_padding_dip), top + at.row.top,
                                   right - s.px(row_padding_dip), top + at.row.top + 1};
                fill(dc, divider, t.border);
            }
            const auto name_box = offset(at.name, left, top);
            ui::draw_text(dc, name_box, ellipsize(dc, name_font, row.name, name_box.right - name_box.left), name_font,
                          t.text);
            ui::draw_status_dot(dc, offset(at.dot, left, top), dot_color(row.state, t));
            ui::draw_text(dc, offset(at.status, left, top), ui::text(status_key(row.state)), small_font,
                          status_text_color(row.state, t));
            ui::draw_text(dc, offset(at.detail, left, top), row.detail, small_font, t.muted);
        }
    }

    void draw_item(const DRAWITEMSTRUCT& item) const {
        const auto s = scale();
        const auto id = static_cast<int>(item.CtlID);
        const bool is_tab = id == tab_connect_id || id == tab_this_id;
        std::wstring_view label;
        if (id == tab_connect_id) label = ui::text(Str::tab_connect);
        else if (id == tab_this_id) label = ui::text(Str::tab_this);
        else if (id >= row_first_id && static_cast<std::size_t>(id - row_first_id) < rows.size())
            label = rows[static_cast<std::size_t>(id - row_first_id)].action;
        fill(item.hDC, item.rcItem, is_tab ? theme.background : theme.surface);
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
            state.paint(buffer_dc, client);
            BitBlt(dc, 0, 0, client.right, client.bottom, buffer_dc, 0, 0, SRCCOPY);
            SelectObject(buffer_dc, old);
            DeleteObject(bitmap);
            DeleteDC(buffer_dc);
            EndPaint(window, &paint);
            return 0;
        }
        case WM_DRAWITEM:
            state.draw_item(*reinterpret_cast<const DRAWITEMSTRUCT*>(lparam));
            return TRUE;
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
            // IDOK (Enter) and the row actions do nothing here; Task 3 wires rows.
            return 0;
        }
        case tray_callback:
            switch (LOWORD(lparam)) {
            case NIN_SELECT:
            case NIN_KEYSELECT:
            case WM_LBUTTONDBLCLK:
                self->activate();
                break;
            case WM_CONTEXTMENU: {
                const auto menu = CreatePopupMenu();
                if (!menu) break;
                AppendMenuW(menu, MF_STRING, menu_open, std::wstring(ui::text(Str::tray_open)).c_str());
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(menu, MF_STRING, menu_quit, std::wstring(ui::text(Str::tray_quit)).c_str());
                SetMenuDefaultItem(menu, menu_open, FALSE);
                // The menu must own the foreground so it closes on an outside click.
                SetForegroundWindow(window);
                const auto choice = TrackPopupMenuEx(
                    menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_BOTTOMALIGN,
                    static_cast<short>(LOWORD(wparam)), static_cast<short>(HIWORD(wparam)), window, nullptr);
                PostMessageW(window, WM_NULL, 0, 0);
                DestroyMenu(menu);
                if (choice == static_cast<BOOL>(menu_open)) self->activate();
                if (choice == static_cast<BOOL>(menu_quit)) DestroyWindow(window);  // quit only from here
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
        case WM_DESTROY:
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
    // Creation order is the tab order: the tabs, then the rows top to bottom.
    for (const auto& [index, id, key] : {std::tuple{0, tab_connect_id, Str::tab_connect},
                                         std::tuple{1, tab_this_id, Str::tab_this}}) {
        state.tabs[index] = CreateWindowExW(0, L"BUTTON", std::wstring(ui::text(key)).c_str(),
                                            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW, 0, 0, 1, 1, window,
                                            reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance, nullptr);
    }
    apply_title_bar(window, state.theme.dark);
    state.build_icons();
    state.layout_children();
    state.tray_icon(NIM_ADD);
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
    state.tab = tab;
    state.layout_children();
    state.redraw();
}

void AppWindow::refresh() {
    auto& state = *state_;
    state.theme = ui::Theme::current();
    if (state.window) apply_title_bar(state.window, state.theme.dark);
    state.build_icons();
    state.tray_icon(NIM_MODIFY);
    state.layout_children();
    state.redraw();
}

void AppWindow::set_devices(std::vector<DeviceRow> rows) {
    auto& state = *state_;
    state.rows = std::move(rows);
    state.rebuild_row_buttons();
    state.redraw();
}

void AppWindow::activate() {
    auto& state = *state_;
    ++state.activations;
    if (state.options.probe || !state.window) return;
    if (IsIconic(state.window))
        ShowWindow(state.window, SW_RESTORE);
    else
        ShowWindow(state.window, SW_SHOW);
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
                consent.emplace([&app](const bool controlled, const std::wstring_view name) {
                    app.set_controlled(controlled, name);
                });
            if (!start_hidden) app.activate();
            MSG message{};
            while (GetMessageW(&message, nullptr, 0, 0) > 0) {
                const auto window = app.window();
                if (window && IsDialogMessageW(window, &message)) continue;
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
            result = static_cast<int>(message.wParam);
        }
    } catch (const std::exception&) {
        result = 1;
    }
    ui::release_fonts();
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
std::wstring_view status_label(DeviceRow::State state, Language language) {
    switch (state) {
    case DeviceRow::State::online: return rwn::ui::text(Str::status_online, language);
    case DeviceRow::State::offline: return rwn::ui::text(Str::status_offline, language);
    case DeviceRow::State::error: return rwn::ui::text(Str::status_error, language);
    case DeviceRow::State::nearby: return rwn::ui::text(Str::status_nearby, language);
    }
    return {};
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
        }
    }
    expect(truncated_at_200 >= 2, "64-byte CJK name truncates in a narrow list at 200% (both languages)");
    DeleteDC(dc);

    // The real window, never shown: accessible names, tab order, close = hide.
    const auto probe_class = L"LanPilot.AppProbe." + std::to_wstring(GetCurrentProcessId());
    {
        AppWindow app({.window_class = probe_class, .probe = true, .data_root = {}});
        const HWND window = app.window();
        expect(window != nullptr && !IsWindowVisible(window), "probe window exists and stays hidden");
        if (window) {
            app.set_devices({{L"Office-PC", L"192.168.1.20", DeviceRow::State::online,
                              std::wstring(rwn::ui::text(Str::connect))},
                             {long_name, L"192.168.1.44", DeviceRow::State::nearby,
                              std::wstring(rwn::ui::text(Str::pair))}});
            MINMAXINFO limits{};
            SendMessageW(window, WM_GETMINMAXINFO, 0, reinterpret_cast<LPARAM>(&limits));
            const Scale scale = Scale::for_window(window);
            expect(limits.ptMinTrackSize.x >= scale.px(rwn::ui::min_window_width_dip) &&
                       limits.ptMinTrackSize.y >= scale.px(rwn::ui::min_window_height_dip),
                   "minimum window size 560x640 DIP");
            int stops = 0;
            POINT previous{-1, -1};
            const HWND first = GetNextDlgTabItem(window, nullptr, FALSE);
            for (HWND item = first; item;) {
                ++stops;
                wchar_t name[256]{};
                expect(GetWindowTextW(item, name, 256) > 0, "every control has an accessible name");
                RECT rect{};
                GetWindowRect(item, &rect);
                const POINT at{rect.left, rect.top};
                expect(at.y > previous.y || (at.y == previous.y && at.x > previous.x), "tab order follows visual order");
                previous = at;
                item = GetNextDlgTabItem(window, item, FALSE);
                if (item == first || stops > 16) break;
            }
            expect(stops == 4, "two tabs and two row buttons are tab stops");
            app.show_tab(Tab::this_pc);
            expect(app.tab() == Tab::this_pc, "show_tab switches tabs");
            app.show_tab(Tab::connect);
            app.set_controlled(true, L"Office-PC");
            expect(app.controlled(), "controlled icon during a session");
            app.set_controlled(false, {});
            expect(!app.controlled(), "normal icon after the session");
            SendMessageW(window, WM_CLOSE, 0, 0);
            expect(IsWindow(window) && !IsWindowVisible(window), "close hides, never quits");

            // Single instance: the first owns the mutex, a second exits 0 and signals.
            // M4: run_app_instance is only reached while this probe provably
            // holds the probe mutex, so a broken acquire can never start a
            // real app (window, consent client, Run value) from the probe.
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
                while (app.activation_count() < 2 && GetTickCount64() < deadline) {
                    while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
                    Sleep(10);
                }
                expect(app.activation_count() == 2, "first instance activated once per visible second launch");
            }
            expect(!IsWindowVisible(window), "probe activation never shows UI");
            if (mutex) CloseHandle(mutex);
        }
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
    rwn::ui::release_fonts();
    std::printf("app_layout=%s dpi_checked=96,144,192 languages=zh-TW,en window_shown=0\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}

}  // namespace rwn::app

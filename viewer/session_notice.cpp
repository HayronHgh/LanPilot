#include "session_notice.hpp"

#include <algorithm>
#include <utility>

namespace rwn::viewer {
namespace {

constexpr wchar_t notice_class[] = L"LanPilotSessionNotice";
constexpr wchar_t notice_property[] = L"LanPilotSessionNotice";
constexpr UINT_PTR stay_timer = 1;
constexpr int text_width_dip = 440;
constexpr int padding_x_dip = 24;
constexpr int padding_y_dip = 16;
constexpr int top_dip = 32;
constexpr UINT text_format = DT_CENTER | DT_WORDBREAK | DT_NOPREFIX;

HFONT notice_font(const ui::Scale scale) { return ui::font(scale, 16, FW_SEMIBOLD); }

}  // namespace

SIZE session_notice_size(const std::wstring_view text, const ui::Scale scale, const int maximum_width) {
    const int padding_x = scale.px(padding_x_dip);
    RECT box{0, 0, std::max(1, std::min(scale.px(text_width_dip), maximum_width - 2 * padding_x)), 0};
    const HDC dc = CreateCompatibleDC(nullptr);
    const auto old_font = SelectObject(dc, notice_font(scale));
    DrawTextW(dc, text.data(), static_cast<int>(text.size()), &box, text_format | DT_CALCRECT);
    SelectObject(dc, old_font);
    DeleteDC(dc);
    return {box.right - box.left + 2 * padding_x, box.bottom - box.top + 2 * scale.px(padding_y_dip)};
}

// Light text on dark whatever the system theme: it lies on another
// computer's picture, not on this one's surfaces.
void paint_session_notice(const HDC dc, const RECT& card, const std::wstring_view text, const ui::Scale scale) {
    const auto theme = ui::Theme::dark_theme();
    SetDCBrushColor(dc, theme.surface);
    FillRect(dc, &card, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
    RECT inside = card;
    InflateRect(&inside, -scale.px(padding_x_dip), -scale.px(padding_y_dip));
    const auto old_font = SelectObject(dc, notice_font(scale));
    const auto old_mode = SetBkMode(dc, TRANSPARENT);
    const auto old_color = SetTextColor(dc, theme.text);
    DrawTextW(dc, text.data(), static_cast<int>(text.size()), &inside, text_format);
    SetTextColor(dc, old_color);
    SetBkMode(dc, old_mode);
    SelectObject(dc, old_font);
}

std::wstring reconnecting_notice(const unsigned attempt, const bool refused) {
    auto text = ui::format(ui::Str::session_reconnecting, std::to_wstring(attempt));
    return refused ? std::wstring(ui::text(ui::Str::session_not_secured)) + L"\n\n" + text : text;
}

LRESULT CALLBACK SessionNotice::procedure(const HWND window, const UINT message, const WPARAM wparam,
                                          const LPARAM lparam) {
    if (message == WM_NCCREATE)
        SetWindowLongPtrW(window, GWLP_USERDATA,
                          reinterpret_cast<LONG_PTR>(reinterpret_cast<const CREATESTRUCTW*>(lparam)->lpCreateParams));
    auto* self = reinterpret_cast<SessionNotice*>(GetWindowLongPtrW(window, GWLP_USERDATA));
    switch (message) {
    case WM_PAINT: {
        PAINTSTRUCT paint{};
        const HDC dc = BeginPaint(window, &paint);
        RECT card{};
        GetClientRect(window, &card);
        if (self) paint_session_notice(dc, card, self->text_, ui::Scale::for_window(self->viewer_));
        EndPaint(window, &paint);
        return 0;
    }
    case WM_ERASEBKGND: return 1;
    case WM_NCHITTEST: return HTTRANSPARENT;
    case WM_MOUSEACTIVATE: return MA_NOACTIVATE;
    case WM_TIMER:
        if (wparam == stay_timer && self) self->hide();
        return 0;
    case WM_NCDESTROY:
        // Destroyed with the viewer's window, which owns it, or by hide().
        if (self && self->window_ == window) {
            if (IsWindow(self->viewer_)) RemovePropW(self->viewer_, notice_property);
            self->window_ = nullptr;
            self->text_.clear();
        }
        break;
    default: break;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

void SessionNotice::show(const HWND viewer, std::wstring text,
                         const std::optional<std::chrono::milliseconds> stay) {
    if (window_ && viewer_ != viewer) hide();
    viewer_ = viewer;
    text_ = std::move(text);
    if (!window_) {
        const auto instance = GetModuleHandleW(nullptr);
        WNDCLASSW definition{};
        definition.lpfnWndProc = &SessionNotice::procedure;
        definition.hInstance = instance;
        definition.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
        definition.lpszClassName = notice_class;
        RegisterClassW(&definition);  // fails when it already exists
        window_ = CreateWindowExW(WS_EX_NOACTIVATE | WS_EX_TRANSPARENT | WS_EX_LAYERED | WS_EX_TOOLWINDOW, notice_class,
                                  L"", WS_POPUP, 0, 0, 1, 1, viewer, nullptr, instance, this);
        if (!window_) return;  // the title bar says it too
        SetLayeredWindowAttributes(window_, 0, 235, LWA_ALPHA);
        SetPropW(viewer, notice_property, this);
    }
    SetWindowTextW(window_, text_.c_str());  // for assistive technology
    if (stay)
        SetTimer(window_, stay_timer, static_cast<UINT>(stay->count()), nullptr);
    else
        KillTimer(window_, stay_timer);
    place();
    InvalidateRect(window_, nullptr, FALSE);
}

void SessionNotice::hide() noexcept {
    if (window_) DestroyWindow(window_);
    text_.clear();
}

void SessionNotice::follow(const HWND viewer) noexcept {
    if (auto* notice = static_cast<SessionNotice*>(GetPropW(viewer, notice_property))) notice->place();
}

void SessionNotice::place() noexcept {
    if (!window_) return;
    // Minimized or hidden: Windows hides what the viewer's window owns, and
    // the next follow() puts it back.
    if (!IsWindowVisible(viewer_) || IsIconic(viewer_)) return;
    RECT client{};
    GetClientRect(viewer_, &client);
    POINT origin{};
    ClientToScreen(viewer_, &origin);
    const auto scale = ui::Scale::for_window(viewer_);
    const auto size = session_notice_size(text_, scale, client.right);
    const int top = std::min(scale.px(top_dip), std::max(0, static_cast<int>(client.bottom - size.cy) / 2));
    SetWindowPos(window_, nullptr, origin.x + (client.right - size.cx) / 2, origin.y + top, size.cx, size.cy,
                 SWP_NOACTIVATE | SWP_NOZORDER | SWP_SHOWWINDOW);
    const int corner = scale.px(2 * ui::corner_radius_dip);
    // The window owns the region from here on.
    SetWindowRgn(window_, CreateRoundRectRgn(0, 0, size.cx + 1, size.cy + 1, corner, corner), TRUE);
}

}  // namespace rwn::viewer

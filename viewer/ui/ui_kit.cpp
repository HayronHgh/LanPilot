#include "ui_kit.hpp"
#include <algorithm>

namespace rwn::ui {
namespace {
std::uint16_t forced_langid = 0;

COLORREF mix(COLORREF a, COLORREF b, int percent_b) {
    const auto m = [&](int x, int y) { return (x * (100 - percent_b) + y * percent_b) / 100; };
    return RGB(m(GetRValue(a), GetRValue(b)), m(GetGValue(a), GetGValue(b)), m(GetBValue(a), GetBValue(b)));
}

// Solid rounded rect through the stock DC brush/pen: no GDI object is created.
void rounded(HDC dc, RECT r, int radius, COLORREF fill, COLORREF line) {
    SetDCBrushColor(dc, fill);
    SetDCPenColor(dc, line);
    const auto old_brush = SelectObject(dc, GetStockObject(DC_BRUSH));
    const auto old_pen = SelectObject(dc, GetStockObject(DC_PEN));
    RoundRect(dc, r.left, r.top, r.right, r.bottom, radius * 2, radius * 2);
    SelectObject(dc, old_pen);
    SelectObject(dc, old_brush);
}

// Ring OUTSIDE the control: 2 DIP outset, 2 DIP wide, in a colour with >= 3:1 against
// the background beneath (accent where it qualifies, else text colour).
void focus_ring(HDC dc, RECT r, const Theme& theme, Scale scale) {
    const int outset = scale.px(2), width = std::max(1, scale.px(2));
    InflateRect(&r, outset, outset);
    const COLORREF color = contrast_ratio(theme.accent, theme.background) >= 3.0 ? theme.accent : theme.text;
    const HPEN pen = CreatePen(PS_SOLID, width, color);
    const auto old_pen = SelectObject(dc, pen);
    const auto old_brush = SelectObject(dc, GetStockObject(NULL_BRUSH));
    const int diameter = (scale.px(corner_radius_dip) + outset) * 2;
    RoundRect(dc, r.left, r.top, r.right, r.bottom, diameter, diameter);
    SelectObject(dc, old_brush);
    SelectObject(dc, old_pen);
    DeleteObject(pen);
}
}  // namespace

void force_language(std::uint16_t langid) { forced_langid = langid; }
void clear_forced_language() { forced_langid = 0; }

Language current_language() {
    const std::uint16_t id = forced_langid ? forced_langid : static_cast<std::uint16_t>(GetUserDefaultUILanguage());
    return is_traditional_chinese(id) ? Language::zh_tw : Language::en;
}

std::wstring_view text(Str key, Language language) {
    const auto index = static_cast<std::size_t>(key);
    if (index >= string_count) return {};
    return language == Language::zh_tw ? string_table[index].zh_tw : string_table[index].en;
}
std::wstring_view text(Str key) { return text(key, current_language()); }

std::wstring format(Str key, std::wstring_view arg) {
    std::wstring out(text(key));
    const std::wstring_view slot = L"{0}";
    if (const auto at = out.find(slot); at != std::wstring::npos) out.replace(at, slot.size(), arg);
    return out;
}

SIZE measure_text(HDC dc, HFONT font, std::wstring_view value) {
    const auto old = SelectObject(dc, font);
    SIZE size{};
    GetTextExtentPoint32W(dc, value.data(), static_cast<int>(value.size()), &size);
    SelectObject(dc, old);
    return size;
}

int wrapped_lines(const HFONT font, const std::wstring_view value, const int width) {
    if (value.empty() || width <= 0) return 1;
    const HDC dc = CreateCompatibleDC(nullptr);
    if (!dc) return 1;
    const auto old = SelectObject(dc, font);
    TEXTMETRICW metrics{};
    GetTextMetricsW(dc, &metrics);
    RECT box{0, 0, width, 0};
    DrawTextW(dc, value.data(), static_cast<int>(value.size()), &box,
              DT_LEFT | DT_TOP | DT_WORDBREAK | DT_NOPREFIX | DT_CALCRECT);
    SelectObject(dc, old);
    DeleteDC(dc);
    const int line = std::max(1, static_cast<int>(metrics.tmHeight));
    return std::max(1, (static_cast<int>(box.bottom - box.top) + line - 1) / line);
}

void draw_text(HDC dc, RECT rect, std::wstring_view value, HFONT font, COLORREF color) {
    const auto old_font = SelectObject(dc, font);
    const auto old_mode = SetBkMode(dc, TRANSPARENT);
    const auto old_color = SetTextColor(dc, color);
    DrawTextW(dc, value.data(), static_cast<int>(value.size()), &rect,
              DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    SetTextColor(dc, old_color);
    SetBkMode(dc, old_mode);
    SelectObject(dc, old_font);
}

void draw_card(HDC dc, RECT rect, const Theme& theme, Scale scale) {
    rounded(dc, rect, scale.px(corner_radius_dip), theme.surface, theme.border);
}

void draw_button(HDC dc, RECT rect, std::wstring_view label, ButtonKind kind, ButtonState state,
                 const Theme& theme, Scale scale) {
    COLORREF fill = theme.surface, line = theme.border, text_color = theme.text;
    if (kind == ButtonKind::primary) { fill = theme.accent; line = fill; text_color = theme.accent_text; }
    if (kind == ButtonKind::danger) { fill = theme.error; line = fill; text_color = RGB(255, 255, 255); }
    const COLORREF shade = theme.dark ? RGB(255, 255, 255) : RGB(0, 0, 0);
    if (state.disabled) {
        fill = line = theme.disabled_fill;
        text_color = theme.disabled_text;
    } else if (state.pressed) {
        fill = kind == ButtonKind::primary ? theme.accent_pressed : mix(fill, shade, 16);
        if (kind != ButtonKind::secondary) line = fill;
    } else if (state.hot) {
        fill = mix(fill, shade, kind == ButtonKind::secondary ? 6 : 12);
    }
    rounded(dc, rect, scale.px(corner_radius_dip), fill, line);
    RECT inner = rect;
    InflateRect(&inner, -scale.px(grid_dip), 0);
    const auto old_font = SelectObject(dc, font(scale, 14, FW_SEMIBOLD));
    const auto old_mode = SetBkMode(dc, TRANSPARENT);
    const auto old_color = SetTextColor(dc, text_color);
    DrawTextW(dc, label.data(), static_cast<int>(label.size()), &inner,
              DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    SetTextColor(dc, old_color);
    SetBkMode(dc, old_mode);
    SelectObject(dc, old_font);
    if (state.focused && !state.disabled) focus_ring(dc, rect, theme, scale);
}

void draw_toggle(HDC dc, RECT rect, bool on, bool focused, bool disabled, const Theme& theme, Scale scale) {
    const int height = rect.bottom - rect.top;
    const COLORREF track = disabled ? theme.disabled_fill : on ? theme.accent : theme.border;
    const COLORREF edge = disabled ? theme.disabled_fill : on ? theme.accent : theme.muted;
    rounded(dc, rect, height / 2, track, edge);
    const int pad = scale.px(3), knob = height - pad * 2;
    const int left = on ? rect.right - pad - knob : rect.left + pad;
    RECT k{left, rect.top + pad, left + knob, rect.top + pad + knob};
    const COLORREF knob_color = disabled ? theme.disabled_text : on ? theme.accent_text : theme.background;
    rounded(dc, k, knob / 2, knob_color, disabled ? theme.disabled_text : on ? theme.accent_text : theme.muted);
    if (focused && !disabled) focus_ring(dc, rect, theme, scale);
}

bool fits(HDC dc, std::wstring_view value, const FitSpec& spec, Scale scale) {
    const HFONT use = font(scale, spec.dip_size, spec.weight);
    const int width = scale.px(spec.width_dip);
    if (spec.max_lines <= 1) return measure_text(dc, use, value).cx <= width;
    const auto old = SelectObject(dc, use);
    TEXTMETRICW metrics{};
    GetTextMetricsW(dc, &metrics);
    RECT box{0, 0, width, 0};
    DrawTextW(dc, value.data(), static_cast<int>(value.size()), &box,
              DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX | DT_LEFT);
    SelectObject(dc, old);
    return box.right <= width && box.bottom <= metrics.tmHeight * spec.max_lines;
}

void draw_status_dot(HDC dc, RECT rect, COLORREF color) {
    rounded(dc, rect, (rect.right - rect.left) / 2, color, color);
}

}  // namespace rwn::ui

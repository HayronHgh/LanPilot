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

void focus_ring(HDC dc, RECT r, const Theme& theme, Scale scale) {
    InflateRect(&r, -scale.px(2), -scale.px(2));
    SetDCPenColor(dc, theme.dark ? theme.text : theme.accent);
    const auto old_pen = SelectObject(dc, GetStockObject(DC_PEN));
    const auto old_brush = SelectObject(dc, GetStockObject(NULL_BRUSH));
    RoundRect(dc, r.left, r.top, r.right, r.bottom, scale.px(corner_radius_dip) * 2, scale.px(corner_radius_dip) * 2);
    SelectObject(dc, old_brush);
    SelectObject(dc, old_pen);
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

void draw_button(HDC dc, RECT rect, std::wstring_view label, ButtonKind kind, bool hot,
                 bool focused, const Theme& theme, Scale scale) {
    COLORREF fill = theme.surface, line = theme.border, text_color = theme.text;
    if (kind == ButtonKind::primary) { fill = theme.accent; line = fill; text_color = theme.accent_text; }
    if (kind == ButtonKind::danger) { fill = theme.error; line = fill; text_color = RGB(255, 255, 255); }
    if (hot) fill = mix(fill, theme.dark ? RGB(255, 255, 255) : RGB(0, 0, 0), kind == ButtonKind::secondary ? 6 : 12);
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
    if (focused) focus_ring(dc, rect, theme, scale);
}

void draw_toggle(HDC dc, RECT rect, bool on, bool focused, const Theme& theme, Scale scale) {
    const int height = rect.bottom - rect.top;
    rounded(dc, rect, height / 2, on ? theme.accent : theme.border, on ? theme.accent : theme.muted);
    const int pad = scale.px(3), knob = height - pad * 2;
    const int left = on ? rect.right - pad - knob : rect.left + pad;
    RECT k{left, rect.top + pad, left + knob, rect.top + pad + knob};
    rounded(dc, k, knob / 2, on ? theme.accent_text : theme.background, on ? theme.accent_text : theme.muted);
    if (focused) focus_ring(dc, rect, theme, scale);
}

void draw_status_dot(HDC dc, RECT rect, COLORREF color) {
    rounded(dc, rect, (rect.right - rect.left) / 2, color, color);
}

}  // namespace rwn::ui

// Small owner-drawn GDI kit shared by the LanPilot app, tray prompts and setup.
// All drawing is DPI-scaled (8 DIP grid, 8 DIP corner radius) and creates no
// per-call GDI objects (DC brush/pen only); fonts are cached until release_fonts().
#pragma once
#include <windows.h>
#include <string_view>
#include "strings.hpp"

namespace rwn::ui {

struct Theme {
    COLORREF background{}, surface{}, text{}, muted{}, accent{}, accent_text{}, border{},
        online{}, offline{}, error{};
    bool dark{};
    static Theme current();                // re-reads AppsUseLightTheme every call
    static Theme light();
    static Theme darkTheme();
    static Theme legacy_setup();           // the look setup.cpp has today (R1.5)
};

// True for the WM_SETTINGCHANGE that announces a light/dark switch ("ImmersiveColorSet").
bool is_theme_change(UINT message, LPARAM lparam);

struct Scale {
    UINT dpi = 96;
    int px(int dip) const { return MulDiv(dip, static_cast<int>(dpi), 96); }
    static Scale for_window(HWND window);
};

inline constexpr int grid_dip = 8;
inline constexpr int corner_radius_dip = 8;
inline constexpr int min_window_width_dip = 560;
inline constexpr int min_window_height_dip = 640;

const wchar_t* font_face();                    // "Segoe UI Variable" if installed, else "Segoe UI"
HFONT font(Scale scale, int dip_size, int weight);   // cached; do not DeleteObject
void release_fonts();

double contrast_ratio(COLORREF a, COLORREF b); // WCAG 2.x relative-luminance ratio

enum class ButtonKind { primary, secondary, danger };

void draw_button(HDC dc, RECT rect, std::wstring_view label, ButtonKind kind, bool hot,
                 bool focused, const Theme& theme, Scale scale);
void draw_toggle(HDC dc, RECT rect, bool on, bool focused, const Theme& theme, Scale scale);
void draw_card(HDC dc, RECT rect, const Theme& theme, Scale scale);
void draw_status_dot(HDC dc, RECT rect, COLORREF color);
// Single-line text, left aligned, vertically centred, trailing ellipsis.
void draw_text(HDC dc, RECT rect, std::wstring_view text, HFONT font, COLORREF color);
SIZE measure_text(HDC dc, HFONT font, std::wstring_view text);

}  // namespace rwn::ui


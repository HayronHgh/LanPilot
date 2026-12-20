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
    // Status TEXT roles (>= 4.5:1 on background and surface). The raw online/offline/error
    // colours above are the spec's exact values and are for dots/fills only.
    COLORREF online_text{}, offline_text{}, error_text{};
    COLORREF accent_pressed{}, disabled_fill{}, disabled_text{};
    bool dark{};
    static Theme current();                // re-reads AppsUseLightTheme every call
    static Theme light();
    static Theme dark_theme();
    static Theme legacy_setup();           // the colours setup.cpp has today (R1.5)
};

// True for the WM_SETTINGCHANGE that announces a light/dark switch ("ImmersiveColorSet").
bool is_theme_change(UINT message, LPARAM lparam);

struct Scale {
    UINT dpi = 96;
    int px(int dip) const { return MulDiv(dip, static_cast<int>(dpi), 96); }
    static Scale for_window(HWND window);
};

// Test hooks (Task 7, `--render-screens`), like force_language: until
// cleared, Theme::current() is light or dark and Scale::for_window() is
// `dpi` (0: the window's own), whatever the registry and monitor say.
void force_theme(bool dark);
void force_dpi(UINT dpi);
void clear_forced_display();

inline constexpr int grid_dip = 8;
inline constexpr int corner_radius_dip = 8;
inline constexpr int min_window_width_dip = 560;
inline constexpr int min_window_height_dip = 640;

const wchar_t* font_face();                    // "Segoe UI Variable" if installed, else "Segoe UI"
HFONT font(Scale scale, int dip_size, int weight);   // cached; do not DeleteObject
void release_fonts();

double contrast_ratio(COLORREF a, COLORREF b); // WCAG 2.x relative-luminance ratio

// Kit rule (status colours): online/offline/error dots and fills use the spec colours
// as given, which do not reach 3:1 everywhere. A status dot must therefore ALWAYS be
// paired with a text label, drawn in the matching *_text role, never colour alone.
enum class FontRole { heading, body, caption };   // setup.cpp's 28 / 16 / 13 px Segoe UI
HFONT font(Scale scale, FontRole role);

enum class ButtonKind { primary, secondary, danger };
struct ButtonState { bool hot = false, pressed = false, disabled = false, focused = false; };

// The focus ring is drawn OUTSIDE `rect` (2 DIP outset, 2 DIP wide): callers keep 4 DIP free.
void draw_button(HDC dc, RECT rect, std::wstring_view label, ButtonKind kind, ButtonState state,
                 const Theme& theme, Scale scale);
void draw_toggle(HDC dc, RECT rect, bool on, bool focused, bool disabled, const Theme& theme, Scale scale);
void draw_card(HDC dc, RECT rect, const Theme& theme, Scale scale);
void draw_status_dot(HDC dc, RECT rect, COLORREF color);
// Single-line text, left aligned, vertically centred, trailing ellipsis.
void draw_text(HDC dc, RECT rect, std::wstring_view text, HFONT font, COLORREF color);
SIZE measure_text(HDC dc, HFONT font, std::wstring_view text);
// Final fix wave M1: the lines `text` takes wrapped (DT_WORDBREAK) in a box
// `width` px wide in `font` (measured with DT_CALCRECT); at least 1.
int wrapped_lines(HFONT font, std::wstring_view text, int width);

// G3: does `text` fit a box `width_dip` wide in at most `max_lines` lines (word/char wrap
// when max_lines > 1) at this scale, font size and weight?
struct FitSpec { int width_dip; int dip_size; int weight; int max_lines = 1; };
bool fits(HDC dc, std::wstring_view text, const FitSpec& spec, Scale scale);

}  // namespace rwn::ui

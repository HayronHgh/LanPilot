#include "ui_kit.hpp"
#include <algorithm>
#include <cmath>
#include <map>
#include <mutex>
#include <tuple>

namespace rwn::ui {

Theme Theme::light() {
    return {RGB(255, 255, 255), RGB(243, 244, 246), RGB(17, 24, 39), RGB(75, 85, 99),
            RGB(0x25, 0x63, 0xEB), RGB(255, 255, 255), RGB(209, 213, 219),
            RGB(0x16, 0xA3, 0x4A), RGB(0x9C, 0xA3, 0xAF), RGB(0xDC, 0x26, 0x26),
            RGB(0x15, 0x80, 0x3D), RGB(0x4B, 0x55, 0x63), RGB(0xB9, 0x1C, 0x1C),
            RGB(0x1D, 0x4E, 0xD8), RGB(0xE5, 0xE7, 0xEB), RGB(0x6B, 0x72, 0x80), false};
}

Theme Theme::dark_theme() {
    return {RGB(17, 24, 39), RGB(31, 41, 55), RGB(243, 244, 246), RGB(156, 163, 175),
            RGB(0x60, 0xA5, 0xFA), RGB(11, 18, 32), RGB(55, 65, 81),
            RGB(0x16, 0xA3, 0x4A), RGB(0x9C, 0xA3, 0xAF), RGB(0xDC, 0x26, 0x26),
            RGB(0x4A, 0xDE, 0x80), RGB(0x9C, 0xA3, 0xAF), RGB(0xF8, 0x71, 0x71),
            RGB(0x3B, 0x82, 0xF6), RGB(0x37, 0x41, 0x51), RGB(0x9C, 0xA3, 0xAF), true};
}

// setup.cpp today: white page, #F5F7FA footer, navy mark/buttons (pressed 21,47,83),
// disabled 220,226,235 / 91,105,126, slate text, green/red status text.
Theme Theme::legacy_setup() {
    return {RGB(255, 255, 255), RGB(245, 247, 250), RGB(22, 36, 57), RGB(68, 83, 105),
            RGB(30, 64, 112), RGB(255, 255, 255), RGB(220, 226, 235),
            RGB(28, 112, 78), RGB(91, 105, 126), RGB(170, 45, 45),
            RGB(28, 112, 78), RGB(91, 105, 126), RGB(170, 45, 45),
            RGB(21, 47, 83), RGB(220, 226, 235), RGB(91, 105, 126), false};
}

namespace {
// Task 7 (--render-screens): like force_language, test hooks only.
int forced_theme = 0;  // 0: the registry, 1: light, 2: dark
UINT forced_dpi = 0;   // 0: the window's own
}  // namespace

void force_theme(const bool dark) { forced_theme = dark ? 2 : 1; }
void force_dpi(const UINT dpi) { forced_dpi = dpi; }
void clear_forced_display() {
    forced_theme = 0;
    forced_dpi = 0;
}

Theme Theme::current() {
    if (forced_theme != 0) return forced_theme == 2 ? dark_theme() : light();
    DWORD value = 1, size = sizeof(value);
    const auto status = RegGetValueW(HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
        L"AppsUseLightTheme", RRF_RT_REG_DWORD, nullptr, &value, &size);
    return (status == ERROR_SUCCESS && value == 0) ? dark_theme() : light();
}

bool is_theme_change(UINT message, LPARAM lparam) {
    return message == WM_SETTINGCHANGE && lparam != 0 &&
           lstrcmpW(reinterpret_cast<const wchar_t*>(lparam), L"ImmersiveColorSet") == 0;
}

Scale Scale::for_window(HWND window) {
    if (forced_dpi != 0) return Scale{forced_dpi};
    const UINT dpi = window ? GetDpiForWindow(window) : 0;
    return Scale{dpi ? dpi : 96};
}

namespace {
std::mutex font_mutex;
std::map<std::tuple<UINT, int, int>, HFONT>& font_cache() {
    static std::map<std::tuple<UINT, int, int>, HFONT> cache;
    return cache;
}
int CALLBACK find_face(const LOGFONTW*, const TEXTMETRICW*, DWORD, LPARAM found) {
    *reinterpret_cast<bool*>(found) = true;
    return 0;
}
double channel(int value) {
    const double c = value / 255.0;
    return c <= 0.03928 ? c / 12.92 : std::pow((c + 0.055) / 1.055, 2.4);
}
double luminance(COLORREF c) {
    return 0.2126 * channel(GetRValue(c)) + 0.7152 * channel(GetGValue(c)) + 0.0722 * channel(GetBValue(c));
}
}  // namespace

const wchar_t* font_face() {
    static const wchar_t* face = [] {
        bool found = false;
        LOGFONTW query{};
        query.lfCharSet = DEFAULT_CHARSET;
        lstrcpyW(query.lfFaceName, L"Segoe UI Variable");
        if (HDC dc = GetDC(nullptr)) {
            EnumFontFamiliesExW(dc, &query, find_face, reinterpret_cast<LPARAM>(&found), 0);
            ReleaseDC(nullptr, dc);
        }
        return found ? L"Segoe UI Variable" : L"Segoe UI";
    }();
    return face;
}

HFONT font(Scale scale, int dip_size, int weight) {
    std::lock_guard lock(font_mutex);
    auto& cache = font_cache();
    const auto key = std::make_tuple(scale.dpi, dip_size, weight);
    if (const auto it = cache.find(key); it != cache.end()) return it->second;
    HFONT created = CreateFontW(-scale.px(dip_size), 0, 0, 0, weight, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, font_face());
    if (!created) return static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));  // never cached
    cache.emplace(key, created);
    return created;
}

void release_fonts() {
    std::lock_guard lock(font_mutex);
    for (auto& [key, handle] : font_cache()) if (handle) DeleteObject(handle);
    font_cache().clear();
}

double contrast_ratio(COLORREF a, COLORREF b) {
    const double la = luminance(a), lb = luminance(b);
    return (std::max(la, lb) + 0.05) / (std::min(la, lb) + 0.05);
}

}  // namespace rwn::ui

namespace rwn::ui {
HFONT font(Scale scale, FontRole role) {
    switch (role) {
        case FontRole::heading: return font(scale, 28, FW_SEMIBOLD);
        case FontRole::caption: return font(scale, 13, FW_NORMAL);
        case FontRole::body: break;
    }
    return font(scale, 16, FW_NORMAL);
}
}  // namespace rwn::ui

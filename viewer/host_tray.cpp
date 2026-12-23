// The user's tray for the unattended host: consent prompts and the "being
// controlled" bar, fed by the SYSTEM helper over the consent pipe. Win32
// drawn with the LanPilot UI kit (viewer/ui: theme, 8 DIP grid, kit buttons),
// running on the LanPilot app's UI thread (EmbeddedHostTray); the secure
// pipe probe runs the same Tray with its own message loop. Every visible
// text and accessible name comes from viewer/ui/strings.hpp.
//
// Focus rules (R7.4): both windows are WS_EX_NOACTIVATE | WS_EX_TOPMOST |
// WS_EX_TOOLWINDOW and are shown with SWP_SHOWWINDOW | SWP_NOACTIVATE (the
// no-activate show that STARTUPINFO cannot override), so neither takes the
// foreground or the keyboard when it appears. Buttons and the checkbox are
// drawn and hit-tested by the window itself: there is no default button and
// Accept needs a press and release on it. The only children are STATIC
// labels (no WS_TABSTOP, no SS_NOTIFY) that name what the window draws for
// assistive technology; they cannot take the focus and clicks fall through
// them (HTTRANSPARENT). Presses in the first 750 ms after a prompt is drawn
// are ignored (stray clicks).
//
// Keyboard (Task 5, G5): a window takes the keyboard only when the user
// clicks it on purpose (an armed click on the prompt off its controls, a
// click on the bar's label that does not drag it), or, for the prompt, when
// the user chooses 回應連線要求 in the app's tray menu (Task 7: the
// keyboard-only route, respond_to_prompt). Its focus then starts on
// 拒絕 / 取消 (never on 接受 / 相符，配對) or on the bar's 中斷; Tab and the
// arrow keys move in visual order and Space presses the focused control.
// Enter, IDOK and any other WM_COMMAND never answer, keys reaching a window
// that does not hold the keyboard are ignored, and no key approves a
// pairing: 相符，配對 takes a click.
#include "host_tray.hpp"

#include "rwn/host/consent_wire.hpp"
#include "rwn/platform/windows/secure_pipe.hpp"
#include "ui/ui_kit.hpp"

#include <ole2.h>  // before oleacc.h: WIN32_LEAN_AND_MEAN leaves out the OLE types it needs
#include <oleacc.h>
#include <shlobj.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace {

namespace host = rwn::host;
namespace ui = rwn::ui;
namespace win = rwn::platform::windows;
using Clock = std::chrono::steady_clock;
using ui::Language;
using ui::Scale;
using ui::Str;
using ui::Theme;
using namespace std::chrono_literals;

constexpr wchar_t tray_mutex_name[] = L"Local\\LanPilot.Tray";
constexpr wchar_t run_key_path[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t run_value_name[] = L"LanPilot";
constexpr const wchar_t* message_class = host_tray_message_class;
constexpr UINT frame_message = WM_APP + 41;
constexpr UINT disconnected_message = WM_APP + 42;
constexpr UINT_PTR countdown_timer = 1;
constexpr UINT_PTR elapsed_timer = 2;
constexpr auto read_slice = 250ms;
constexpr auto connect_slice = 1s;
constexpr auto retry_delay = 1s;
// After a pipe server fails the process check, wait longer before trying
// again so a squatter cannot keep the tray busy.
constexpr auto rejected_server_delay = 5s;
constexpr auto reply_timeout = 2s;
// Stray-click guard: a press that starts sooner than this after the prompt
// appeared is ignored, so a click aimed at whatever was under the cursor
// (a game, a button the user was about to press) cannot land on Accept or
// the checkbox. Only a press after this, released on the same target, acts.
constexpr DWORD prompt_arm_delay_ms = host_tray_prompt_arm_ms;

struct TrayOptions {
    std::wstring pipe_name;
    std::wstring mutex_name;
    win::PipeServerExpectation server;
    std::chrono::seconds countdown{host::consent_prompt_timeout};
    // A pairing comparison (request.pairing) counts down this instead.
    std::chrono::seconds pairing_countdown{host::pairing_prompt_timeout};
    bool register_startup{};
    // The app's tray icon: a session started (device name) or ended.
    std::function<void(bool, std::wstring_view)> on_session;
};

// `body`: inside the window, on neither a button nor the checkbox.
enum class Hit { none, body, accept, decline, always_accept, hide, disconnect };

// ---- layout (DIP on the kit's 8 DIP grid, scaled by the window's DPI) -------

constexpr int prompt_width = 432;
constexpr int prompt_height = 160;
constexpr int pairing_prompt_height = 208;
constexpr int bar_width = 552;
constexpr int bar_height = 56;
constexpr int screen_margin = 16;
constexpr int padding = 16;
constexpr int button_width = 112;
constexpr int button_height = 32;
constexpr int bar_button_width = 96;
constexpr int bar_hide_width = 64;
constexpr int elapsed_width = 72;
constexpr int title_font = 16;   // semibold
constexpr int label_font = 14;
constexpr int small_font = 13;
constexpr int code_font = 18;    // monospace, as the connect tab's comparison
constexpr int focus_room = 4;    // the kit's focus ring: 2 DIP outset, 2 DIP wide
constexpr int name_minimum = 48; // the device name always keeps this much of a line

// Buttons are anchored to the bottom right and the text to the top, so the
// probe can find each target from the window alone (and accept and decline
// sit alike in both kinds of prompt).
struct PromptLayout {
    RECT title{}, detail{}, code[2]{}, always_row{}, always_box{}, always_label{}, countdown{}, decline{}, accept{};
};

PromptLayout layout_prompt(const RECT client, const Scale s, const bool pairing) {
    PromptLayout l;
    const LONG left = client.left + s.px(padding), right = client.right - s.px(padding);
    const LONG top = client.top, bottom = client.bottom - s.px(padding);
    l.accept = {right - s.px(button_width), bottom - s.px(button_height), right, bottom};
    l.decline = {l.accept.left - s.px(ui::grid_dip) - s.px(button_width), l.accept.top,
                 l.accept.left - s.px(ui::grid_dip), bottom};
    l.countdown = {left, l.accept.top, l.decline.left - s.px(ui::grid_dip), bottom};
    l.title = {left, top + s.px(16), right, top + s.px(40)};
    if (pairing) {
        l.detail = {left, top + s.px(44), right, top + s.px(84)};  // two lines
        l.code[0] = {left, top + s.px(92), right, top + s.px(116)};
        l.code[1] = {left, top + s.px(116), right, top + s.px(140)};
    } else {
        l.detail = {left, top + s.px(40), right, top + s.px(64)};
        l.always_row = {left, top + s.px(72), right, top + s.px(96)};
        const LONG box = s.px(18);
        const LONG middle = (l.always_row.top + l.always_row.bottom) / 2;
        l.always_box = {left, middle - box / 2, left + box, middle - box / 2 + box};
        l.always_label = {l.always_box.right + s.px(ui::grid_dip), l.always_row.top, right, l.always_row.bottom};
    }
    return l;
}

struct BarLayout {
    RECT dot{}, label{}, elapsed{}, hide{}, disconnect{};
};

BarLayout layout_bar(const RECT client, const Scale s) {
    BarLayout l;
    const LONG right = client.right - s.px(12);
    const LONG top = client.top + (client.bottom - client.top - s.px(button_height)) / 2;
    l.disconnect = {right - s.px(bar_button_width), top, right, top + s.px(button_height)};
    l.hide = {l.disconnect.left - s.px(ui::grid_dip) - s.px(bar_hide_width), top, l.disconnect.left - s.px(ui::grid_dip),
              l.disconnect.bottom};
    l.elapsed = {l.hide.left - s.px(padding) - s.px(elapsed_width), client.top, l.hide.left - s.px(padding), client.bottom};
    const LONG middle = (client.top + client.bottom) / 2;
    l.dot = {client.left + s.px(16), middle - s.px(4), client.left + s.px(24), middle + s.px(4)};
    l.label = {client.left + s.px(32), client.top, l.elapsed.left - s.px(ui::grid_dip), client.bottom};
    return l;
}

[[nodiscard]] bool inside(const RECT& rect, const POINT point) { return PtInRect(&rect, point) != 0; }

[[maybe_unused]] [[nodiscard]] POINT centre(const RECT& rect) { return {(rect.left + rect.right) / 2, (rect.top + rect.bottom) / 2}; }

// ---- text -------------------------------------------------------------------

// Names were validated as UTF-8 without controls or bidi formatting by the
// wire decoder; a conversion failure shows nothing rather than a guess.
[[nodiscard]] std::wstring widen(const std::string_view text) {
    if (text.empty() || text.size() > host::maximum_consent_frame_bytes) return {};
    const auto size =
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (size <= 0) return {};
    std::wstring wide(static_cast<std::size_t>(size), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), wide.data(),
                            size) != size)
        return {};
    return wide;
}

// ui::format in a given language.
[[nodiscard]] std::wstring fill_slot(const Str key, const Language language, const std::wstring_view value) {
    std::wstring out(ui::text(key, language));
    if (const auto at = out.find(L"{0}"); at != std::wstring::npos) out.replace(at, 3, value);
    return out;
}

// A string's text before and after its "{0}" slot.
[[nodiscard]] std::pair<std::wstring_view, std::wstring_view> around_slot(const Str key, const Language language) {
    const auto whole = ui::text(key, language);
    const auto at = whole.find(L"{0}");
    if (at == std::wstring_view::npos) return {whole, {}};
    return {whole.substr(0, at), whole.substr(at + 3)};
}

[[nodiscard]] std::wstring clock_text(const long long seconds) {
    wchar_t time[32]{};
    std::swprintf(time, std::size(time), L"%02lld:%02lld:%02lld", seconds / 3600, seconds / 60 % 60, seconds % 60);
    return time;
}

[[nodiscard]] LONG text_width(const HDC dc, const HFONT font, const std::wstring_view text) {
    return text.empty() ? 0 : ui::measure_text(dc, font, text).cx;
}

// A sentence with the device name in it ("<名稱> 想要控制這台電腦", "正在被
// <名稱> 控制"): the words around the name always show in full and the name
// takes what is left, shortened with an ellipsis. Each run is drawn on its
// own, so right-to-left characters in the name cannot reorder the sentence.
struct Runs {
    RECT before{}, name{}, after{};
    std::wstring shown;  // the name, or its longest start that fits followed by "…"
    bool shortened{};
};

Runs layout_runs(const HDC dc, const RECT box, const std::wstring_view before, const std::wstring_view name,
                 const std::wstring_view after, const HFONT words, const HFONT name_font) {
    const auto before_width = text_width(dc, words, before), after_width = text_width(dc, words, after);
    const auto room = std::max<LONG>(0, box.right - box.left - before_width - after_width);
    Runs runs;
    runs.shown = name;
    runs.shortened = text_width(dc, name_font, name) > room;
    if (runs.shortened) {
        // The longest start of the name that fits with the ellipsis, never
        // splitting a surrogate pair.
        constexpr std::wstring_view ellipsis = L"\u2026";
        const auto with_ellipsis = [&](std::size_t length) {
            if (length > 0 && IS_HIGH_SURROGATE(name[length - 1])) --length;
            return std::wstring(name.substr(0, length)) + std::wstring(ellipsis);
        };
        std::size_t low = 0, high = name.size();
        while (low < high) {
            const auto middle = (low + high + 1) / 2;
            if (text_width(dc, name_font, with_ellipsis(middle)) <= room)
                low = middle;
            else
                high = middle - 1;
        }
        runs.shown = with_ellipsis(low);
    }
    const auto used = text_width(dc, name_font, runs.shown);
    runs.before = {box.left, box.top, box.left + before_width, box.bottom};
    runs.name = {runs.before.right, box.top, runs.before.right + used, box.bottom};
    runs.after = {runs.name.right, box.top, runs.name.right + after_width, box.bottom};
    return runs;
}

void draw_runs(const HDC dc, const Runs& runs, const std::wstring_view before, const std::wstring_view after,
               const HFONT words, const HFONT name_font, const COLORREF color) {
    if (!before.empty()) ui::draw_text(dc, runs.before, before, words, color);
    // One spare pixel, so rounding never shortens the name a second time.
    RECT name_box = runs.name;
    ++name_box.right;
    ui::draw_text(dc, name_box, runs.shown, name_font, color);
    if (!after.empty()) ui::draw_text(dc, runs.after, after, words, color);
}

void draw_wrapped(const HDC dc, RECT rect, const std::wstring_view text, const HFONT font, const COLORREF color) {
    const auto old_font = SelectObject(dc, font);
    const auto old_mode = SetBkMode(dc, TRANSPARENT);
    const auto old_color = SetTextColor(dc, color);
    DrawTextW(dc, text.data(), static_cast<int>(text.size()), &rect,
              DT_LEFT | DT_TOP | DT_WORDBREAK | DT_EDITCONTROL | DT_END_ELLIPSIS | DT_NOPREFIX);
    SetTextColor(dc, old_color);
    SetBkMode(dc, old_mode);
    SelectObject(dc, old_font);
}

[[nodiscard]] HFONT title_face(const Scale s) { return ui::font(s, title_font, FW_SEMIBOLD); }
[[nodiscard]] HFONT label_face(const Scale s) { return ui::font(s, label_font, FW_NORMAL); }
[[nodiscard]] HFONT name_face(const Scale s) { return ui::font(s, label_font, FW_SEMIBOLD); }
[[nodiscard]] HFONT small_face(const Scale s) { return ui::font(s, small_font, FW_NORMAL); }

// The comparison's monospace face, one per DPI, until release_code_fonts()
// (the kit's cache holds only its own face).
struct CodeFonts {
    std::mutex mutex;
    std::map<UINT, HFONT> fonts;
};
CodeFonts& code_fonts() {
    static CodeFonts cache;
    return cache;
}

[[nodiscard]] HFONT code_face(const Scale s) {
    auto& cache = code_fonts();
    const std::lock_guard lock(cache.mutex);
    if (const auto found = cache.fonts.find(s.dpi); found != cache.fonts.end()) return found->second;
    const auto font = CreateFontW(-s.px(code_font), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                  OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN,
                                  L"Consolas");
    if (!font) return static_cast<HFONT>(GetStockObject(ANSI_FIXED_FONT));
    cache.fonts.emplace(s.dpi, font);
    return font;
}

[[nodiscard]] std::size_t code_font_count() {
    auto& cache = code_fonts();
    const std::lock_guard lock(cache.mutex);
    return cache.fonts.size();
}

// M7: frees them; the tray does when it stops, the probe after drawing.
void release_code_fonts() {
    auto& cache = code_fonts();
    const std::lock_guard lock(cache.mutex);
    for (const auto& [dpi, font] : cache.fonts) DeleteObject(font);
    cache.fonts.clear();
}

// ---- drawing ------------------------------------------------------------------

void fill(const HDC dc, const RECT& rect, const COLORREF color) {
    SetDCBrushColor(dc, color);
    FillRect(dc, &rect, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
}

void rounded(const HDC dc, const RECT r, const int radius, const COLORREF fill_color, const COLORREF line) {
    SetDCBrushColor(dc, fill_color);
    SetDCPenColor(dc, line);
    const auto old_brush = SelectObject(dc, GetStockObject(DC_BRUSH));
    const auto old_pen = SelectObject(dc, GetStockObject(DC_PEN));
    RoundRect(dc, r.left, r.top, r.right, r.bottom, radius * 2, radius * 2);
    SelectObject(dc, old_pen);
    SelectObject(dc, old_brush);
}

// The kit's ring (ui_kit.cpp), for the checkbox row the kit does not draw:
// 2 DIP outside the control, 2 DIP wide, accent where it reaches 3:1.
[[nodiscard]] COLORREF ring_color(const Theme& theme) {
    return ui::contrast_ratio(theme.accent, theme.background) >= 3.0 ? theme.accent : theme.text;
}

void focus_ring(const HDC dc, RECT r, const Theme& theme, const Scale s) {
    const int outset = s.px(2), width = std::max(1, s.px(2));
    InflateRect(&r, outset, outset);
    const auto pen = CreatePen(PS_SOLID, width, ring_color(theme));
    const auto old_pen = SelectObject(dc, pen);
    const auto old_brush = SelectObject(dc, GetStockObject(NULL_BRUSH));
    const int diameter = (s.px(ui::corner_radius_dip) + outset) * 2;
    RoundRect(dc, r.left, r.top, r.right, r.bottom, diameter, diameter);
    SelectObject(dc, old_brush);
    SelectObject(dc, old_pen);
    DeleteObject(pen);
}

void draw_checkbox(const HDC dc, const RECT box, const bool checked, const Theme& theme, const Scale s) {
    rounded(dc, box, s.px(4), checked ? theme.accent : theme.background, checked ? theme.accent : theme.muted);
    if (!checked) return;
    const auto pen = CreatePen(PS_SOLID, std::max(1, s.px(2)), theme.accent_text);
    const auto old = SelectObject(dc, pen);
    const LONG w = box.right - box.left, h = box.bottom - box.top;
    const POINT tick[3]{{box.left + w * 22 / 100, box.top + h * 52 / 100},
                        {box.left + w * 42 / 100, box.top + h * 72 / 100},
                        {box.left + w * 78 / 100, box.top + h * 30 / 100}};
    Polyline(dc, tick, 3);
    SelectObject(dc, old);
    DeleteObject(pen);
}

// Background and a 1 px border in the theme (the window has no WS_BORDER).
void draw_frame(const HDC dc, const RECT client, const Theme& theme) {
    fill(dc, client, theme.background);
    SetDCBrushColor(dc, theme.border);
    FrameRect(dc, &client, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
}

// What a prompt shows; the window's state, or the probe's.
struct PromptView {
    std::wstring_view name;
    bool pairing{};
    bool wants_input{};
    std::array<std::wstring, 2> code;  // pairing only
    long long seconds{};
    bool always{};
    Hit pressed{Hit::none};
    Hit focus{Hit::decline};
    bool keyboard{};  // the window holds the keyboard: the focus ring shows
};

[[nodiscard]] Str title_key(const bool pairing) { return pairing ? Str::pairing_request_title : Str::consent_title; }
[[nodiscard]] Str decline_key(const bool pairing) { return pairing ? Str::pairing_cancel : Str::consent_deny; }
[[nodiscard]] Str accept_key(const bool pairing) { return pairing ? Str::pairing_match : Str::consent_accept; }

void paint_prompt(const HDC dc, const RECT client, const PromptView& v, const Scale s, const Theme& theme,
                  const Language language) {
    draw_frame(dc, client, theme);
    const auto l = layout_prompt(client, s, v.pairing);
    const auto [before, after] = around_slot(title_key(v.pairing), language);
    const auto runs = layout_runs(dc, l.title, before, v.name, after, title_face(s), title_face(s));
    draw_runs(dc, runs, before, after, title_face(s), title_face(s), theme.text);
    if (v.pairing) {
        draw_wrapped(dc, l.detail, ui::text(Str::pairing_compare, language), small_face(s), theme.muted);
        for (std::size_t i = 0; i < v.code.size(); ++i) ui::draw_text(dc, l.code[i], v.code[i], code_face(s), theme.text);
    } else {
        ui::draw_text(dc, l.detail, ui::text(v.wants_input ? Str::consent_mode_input : Str::consent_mode_view, language),
                      small_face(s), theme.muted);
        draw_checkbox(dc, l.always_box, v.always, theme, s);
        const auto label = ui::text(Str::consent_always, language);
        ui::draw_text(dc, l.always_label, label, label_face(s), theme.text);
        if (v.keyboard && v.focus == Hit::always_accept) {
            const auto end = std::min(l.always_label.left + text_width(dc, label_face(s), label) + s.px(4),
                                      l.always_row.right);
            focus_ring(dc, {l.always_box.left, l.always_row.top, end, l.always_row.bottom}, theme, s);
        }
    }
    ui::draw_text(dc, l.countdown, fill_slot(Str::consent_countdown, language, std::to_wstring(v.seconds)),
                  small_face(s), theme.muted);
    const auto state = [&](const Hit control) {
        return ui::ButtonState{.hot = false,
                               .pressed = v.pressed == control,
                               .disabled = false,
                               .focused = v.keyboard && v.focus == control};
    };
    ui::draw_button(dc, l.decline, ui::text(decline_key(v.pairing), language), ui::ButtonKind::secondary,
                    state(Hit::decline), theme, s);
    ui::draw_button(dc, l.accept, ui::text(accept_key(v.pairing), language), ui::ButtonKind::primary,
                    state(Hit::accept), theme, s);
}

struct BarView {
    std::wstring_view name;
    long long seconds{};
    bool pressed{};
    bool keyboard{};
    bool hide_pressed{};
};

void paint_bar(const HDC dc, const RECT client, const BarView& v, const Scale s, const Theme& theme,
               const Language language) {
    draw_frame(dc, client, theme);
    const auto l = layout_bar(client, s);
    // The controlled state, as the tray icon shows it; never colour alone:
    // the label beside it says who controls this computer.
    ui::draw_status_dot(dc, l.dot, theme.error);
    const auto [before, after] = around_slot(Str::controlled_bar, language);
    const auto runs = layout_runs(dc, l.label, before, v.name, after, label_face(s), name_face(s));
    draw_runs(dc, runs, before, after, label_face(s), name_face(s), theme.text);
    ui::draw_text(dc, l.elapsed, clock_text(v.seconds), label_face(s), theme.muted);
    ui::draw_button(dc, l.hide, ui::text(Str::controlled_hide, language), ui::ButtonKind::secondary,
                    {.hot = false, .pressed = v.hide_pressed, .disabled = false, .focused = false}, theme, s);
    ui::draw_button(dc, l.disconnect, ui::text(Str::controlled_disconnect, language), ui::ButtonKind::danger,
                    {.hot = false, .pressed = v.pressed, .disabled = false, .focused = v.keyboard}, theme, s);
}

// ---- accessible names ---------------------------------------------------------

// One STATIC label per thing the window draws, in reading (visual) order:
// its window text is the accessible name, its rectangle where it is drawn,
// and its MSAA role and state (set through IAccPropServices, fix round 1
// I1) say what it stands for: static text, the checkbox or a push button.
// The labels themselves never take the focus; FOCUSED marks the control
// the window's own keyboard focus is on.
struct Label {
    std::wstring text;
    RECT rect{};
    LONG role{ROLE_SYSTEM_STATICTEXT};
    LONG state{STATE_SYSTEM_READONLY};
};

// A control's state: focusable, focused while the window holds the keyboard
// and its focus is on it, checked for a ticked checkbox.
[[nodiscard]] LONG control_state(const bool focused, const bool checked = false) {
    return STATE_SYSTEM_FOCUSABLE | (focused ? STATE_SYSTEM_FOCUSED : 0) | (checked ? STATE_SYSTEM_CHECKED : 0);
}

std::vector<Label> prompt_labels(const PromptView& v, const PromptLayout& l, const Language language) {
    const auto focused = [&](const Hit control) { return v.keyboard && v.focus == control; };
    std::vector<Label> labels{{fill_slot(title_key(v.pairing), language, v.name), l.title}};
    if (v.pairing) {
        labels.push_back({std::wstring(ui::text(Str::pairing_compare, language)), l.detail});
        labels.push_back({v.code[0], l.code[0]});
        labels.push_back({v.code[1], l.code[1]});
    } else {
        labels.push_back(
            {std::wstring(ui::text(v.wants_input ? Str::consent_mode_input : Str::consent_mode_view, language)),
             l.detail});
        // "以後這台一律接受，關閉": the checkbox and its state.
        labels.push_back({std::wstring(ui::text(Str::consent_always, language)) +
                              std::wstring(ui::text(Str::status_separator, language)) +
                              std::wstring(ui::text(v.always ? Str::toggle_on : Str::toggle_off, language)),
                          l.always_row, ROLE_SYSTEM_CHECKBUTTON,
                          control_state(focused(Hit::always_accept), v.always)});
    }
    labels.push_back({fill_slot(Str::consent_countdown, language, std::to_wstring(v.seconds)), l.countdown});
    labels.push_back({std::wstring(ui::text(decline_key(v.pairing), language)), l.decline, ROLE_SYSTEM_PUSHBUTTON,
                      control_state(focused(Hit::decline))});
    labels.push_back({std::wstring(ui::text(accept_key(v.pairing), language)), l.accept, ROLE_SYSTEM_PUSHBUTTON,
                      control_state(focused(Hit::accept))});
    return labels;
}

std::vector<Label> bar_labels(const BarView& v, const BarLayout& l, const Language language) {
    return {{fill_slot(Str::controlled_bar, language, v.name), {l.dot.left, l.label.top, l.label.right, l.label.bottom}},
            {fill_slot(Str::controlled_elapsed, language, clock_text(v.seconds)), l.elapsed},
            // The mouse's; Esc hides the bar from the keyboard.
            {std::wstring(ui::text(Str::controlled_hide, language)), l.hide, ROLE_SYSTEM_PUSHBUTTON, 0},
            {std::wstring(ui::text(Str::controlled_disconnect, language)), l.disconnect, ROLE_SYSTEM_PUSHBUTTON,
             control_state(v.keyboard)}};
}

// MSAA annotation ids (oleacc.h), spelled out here so no GUID library is
// needed: CLSID_AccPropServices, IID_IAccPropServices, PROPID_ACC_ROLE,
// PROPID_ACC_STATE.
constexpr GUID acc_prop_services_class{0xb5f8350b, 0x0548, 0x48b1, {0xa6, 0xee, 0x88, 0xbd, 0x00, 0xb4, 0xa5, 0xe7}};
constexpr GUID acc_prop_services_interface{
    0x6e26e776, 0x04f0, 0x495d, {0x80, 0xe4, 0x33, 0x30, 0x35, 0x2e, 0x31, 0x69}};
constexpr GUID acc_role{0xcb905ff2, 0x7bd1, 0x4c05, {0xb3, 0xc8, 0xe6, 0xc2, 0x41, 0x36, 0x4d, 0x70}};
constexpr GUID acc_state{0xa8d4d5b0, 0x0a21, 0x42d0, {0xa5, 0xc0, 0x51, 0x4e, 0x98, 0x4f, 0x45, 0x7b}};

// A label window and the role and state last given to MSAA for it.
struct LabelControl {
    HWND window{};
    LONG role{-1};
    LONG state{-1};
};

void annotate(IAccPropServices* accessibility, const HWND window, const MSAAPROPID& property, const LONG value) {
    VARIANT variant{};
    variant.vt = VT_I4;
    variant.lVal = value;
    static_cast<void>(accessibility->SetHwndProp(window, static_cast<DWORD>(OBJID_CLIENT), CHILDID_SELF, property,
                                                 variant));
}

// Creates the labels on first use, then keeps their text, place, role and
// state current. `accessibility` may be null (no COM): names only.
void sync_labels(const HWND window, std::vector<LabelControl>& controls, const std::vector<Label>& labels,
                 IAccPropServices* accessibility) {
    if (controls.empty()) {
        for (const auto& label : labels) {
            const auto& r = label.rect;
            controls.push_back({CreateWindowExW(0, L"STATIC", label.text.c_str(), WS_CHILD | WS_VISIBLE | SS_OWNERDRAW,
                                                r.left, r.top, r.right - r.left, r.bottom - r.top, window, nullptr,
                                                GetModuleHandleW(nullptr), nullptr)});
        }
    }
    for (std::size_t i = 0; i < controls.size() && i < labels.size(); ++i) {
        auto& control = controls[i];
        if (!control.window) continue;
        wchar_t current[512]{};
        GetWindowTextW(control.window, current, static_cast<int>(std::size(current)));
        if (labels[i].text != current) SetWindowTextW(control.window, labels[i].text.c_str());
        RECT bounds{};
        GetWindowRect(control.window, &bounds);
        MapWindowPoints(nullptr, window, reinterpret_cast<POINT*>(&bounds), 2);
        const auto& r = labels[i].rect;
        if (!EqualRect(&bounds, &r))
            SetWindowPos(control.window, nullptr, r.left, r.top, r.right - r.left, r.bottom - r.top,
                         SWP_NOZORDER | SWP_NOACTIVATE);
        if (!accessibility) continue;
        if (control.role != labels[i].role) {
            annotate(accessibility, control.window, acc_role, labels[i].role);
            control.role = labels[i].role;
        }
        if (control.state != labels[i].state) {
            annotate(accessibility, control.window, acc_state, labels[i].state);
            control.state = labels[i].state;
        }
    }
}

// Before the labels go: their MSAA annotations go with them.
void clear_labels(std::vector<LabelControl>& controls, IAccPropServices* accessibility) {
    if (accessibility) {
        const MSAAPROPID properties[]{acc_role, acc_state};
        for (const auto& control : controls)
            if (control.window && control.role != -1)
                static_cast<void>(accessibility->ClearHwndProps(control.window, static_cast<DWORD>(OBJID_CLIENT),
                                                                CHILDID_SELF, properties,
                                                                static_cast<int>(std::size(properties))));
    }
    controls.clear();
}

// Rounded corners and a theme border where DWM offers them (Windows 11:
// attributes 33, DWMWA_WINDOW_CORNER_PREFERENCE, and 34, DWMWA_BORDER_COLOR),
// loaded at run time from System32.
void apply_frame(const HWND window, const Theme& theme) {
    const auto dwm = LoadLibraryExW(L"dwmapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!dwm) return;
    using SetAttribute = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
    const auto set =
        reinterpret_cast<SetAttribute>(reinterpret_cast<void*>(GetProcAddress(dwm, "DwmSetWindowAttribute")));
    if (set) {
        const DWORD round = 2;  // DWMWCP_ROUND
        const COLORREF border = theme.border;
        static_cast<void>(set(window, 33, &round, sizeof(round)));
        static_cast<void>(set(window, 34, &border, sizeof(border)));
    }
    FreeLibrary(dwm);
}

// Paints the whole client into memory, then copies `part` (client
// coordinates) to `at` in `target`: WM_PAINT copies it all, a label's
// WM_DRAWITEM its own rectangle.
template <typename Paint>
void render(const HWND window, const HDC target, const RECT part, const POINT at, Paint&& paint) {
    RECT client{};
    GetClientRect(window, &client);
    const auto memory = CreateCompatibleDC(target);
    const auto bitmap = CreateCompatibleBitmap(target, std::max(1L, client.right), std::max(1L, client.bottom));
    const auto old = SelectObject(memory, bitmap);
    paint(memory, client);
    BitBlt(target, at.x, at.y, part.right - part.left, part.bottom - part.top, memory, part.left, part.top, SRCCOPY);
    SelectObject(memory, old);
    DeleteObject(bitmap);
    DeleteDC(memory);
}

template <typename Paint>
void draw_label(const HWND window, const DRAWITEMSTRUCT& item, Paint&& paint) {
    POINT origin{};
    MapWindowPoints(item.hwndItem, window, &origin, 1);
    RECT part = item.rcItem;
    OffsetRect(&part, origin.x, origin.y);
    render(window, item.hDC, part, {item.rcItem.left, item.rcItem.top}, std::forward<Paint>(paint));
}

void repaint(const HWND window) { RedrawWindow(window, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN); }

// Given the keyboard only after a deliberate click on the window (never on
// show): the click is the user's last input, so the foreground may move.
void take_keyboard(const HWND window) {
    SetForegroundWindow(window);
    SetFocus(window);
}

// The prompt's focus order is its visual order.
[[nodiscard]] Hit next_focus(const Hit focus, const bool pairing, const int step) {
    static constexpr std::array desktop_order{Hit::always_accept, Hit::decline, Hit::accept};
    static constexpr std::array pairing_order{Hit::decline, Hit::accept};
    const std::span<const Hit> order = pairing ? std::span<const Hit>(pairing_order) : std::span<const Hit>(desktop_order);
    const auto found = std::ranges::find(order, focus);
    const auto size = static_cast<std::ptrdiff_t>(order.size());
    const auto index = found == order.end() ? std::ptrdiff_t{0} : found - order.begin();
    return order[static_cast<std::size_t>(((index + step) % size + size) % size)];
}

// The control a Space press holds down: the focused one, except a pairing's
// 相符，配對, which no key approves, so Space shows no press on it (M2).
[[nodiscard]] Hit space_target(const Hit focus, const bool pairing) {
    return pairing && focus == Hit::accept ? Hit::none : focus;
}

// ---- process ------------------------------------------------------------------

[[nodiscard]] std::wstring own_executable() {
    std::wstring path(32768, L'\0');
    const auto size = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (size == 0 || size >= path.size()) return {};
    path.resize(size);
    return path;
}

// An installed app runs as <install>\runtime\rwn-viewer.exe, where
// <install> is a directory named LanPilot holding LanPilot.exe; sign-in then
// goes through that stable launcher (its startup check runs first). Outside
// an installation (a development build) it is this executable itself. Any
// link or junction on the way disqualifies the launcher.
[[nodiscard]] std::wstring startup_executable() {
    auto executable = own_executable();
    if (executable.empty()) return {};
    namespace fs = std::filesystem;
    const fs::path self(executable);
    const auto runtime = self.parent_path();
    const auto install = runtime.parent_path();
    if (_wcsicmp(runtime.filename().c_str(), L"runtime") != 0 || _wcsicmp(install.filename().c_str(), L"LanPilot") != 0)
        return executable;
    const auto launcher = install / L"LanPilot.exe";
    for (auto path = launcher; !path.empty(); path = path.parent_path()) {
        const auto attributes = GetFileAttributesW(path.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            (path == launcher && (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0))
            return executable;
        if (path.parent_path() == path) break;
    }
    return launcher.wstring();
}

// R7.7: HKCU only, value host_tray_startup_command: "<install>\LanPilot.exe"
// when installed (Global Constraint "Startup"), else this executable, with
// --tray and a non-default data root (fix M6, as the installer writes it).
// Failure only means no start at sign-in, so it is not fatal.
void register_startup(const std::filesystem::path& data_root) {
    const auto value = host_tray_startup_command(startup_executable(), data_root);
    if (value.empty()) return;
    HKEY key{};
    if (RegCreateKeyExW(HKEY_CURRENT_USER, run_key_path, 0, nullptr, REG_OPTION_NON_VOLATILE,
                        KEY_QUERY_VALUE | KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS)
        return;
    std::wstring existing(1024, L'\0');
    DWORD type{};
    auto bytes = static_cast<DWORD>(existing.size() * sizeof(wchar_t));
    const bool same = RegQueryValueExW(key, run_value_name, nullptr, &type,
                                       reinterpret_cast<BYTE*>(existing.data()), &bytes) == ERROR_SUCCESS &&
                      type == REG_SZ && bytes == (value.size() + 1U) * sizeof(wchar_t) &&
                      std::wstring_view(existing.data(), value.size()) == value;
    if (!same)
        static_cast<void>(RegSetValueExW(key, run_value_name, 0, REG_SZ, reinterpret_cast<const BYTE*>(value.c_str()),
                                         static_cast<DWORD>((value.size() + 1U) * sizeof(wchar_t))));
    RegCloseKey(key);
}

std::wstring_view trimmed_root(std::wstring_view root) {
    while (root.size() > 3 && (root.back() == L'\\' || root.back() == L'/')) root.remove_suffix(1);
    return root;
}

// No UI for SYSTEM, service accounts or session 0.
[[nodiscard]] bool interactive_user() {
    try {
        const auto me = win::OwnedSid::current_user();
        for (const auto type : {WinLocalSystemSid, WinLocalServiceSid, WinNetworkServiceSid})
            if (IsWellKnownSid(me.get(), type)) return false;
        DWORD session{};
        return ProcessIdToSessionId(GetCurrentProcessId(), &session) && session != 0;
    } catch (const std::exception&) {
        return false;
    }
}

[[nodiscard]] POINT lparam_point(const LPARAM lparam) {
    return {static_cast<short>(LOWORD(lparam)), static_cast<short>(HIWORD(lparam))};
}

class Tray {
public:
    explicit Tray(TrayOptions options) : options_(std::move(options)) {}
    Tray(const Tray&) = delete;
    Tray& operator=(const Tray&) = delete;

    ~Tray() { stop(); }

    // Standalone (the fixture): its own message loop until WM_QUIT.
    int run() {
        if (!start()) return 1;
        MSG message{};
        while (GetMessageW(&message, nullptr, 0, 0) > 0) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        stop();
        return static_cast<int>(message.wParam);
    }

    // Creates the message window and starts the pipe worker; the windows are
    // then served by whatever message loop runs on this thread.
    bool start() {
        const auto instance = GetModuleHandleW(nullptr);
        if (!register_class(instance, message_class, &Tray::message_procedure) ||
            !register_class(instance, host_tray_prompt_class, &Tray::prompt_procedure) ||
            !register_class(instance, host_tray_bar_class, &Tray::bar_procedure))
            return false;
        messages_ = CreateWindowExW(0, message_class, std::wstring(ui::text(Str::app_title)).c_str(), 0, 0, 0, 0, 0,
                                    HWND_MESSAGE, nullptr, instance, this);
        if (!messages_) return false;
        stop_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!stop_) {
            DestroyWindow(messages_);
            messages_ = nullptr;
            return false;
        }
        try {
            worker_ = std::thread([this] { work(); });
        } catch (const std::system_error&) {
            CloseHandle(stop_);
            stop_ = nullptr;
            DestroyWindow(messages_);
            messages_ = nullptr;
            return false;
        }
        // MSAA roles and states for the labels (fix round 1, I1); without COM
        // the labels keep their names only.
        com_ = SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED));
        if (FAILED(CoCreateInstance(acc_prop_services_class, nullptr, CLSCTX_INPROC_SERVER, acc_prop_services_interface,
                                    reinterpret_cast<void**>(&accessibility_))))
            accessibility_ = nullptr;
        return true;
    }

    // On the thread that called start(). Idempotent.
    void stop() {
        if (!messages_) return;
        // The app is going away: its tray icon no longer listens.
        options_.on_session = nullptr;
        SetEvent(stop_);
        if (worker_.joinable()) worker_.join();
        // The worker has stopped, so nothing more is posted. Free the frames
        // it posted that were never dispatched, before destroying the window
        // discards them from the queue.
        MSG message{};
        while (PeekMessageW(&message, messages_, frame_message, frame_message, PM_REMOVE))
            delete reinterpret_cast<Posted*>(message.lParam);
        if (prompt_) DestroyWindow(prompt_->window);
        if (bar_) DestroyWindow(bar_->window);
        DestroyWindow(messages_);
        messages_ = nullptr;
        CloseHandle(stop_);
        stop_ = nullptr;
        // After the windows (their labels cleared their annotations).
        if (accessibility_) accessibility_->Release();
        accessibility_ = nullptr;
        if (com_) CoUninitialize();
        com_ = false;
        release_code_fonts();  // M7
    }

    // Task 7: a prompt waits for an answer.
    [[nodiscard]] bool prompt_open() const { return prompt_ && !prompt_->answered && prompt_->window; }

    // Task 7: the keyboard route to an open prompt (the app's tray menu item
    // 回應連線要求). The prompt never takes the keyboard by itself (R5.1); this
    // is the user's explicit choice, like a click on it, and the keyboard
    // arrives on 拒絕 / 取消 (WM_SETFOCUS), never on 接受 / 相符，配對. A
    // prompt that already holds the keyboard moves its focus back there too.
    // True when the prompt now holds the keyboard.
    bool respond_to_prompt() {
        if (!prompt_open()) return false;
        const auto window = prompt_->window;
        if (GetFocus() == window) {
            prompt_->focus = Hit::decline;
            move_focus(0);
        } else {
            take_keyboard(window);
        }
        return GetFocus() == window;
    }

    // Final fix wave I2: 結束 LanPilot (or an update's quit request) during a
    // session first ends it exactly as the bar's 中斷 does (the helper's
    // disconnect_active: final, with its 10 s cooldown). True when the
    // disconnect was sent; session_ending() then stays true until the
    // helper's end notice (SessionNotice started=false) for that session
    // arrives or the pipe drops.
    bool end_session() { return disconnect(); }
    [[nodiscard]] bool session_ending() const { return ending_.has_value(); }

    // 隱藏: the bar out of the way for the rest of this connection. The tray
    // icon stays in its controlled state, its menu brings the bar back, and
    // the next connection shows its bar again.
    [[nodiscard]] bool bar_hidden() const { return bar_ && bar_->hidden; }
    bool show_hidden_bar() {
        if (!bar_hidden()) return false;
        bar_->hidden = false;
        RECT bounds{};
        GetWindowRect(bar_->window, &bounds);
        place_bar(bar_->window, bounds.left, bounds.top);  // the displays may have changed
        ShowWindow(bar_->window, SW_SHOWNOACTIVATE);
        return true;
    }

private:
    struct Posted {
        std::uint64_t generation{};
        host::ConsentMessage message;
    };
    struct Prompt {
        HWND window{};
        host::ConsentRequest request;
        std::wstring name;
        std::array<std::wstring, 2> code;  // pairing: the comparison, 8 groups per line
        std::uint64_t generation{};
        Clock::time_point deadline{};
        std::optional<DWORD> armed_tick;  // GetTickCount() from which presses count; none until it is drawn
        bool always_accept{};
        bool answered{};
        Hit pressed{Hit::none};      // by the mouse
        Hit key_pressed{Hit::none};  // by Space, on the focused control
        Hit focus{Hit::decline};     // never starts on accept
        long long shown_seconds{-1};  // the countdown second on screen
        bool keyboard{};             // the window holds the keyboard
        Theme theme;
        std::vector<LabelControl> labels;
    };
    struct Bar {
        HWND window{};
        std::wstring name;
        std::uint64_t generation{};
        Clock::time_point started{};
        Hit pressed{Hit::none};
        bool key_pressed{};
        bool keyboard{};
        bool dragging{};
        bool hidden{};
        POINT drag_from{};    // screen point of the press
        POINT window_from{};  // window origin at the press
        Theme theme;
        std::vector<LabelControl> labels;
    };

    static bool register_class(const HINSTANCE instance, const wchar_t* name, WNDPROC procedure) {
        WNDCLASSEXW type{};
        type.cbSize = sizeof(type);
        type.lpfnWndProc = procedure;
        type.hInstance = instance;
        type.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
        type.lpszClassName = name;
        return RegisterClassExW(&type) != 0 || GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
    }

    static Tray* self(const HWND window, const UINT message, const LPARAM lparam) {
        if (message == WM_NCCREATE) {
            auto* tray = static_cast<Tray*>(reinterpret_cast<CREATESTRUCTW*>(lparam)->lpCreateParams);
            SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(tray));
            return tray;
        }
        return reinterpret_cast<Tray*>(GetWindowLongPtrW(window, GWLP_USERDATA));
    }

    // ---- worker thread: the pipe ------------------------------------------

    [[nodiscard]] bool stopping(const std::chrono::milliseconds wait) const {
        return WaitForSingleObject(stop_, static_cast<DWORD>(wait.count())) == WAIT_OBJECT_0;
    }

    void work() {
        while (!stopping(0ms)) {
            std::shared_ptr<win::SecurePipe> pipe;
            try {
                pipe = win::connect_secure_pipe(options_.pipe_name, connect_slice);
            } catch (const std::exception&) {
                pipe.reset();  // e.g. access denied: not a pipe for this user
            }
            if (!pipe) {
                if (stopping(retry_delay)) return;
                continue;
            }
            // R7.3: nothing is read from a server that is not the helper.
            if (!win::pipe_server_matches(*pipe, options_.server)) {
                pipe.reset();
                if (stopping(rejected_server_delay)) return;
                continue;
            }
            std::uint64_t generation{};
            {
                const std::lock_guard lock(mutex_);
                generation = ++generation_;
                pipe_ = pipe;
            }
            try {
                while (!stopping(0ms)) {
                    const auto frame = pipe->read(read_slice);
                    if (!frame) continue;
                    auto message = host::decode_consent_message(*frame);
                    // Only the tray sends replies.
                    if (std::holds_alternative<host::ConsentReply>(message))
                        throw std::invalid_argument("consent reply from the pipe server");
                    auto* posted = new Posted{generation, std::move(message)};
                    if (!PostMessageW(messages_, frame_message, 0, reinterpret_cast<LPARAM>(posted))) {
                        delete posted;
                        throw std::runtime_error("tray message queue unavailable");
                    }
                }
            } catch (const std::exception&) {
                // Disconnect, oversize or malformed frame: drop this
                // connection; open prompts close unanswered.
            }
            {
                const std::lock_guard lock(mutex_);
                if (generation_ == generation) pipe_.reset();
            }
            PostMessageW(messages_, disconnected_message, static_cast<WPARAM>(generation), 0);
            pipe.reset();
            if (stopping(retry_delay)) return;
        }
    }

    // UI thread. False when the connection that asked is gone.
    bool send(const host::ConsentReply& reply, const std::uint64_t generation) {
        std::shared_ptr<win::SecurePipe> pipe;
        {
            const std::lock_guard lock(mutex_);
            if (generation != generation_ || !pipe_) return false;
            pipe = pipe_;
        }
        try {
            pipe->write(host::encode_consent_message(reply), reply_timeout);
            return true;
        } catch (const std::exception&) {
            return false;  // the worker sees the failed pipe and drops it
        }
    }

    // ---- UI thread ---------------------------------------------------------

    // The app's tray icon follows the bar: shown = a session runs.
    void notify_session(const bool controlled, const std::wstring_view name) const {
        if (options_.on_session) options_.on_session(controlled, name);
    }

    static LRESULT CALLBACK message_procedure(const HWND window, const UINT message, const WPARAM wparam,
                                              const LPARAM lparam) {
        auto* tray = self(window, message, lparam);
        if (tray && message == frame_message) {
            const std::unique_ptr<Posted> posted(reinterpret_cast<Posted*>(lparam));
            tray->on_message(posted->generation, std::move(posted->message));
            return 0;
        }
        if (tray && message == disconnected_message) {
            tray->on_disconnected(static_cast<std::uint64_t>(wparam));
            return 0;
        }
#if defined(LANPILOT_TEST_FIXTURES)
        // The probe stands in for the app's tray menu item (Task 7).
        static const UINT respond_message = RegisterWindowMessageW(host_tray_fixture_respond_message);
        if (tray && respond_message != 0 && message == respond_message) return tray->respond_to_prompt() ? 1 : 0;
        static const UINT end_message = RegisterWindowMessageW(host_tray_fixture_end_session_message);
        static const UINT ending_message = RegisterWindowMessageW(host_tray_fixture_session_ending_message);
        if (tray && end_message != 0 && message == end_message) return tray->end_session() ? 1 : 0;
        if (tray && ending_message != 0 && message == ending_message) return tray->session_ending() ? 1 : 0;
        static const UINT bar_message = RegisterWindowMessageW(host_tray_fixture_show_bar_message);
        if (tray && bar_message != 0 && message == bar_message) return tray->show_hidden_bar() ? 1 : 0;
        static const UINT slow_message = RegisterWindowMessageW(host_tray_fixture_slow_prompt_message);
        static const UINT armed_message = RegisterWindowMessageW(host_tray_fixture_armed_message);
        if (tray && slow_message != 0 && message == slow_message) {
            tray->slow_drawing_ms_ = static_cast<DWORD>(wparam);
            return 1;
        }
        if (tray && armed_message != 0 && message == armed_message)
            return tray->prompt_ && tray->armed(GetTickCount()) ? 1 : 0;
#endif
        return DefWindowProcW(window, message, wparam, lparam);
    }

    void on_message(const std::uint64_t generation, host::ConsentMessage message) {
        if (auto* request = std::get_if<host::ConsentRequest>(&message)) {
            show_prompt(std::move(*request), generation);
        } else if (const auto* notice = std::get_if<host::SessionNotice>(&message)) {
            // A session started: another device's prompt still open answers
            // nothing any more (the helper cancelled it), so it closes
            // without an answer.
            if (notice->started && prompt_ && prompt_->generation == generation && !prompt_->request.pairing) {
                prompt_->answered = true;
                DestroyWindow(prompt_->window);
            }
            if (!notice->started && ending_ == generation) ending_.reset();
            if (notice->started)
                show_bar(notice->device_name, generation);
            else if (bar_ && bar_->generation == generation)
                DestroyWindow(bar_->window);
        }
    }

    void on_disconnected(const std::uint64_t generation) {
        if (ending_ == generation) ending_.reset();  // I2: no end notice will come
        // The helper is gone: it counts an unanswered prompt as a reject.
        if (prompt_ && prompt_->generation == generation) {
            prompt_->answered = true;
            DestroyWindow(prompt_->window);
        }
        if (bar_ && bar_->generation == generation) DestroyWindow(bar_->window);
    }

    static RECT work_area_at_cursor() {
        POINT cursor{};
        GetCursorPos(&cursor);
        MONITORINFO info{};
        info.cbSize = sizeof(info);
        GetMonitorInfoW(MonitorFromPoint(cursor, MONITOR_DEFAULTTOPRIMARY), &info);
        return info.rcWork;
    }

    // Creates a hidden tool window on the monitor of `work` (so it takes
    // that monitor's DPI); the caller sizes and shows it. No WS_BORDER: the
    // window draws its theme border, and DWM rounds its corners.
    HWND create_overlay(const wchar_t* class_name, const std::wstring& title, const RECT& work) {
        return CreateWindowExW(WS_EX_TOPMOST | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW, class_name, title.c_str(),
                               WS_POPUP | WS_CLIPCHILDREN, work.left, work.top, 1, 1, nullptr, nullptr,
                               GetModuleHandleW(nullptr), this);
    }

    // Shown without activation. Not ShowWindow(SW_SHOWNOACTIVATE): the
    // first ShowWindow call of a process takes STARTUPINFO.wShowWindow
    // instead of its argument, so a tray started hidden would hide the
    // first prompt, and one started with SW_SHOWNORMAL would activate it.
    // SetWindowPos is never overridden.
    static void show_overlay(const HWND window, const int x, const int y, const int width, const int height) {
        SetWindowPos(window, HWND_TOPMOST, x, y, width, height, SWP_NOACTIVATE | SWP_SHOWWINDOW);
    }
    // The same place and size while still hidden.
    static void place_hidden(const HWND window, const int x, const int y, const int width, const int height) {
        SetWindowPos(window, HWND_TOPMOST, x, y, width, height, SWP_NOACTIVATE);
    }

    // ---- the prompt ----------------------------------------------------------

    [[nodiscard]] long long seconds_left() const {
        return std::max<Clock::rep>(0,
                                    std::chrono::ceil<std::chrono::seconds>(prompt_->deadline - Clock::now()).count());
    }

    [[nodiscard]] PromptView prompt_view() const {
        const auto& p = *prompt_;
        const auto pressed = p.pressed != Hit::none ? p.pressed : p.key_pressed;
        return {.name = p.name,
                .pairing = p.request.pairing,
                .wants_input = p.request.wants_input,
                .code = p.code,
                .seconds = seconds_left(),
                .always = p.always_accept,
                .pressed = pressed,
                .focus = p.focus,
                .keyboard = p.keyboard};
    }

    void sync_prompt() {
        auto& p = *prompt_;
        RECT client{};
        GetClientRect(p.window, &client);
        const auto view = prompt_view();
        sync_labels(p.window, p.labels,
                    prompt_labels(view, layout_prompt(client, Scale::for_window(p.window), view.pairing),
                                  ui::current_language()),
                    accessibility_);
    }

    void show_prompt(host::ConsentRequest request, const std::uint64_t generation) {
        // One prompt at a time: a second request is refused, never stacked.
        auto name = widen(request.device_name);
        auto code = request.pairing ? host_tray_comparison_lines(request.comparison) : std::array<std::wstring, 2>{};
        if (prompt_ || name.empty() || (request.pairing && code[0].empty())) {
            static_cast<void>(send({.id = request.id, .accept = false, .always_accept = false}, generation));
            return;
        }
        const auto work = work_area_at_cursor();
        const auto pairing = request.pairing;
        prompt_.emplace();
        prompt_->request = std::move(request);
        prompt_->name = std::move(name);
        prompt_->code = std::move(code);
        prompt_->generation = generation;
        prompt_->theme = Theme::current();
        const auto window = create_overlay(
            host_tray_prompt_class, fill_slot(title_key(pairing), ui::current_language(), prompt_->name), work);
        if (!window) {
            const auto id = prompt_->request.id;
            prompt_.reset();
            static_cast<void>(send({.id = id, .accept = false, .always_accept = false}, generation));
            return;
        }
        prompt_->window = window;
        const auto s = Scale::for_window(window);
        prompt_->deadline = Clock::now() + (pairing ? options_.pairing_countdown : options_.countdown);
        prompt_->shown_seconds = seconds_left();
        const auto width = s.px(prompt_width);
        const auto height = s.px(pairing ? pairing_prompt_height : prompt_height);
        const auto margin = s.px(screen_margin);
        apply_frame(window, prompt_->theme);
        SetTimer(window, countdown_timer, 200, nullptr);
        const int x = work.right - width - margin, y = work.bottom - height - margin;
        // Sized, and its labels made, before it shows: what appears is complete.
        place_hidden(window, x, y, width, height);
        sync_prompt();
        show_overlay(window, x, y, width, height);
        // Drawn here and now, and only then does the stray-click guard start:
        // it is about how long the user has seen the prompt, and a busy
        // computer can take longer than the guard to get this far.
        RedrawWindow(window, nullptr, nullptr, RDW_UPDATENOW | RDW_ALLCHILDREN);
        prompt_->armed_tick = GetTickCount() + prompt_arm_delay_ms;
    }

    void answer(const bool accept) {
        if (!prompt_ || prompt_->answered) return;
        prompt_->answered = true;
        const auto& request = prompt_->request;
        static_cast<void>(send({.id = request.id,
                                .accept = accept,
                                .always_accept = accept && !request.pairing && prompt_->always_accept},
                               prompt_->generation));
        DestroyWindow(prompt_->window);
    }

    // A press and release on the same control, by mouse or by Space.
    void activate_prompt(const Hit control) {
        auto& p = *prompt_;
        switch (control) {
        case Hit::always_accept:
            if (!p.request.pairing) {
                p.always_accept = !p.always_accept;
                sync_prompt();
            }
            break;
        case Hit::decline:
            answer(false);
            break;
        case Hit::accept:
            answer(true);
            break;
        default:
            break;
        }
    }

    // Moves the focus `step` controls in visual order (0: stays) and tells
    // assistive technology through the focused control's label.
    void move_focus(const int step) {
        auto& p = *prompt_;
        if (step != 0) p.focus = next_focus(p.focus, p.request.pairing, step);
        p.key_pressed = Hit::none;
        sync_prompt();  // MSAA: FOCUSED moves before the focus event
        repaint(p.window);
        // Labels end with decline and accept; a desktop request's checkbox is the third.
        const auto count = p.labels.size();
        const auto index = p.focus == Hit::accept    ? count - 1U
                           : p.focus == Hit::decline ? count - 2U
                                                     : std::size_t{2};
        if (count >= 3U && p.labels[index].window)
            NotifyWinEvent(EVENT_OBJECT_FOCUS, p.labels[index].window, OBJID_CLIENT, CHILDID_SELF);
    }

    [[nodiscard]] Hit prompt_hit(const POINT point) const {
        RECT client{};
        GetClientRect(prompt_->window, &client);
        const auto l = layout_prompt(client, Scale::for_window(prompt_->window), prompt_->request.pairing);
        if (inside(l.accept, point)) return Hit::accept;
        if (inside(l.decline, point)) return Hit::decline;
        if (!prompt_->request.pairing && inside(l.always_row, point)) return Hit::always_accept;
        return inside(client, point) ? Hit::body : Hit::none;
    }

    [[nodiscard]] bool armed(const DWORD at) const {
        return prompt_->armed_tick && static_cast<LONG>(at - *prompt_->armed_tick) >= 0;
    }

    static LRESULT CALLBACK prompt_procedure(const HWND window, const UINT message, const WPARAM wparam,
                                             const LPARAM lparam) {
        auto* tray = self(window, message, lparam);
        if (!tray || !tray->prompt_ || tray->prompt_->window != window) {
            return message == WM_MOUSEACTIVATE ? MA_NOACTIVATE : DefWindowProcW(window, message, wparam, lparam);
        }
        auto& prompt = *tray->prompt_;
        const auto paint = [tray, window](const HDC dc, const RECT client) {
            paint_prompt(dc, client, tray->prompt_view(), Scale::for_window(window), tray->prompt_->theme,
                         ui::current_language());
        };
        switch (message) {
        case WM_MOUSEACTIVATE:
            return MA_NOACTIVATE;
        case WM_PAINT: {
#if defined(LANPILOT_TEST_FIXTURES)
            if (const auto wait = std::exchange(tray->slow_drawing_ms_, DWORD{}); wait != 0) Sleep(wait);
#endif
            PAINTSTRUCT ps{};
            const auto dc = BeginPaint(window, &ps);
            RECT client{};
            GetClientRect(window, &client);
            render(window, dc, client, {0, 0}, paint);
            EndPaint(window, &ps);
#if defined(LANPILOT_TEST_FIXTURES)
            {
                // The probe reads how often the prompt repaints.
                const auto count = reinterpret_cast<std::uintptr_t>(GetPropW(window, host_tray_paint_count_property));
                SetPropW(window, host_tray_paint_count_property, reinterpret_cast<HANDLE>(count + 1U));
            }
#endif
            return 0;
        }
        case WM_DRAWITEM:
            draw_label(window, *reinterpret_cast<const DRAWITEMSTRUCT*>(lparam), paint);
            return TRUE;
        case WM_ERASEBKGND:
            return 1;
        case WM_LBUTTONDOWN: {
            // GetMessageTime is when the click happened, not when it was
            // processed, so a stray click is ignored even if the UI thread
            // was busy. The wrap-safe difference handles tick rollover.
            if (!tray->armed(static_cast<DWORD>(GetMessageTime()))) {
                prompt.pressed = Hit::none;
                return 0;
            }
            prompt.pressed = tray->prompt_hit(lparam_point(lparam));
            if (prompt.pressed != Hit::none) SetCapture(window);
            repaint(window);
            return 0;
        }
        case WM_LBUTTONUP: {
            const auto pressed = std::exchange(prompt.pressed, Hit::none);
            const auto hit = tray->prompt_hit(lparam_point(lparam));
            if (GetCapture() == window) ReleaseCapture();
            repaint(window);
            // Press and release on the same target.
            if (pressed == Hit::none || pressed != hit) return 0;
            if (hit != Hit::body) {
                tray->activate_prompt(hit);
            } else if (GetFocus() == window) {
                // A new deliberate click while it holds the keyboard: back to
                // the safe button, as when the keyboard first arrives (M3).
                prompt.focus = Hit::decline;
                tray->move_focus(0);
            } else {
                take_keyboard(window);  // WM_SETFOCUS puts the focus on 拒絕
            }
            return 0;
        }
        case WM_CAPTURECHANGED:
            if (reinterpret_cast<HWND>(lparam) != window) prompt.pressed = Hit::none;
            return 0;
        case WM_SETFOCUS:
            // M3: the keyboard always arrives on the safe button (拒絕 / 取消),
            // never on 接受 left focused from an earlier visit.
            prompt.keyboard = true;
            prompt.focus = Hit::decline;
            tray->move_focus(0);
            return 0;
        case WM_KILLFOCUS:
            prompt.keyboard = false;
            prompt.key_pressed = Hit::none;
            tray->sync_prompt();
            repaint(window);
            return 0;
        case WM_KEYDOWN:
            // Only a prompt the user clicked holds the keyboard; keys sent to
            // one that does not (typing elsewhere, posted keys) do nothing.
            if (GetFocus() != window || !tray->armed(static_cast<DWORD>(GetMessageTime()))) return 0;
            switch (wparam) {
            case VK_TAB:
                tray->move_focus(GetKeyState(VK_SHIFT) < 0 ? -1 : 1);
                return 0;
            case VK_RIGHT:
            case VK_DOWN:
                tray->move_focus(1);
                return 0;
            case VK_LEFT:
            case VK_UP:
                tray->move_focus(-1);
                return 0;
            case VK_SPACE:
                if ((lparam & (1L << 30)) == 0) prompt.key_pressed = space_target(prompt.focus, prompt.request.pairing);  // not a repeat
                break;
            case VK_ESCAPE:
                tray->answer(false);  // a refusal is always safe
                return 0;
            default:
                return 0;  // Enter included: it never answers
            }
            repaint(window);
            return 0;
        case WM_KEYUP:
            if (wparam == VK_SPACE) {
                const auto pressed = std::exchange(prompt.key_pressed, Hit::none);
                repaint(window);
                if (GetFocus() != window || pressed == Hit::none || pressed != prompt.focus) return 0;
                // Space accepts a desktop request only; a pairing is
                // approved only by a click on 相符，配對.
                if (pressed == Hit::accept && prompt.request.pairing) return 0;
                tray->activate_prompt(pressed);
            }
            return 0;
        case WM_TIMER:
            if (wparam == countdown_timer) {
                // R7.5: no answer before the deadline is a reject.
                if (Clock::now() >= prompt.deadline) {
                    tray->answer(false);
                } else if (const auto seconds = tray->seconds_left(); seconds != prompt.shown_seconds) {
                    // M5: only when the second shown changes, not every tick.
                    prompt.shown_seconds = seconds;
                    tray->sync_prompt();
                    repaint(window);
                }
            }
            return 0;
        case WM_SETTINGCHANGE:
            if (ui::is_theme_change(message, lparam)) {
                prompt.theme = Theme::current();
                apply_frame(window, prompt.theme);
                repaint(window);
            }
            return 0;
        case WM_SIZE:
            tray->sync_prompt();
            repaint(window);
            return 0;
        case WM_DPICHANGED: {
            const auto* suggested = reinterpret_cast<const RECT*>(lparam);
            SetWindowPos(window, nullptr, suggested->left, suggested->top, suggested->right - suggested->left,
                         suggested->bottom - suggested->top, SWP_NOACTIVATE | SWP_NOZORDER);
            return 0;
        }
        case WM_CHAR:
        case WM_SYSKEYDOWN:
        case WM_SYSCHAR:
        case WM_COMMAND:
            return 0;  // no keyboard accept, no IDOK
        case WM_CLOSE:
            tray->answer(false);
            return 0;
        case WM_DESTROY:
            KillTimer(window, countdown_timer);
            clear_labels(prompt.labels, tray->accessibility_);
            // Destroyed without an answer (not by the pipe dropping): reject.
            if (!prompt.answered) {
                prompt.answered = true;
                static_cast<void>(tray->send({.id = prompt.request.id, .accept = false, .always_accept = false},
                                             prompt.generation));
            }
            return 0;
        case WM_NCDESTROY:
#if defined(LANPILOT_TEST_FIXTURES)
            RemovePropW(window, host_tray_paint_count_property);
#endif
            tray->prompt_.reset();
            return DefWindowProcW(window, message, wparam, lparam);
        default:
            return DefWindowProcW(window, message, wparam, lparam);
        }
    }

    // ---- the bar -------------------------------------------------------------

    [[nodiscard]] BarView bar_view() const {
        const auto& b = *bar_;
        return {.name = b.name,
                .seconds = std::chrono::duration_cast<std::chrono::seconds>(Clock::now() - b.started).count(),
                .pressed = b.pressed == Hit::disconnect || b.key_pressed,
                .keyboard = b.keyboard,
                .hide_pressed = b.pressed == Hit::hide};
    }

    void hide_bar() {
        if (!bar_) return;
        bar_->hidden = true;
        ShowWindow(bar_->window, SW_HIDE);
    }

    void sync_bar() {
        auto& b = *bar_;
        RECT client{};
        GetClientRect(b.window, &client);
        sync_labels(b.window, b.labels,
                    bar_labels(bar_view(), layout_bar(client, Scale::for_window(b.window)), ui::current_language()),
                    accessibility_);
    }

    void show_bar(const std::string& device_name, const std::uint64_t generation) {
        auto name = widen(device_name);
        if (name.empty()) return;
        if (bar_) {
            bar_->name = std::move(name);
            bar_->generation = generation;
            bar_->started = Clock::now();
            SetWindowTextW(bar_->window, fill_slot(Str::controlled_bar, ui::current_language(), bar_->name).c_str());
            sync_bar();
            repaint(bar_->window);
            show_hidden_bar();
            notify_session(true, bar_->name);
            return;
        }
        const auto work = work_area_at_cursor();
        bar_.emplace();
        bar_->name = std::move(name);
        bar_->generation = generation;
        bar_->started = Clock::now();
        bar_->theme = Theme::current();
        const auto window =
            create_overlay(host_tray_bar_class, fill_slot(Str::controlled_bar, ui::current_language(), bar_->name), work);
        if (!window) {
            bar_.reset();
            return;
        }
        bar_->window = window;
        const auto s = Scale::for_window(window);
        const auto width = s.px(bar_width);
        const auto height = s.px(bar_height);
        apply_frame(window, bar_->theme);
        SetTimer(window, elapsed_timer, 1000, nullptr);
        const int x = work.left + (work.right - work.left - width) / 2, y = work.top + s.px(8);
        place_hidden(window, x, y, width, height);
        sync_bar();
        show_overlay(window, x, y, width, height);
        notify_session(true, bar_->name);
    }

    // 中斷: ConsentReply{id=0, accept=false} ends the session at once (the
    // helper's disconnect_active); the bar goes with it.
    bool disconnect() {
        if (!bar_) return false;
        const auto generation = bar_->generation;
        const bool sent = send({.id = 0, .accept = false, .always_accept = false}, generation);
        DestroyWindow(bar_->window);
        if (sent) ending_ = generation;  // I2: until the helper's end notice
        return sent;
    }

    [[nodiscard]] Hit bar_hit(const POINT point) const {
        RECT client{};
        GetClientRect(bar_->window, &client);
        const auto l = layout_bar(client, Scale::for_window(bar_->window));
        if (inside(l.disconnect, point)) return Hit::disconnect;
        if (inside(l.hide, point)) return Hit::hide;
        return inside(client, point) ? Hit::body : Hit::none;
    }

    // Moves the bar, kept whole inside the work area of the monitor it is
    // on (so it stays visible for the whole session).
    static void place_bar(const HWND window, int x, int y) {
        RECT bounds{};
        GetWindowRect(window, &bounds);
        const auto width = bounds.right - bounds.left, height = bounds.bottom - bounds.top;
        const RECT wanted{x, y, x + width, y + height};
        MONITORINFO info{};
        info.cbSize = sizeof(info);
        if (!GetMonitorInfoW(MonitorFromRect(&wanted, MONITOR_DEFAULTTONEAREST), &info)) return;
        const auto& work = info.rcWork;
        x = std::max<int>(work.left, std::min<int>(x, work.right - width));
        y = std::max<int>(work.top, std::min<int>(y, work.bottom - height));
        SetWindowPos(window, nullptr, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    }

    static LRESULT CALLBACK bar_procedure(const HWND window, const UINT message, const WPARAM wparam,
                                          const LPARAM lparam) {
        auto* tray = self(window, message, lparam);
        if (!tray || !tray->bar_ || tray->bar_->window != window) {
            return message == WM_MOUSEACTIVATE ? MA_NOACTIVATE : DefWindowProcW(window, message, wparam, lparam);
        }
        auto& bar = *tray->bar_;
        const auto paint = [tray, window](const HDC dc, const RECT client) {
            paint_bar(dc, client, tray->bar_view(), Scale::for_window(window), tray->bar_->theme,
                      ui::current_language());
        };
        switch (message) {
        case WM_MOUSEACTIVATE:
            return MA_NOACTIVATE;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            const auto dc = BeginPaint(window, &ps);
            RECT client{};
            GetClientRect(window, &client);
            render(window, dc, client, {0, 0}, paint);
            EndPaint(window, &ps);
            return 0;
        }
        case WM_DRAWITEM:
            draw_label(window, *reinterpret_cast<const DRAWITEMSTRUCT*>(lparam), paint);
            return TRUE;
        case WM_ERASEBKGND:
            return 1;
        case WM_SETCURSOR:
            // Off its buttons the bar is a drag handle.
            if (LOWORD(lparam) == HTCLIENT) {
                POINT cursor{};
                GetCursorPos(&cursor);
                ScreenToClient(window, &cursor);
                if (tray->bar_hit(cursor) == Hit::body) {
                    SetCursor(LoadCursorW(nullptr, MAKEINTRESOURCEW(32646)));  // IDC_SIZEALL
                    return TRUE;
                }
            }
            return DefWindowProcW(window, message, wparam, lparam);
        case WM_LBUTTONDOWN: {
            const auto point = lparam_point(lparam);
            bar.pressed = tray->bar_hit(point);
            bar.dragging = false;
            if (bar.pressed == Hit::body) {
                bar.drag_from = point;
                ClientToScreen(window, &bar.drag_from);
                RECT bounds{};
                GetWindowRect(window, &bounds);
                bar.window_from = {bounds.left, bounds.top};
            }
            if (bar.pressed != Hit::none) SetCapture(window);
            repaint(window);
            return 0;
        }
        case WM_MOUSEMOVE: {
            if (bar.pressed != Hit::body || (wparam & MK_LBUTTON) == 0) return 0;
            POINT now = lparam_point(lparam);
            ClientToScreen(window, &now);
            const auto dx = now.x - bar.drag_from.x, dy = now.y - bar.drag_from.y;
            if (!bar.dragging && (std::abs(dx) > GetSystemMetrics(SM_CXDRAG) || std::abs(dy) > GetSystemMetrics(SM_CYDRAG)))
                bar.dragging = true;
            if (bar.dragging) place_bar(window, bar.window_from.x + dx, bar.window_from.y + dy);
            return 0;
        }
        case WM_LBUTTONUP: {
            const auto pressed = std::exchange(bar.pressed, Hit::none);
            const auto dragged = std::exchange(bar.dragging, false);
            if (GetCapture() == window) ReleaseCapture();
            repaint(window);
            // The press moved the bar: the release only ends the drag.
            if (pressed == Hit::body && dragged) return 0;
            const auto hit = tray->bar_hit(lparam_point(lparam));
            if (pressed == Hit::disconnect && hit == Hit::disconnect)
                tray->disconnect();
            else if (pressed == Hit::hide && hit == Hit::hide)
                tray->hide_bar();
            else if (pressed == Hit::body && hit == Hit::body)
                take_keyboard(window);  // a click on the label, not a drag
            return 0;
        }
        case WM_CAPTURECHANGED:
            if (reinterpret_cast<HWND>(lparam) != window) {
                bar.pressed = Hit::none;
                bar.dragging = false;
            }
            return 0;
        case WM_SETFOCUS:
            bar.keyboard = true;
            tray->sync_bar();
            repaint(window);
            if (bar.labels.size() == 4U && bar.labels[3].window)  // 中斷
                NotifyWinEvent(EVENT_OBJECT_FOCUS, bar.labels[3].window, OBJID_CLIENT, CHILDID_SELF);
            return 0;
        case WM_KILLFOCUS:
            bar.keyboard = false;
            bar.key_pressed = false;
            tray->sync_bar();
            repaint(window);
            return 0;
        case WM_KEYDOWN:
            // M4: Space only, as everywhere in the tray; Enter presses nothing.
            if (GetFocus() == window && wparam == VK_SPACE && (lparam & (1L << 30)) == 0) {
                bar.key_pressed = true;
                repaint(window);
            } else if (GetFocus() == window && wparam == VK_ESCAPE) {
                tray->hide_bar();
            }
            return 0;
        case WM_KEYUP:
            if (wparam == VK_SPACE && std::exchange(bar.key_pressed, false) &&
                GetFocus() == window)
                tray->disconnect();
            return 0;
        case WM_TIMER:
            tray->sync_bar();
            repaint(window);
            return 0;
        case WM_DISPLAYCHANGE: {
            // A monitor went away or changed size: bring the bar back in view.
            RECT bounds{};
            GetWindowRect(window, &bounds);
            place_bar(window, bounds.left, bounds.top);
            return 0;
        }
        case WM_SETTINGCHANGE:
            if (ui::is_theme_change(message, lparam)) {
                bar.theme = Theme::current();
                apply_frame(window, bar.theme);
                repaint(window);
            }
            return 0;
        case WM_SIZE:
            tray->sync_bar();
            repaint(window);
            return 0;
        case WM_DPICHANGED: {
            const auto* suggested = reinterpret_cast<const RECT*>(lparam);
            SetWindowPos(window, nullptr, suggested->left, suggested->top, suggested->right - suggested->left,
                         suggested->bottom - suggested->top, SWP_NOACTIVATE | SWP_NOZORDER);
            return 0;
        }
        case WM_CHAR:
        case WM_SYSKEYDOWN:
        case WM_SYSCHAR:
        case WM_COMMAND:
        case WM_CLOSE:
            return 0;
        case WM_DESTROY:
            KillTimer(window, elapsed_timer);
            clear_labels(bar.labels, tray->accessibility_);
            return 0;
        case WM_NCDESTROY:
            tray->bar_.reset();
            tray->notify_session(false, {});
            return DefWindowProcW(window, message, wparam, lparam);
        default:
            return DefWindowProcW(window, message, wparam, lparam);
        }
    }

    TrayOptions options_;
    HWND messages_{};
    HANDLE stop_{};
    std::thread worker_;
    std::optional<Prompt> prompt_;
    std::optional<Bar> bar_;
    std::optional<std::uint64_t> ending_;  // I2: a 中斷 sent, its end notice awaited
    std::mutex mutex_;
    std::shared_ptr<win::SecurePipe> pipe_;
    std::uint64_t generation_{};
    IAccPropServices* accessibility_{};  // MSAA annotations of the labels (UI thread)
    bool com_{};                         // this thread's COM, released in stop()
#if defined(LANPILOT_TEST_FIXTURES)
    DWORD slow_drawing_ms_{};  // how much longer the prompt's next drawing takes
#endif
};

#if defined(LANPILOT_TEST_FIXTURES)
// The standalone tray of the secure pipe probe: its own message loop.
int run_tray(TrayOptions options) {
    if (!interactive_user()) return 1;
    static_cast<void>(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
    // R7.6: one tray per session. A mutex that cannot be created (for
    // example squatted with a hostile DACL) also stops this tray: no tray
    // means the helper rejects, which fails closed.
    const auto mutex = CreateMutexW(nullptr, FALSE, options.mutex_name.c_str());
    if (!mutex) return 1;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(mutex);
        return 0;
    }
    if (options.register_startup) register_startup({});
    int result = 1;
    try {
        Tray tray(std::move(options));
        result = tray.run();
    } catch (const std::exception&) {
        result = 1;
    }
    CloseHandle(mutex);
    return result;
}
#endif

// ---- --check-app-layout (Task 5) --------------------------------------------

[[nodiscard]] bool contains(const RECT outer, const RECT inner) {
    return inner.left >= outer.left && inner.top >= outer.top && inner.right <= outer.right &&
           inner.bottom <= outer.bottom && inner.right > inner.left && inner.bottom > inner.top;
}
[[nodiscard]] bool overlaps(const RECT a, const RECT b) {
    RECT out{};
    return IntersectRect(&out, &a, &b) != FALSE;
}
[[nodiscard]] RECT inflated(RECT r, const int by) {
    InflateRect(&r, by, by);
    return r;
}
[[nodiscard]] int line_height(const HDC dc, const HFONT font) {
    const auto old = SelectObject(dc, font);
    TEXTMETRICW metrics{};
    GetTextMetricsW(dc, &metrics);
    SelectObject(dc, old);
    return metrics.tmHeight;
}

// A 32-bit top-down bitmap selected into `dc` while it lives.
class Canvas {
public:
    Canvas(const HDC dc, const int width, const int height) : dc_(dc), width_(width), height_(height) {
        BITMAPINFO info{};
        info.bmiHeader = {sizeof(BITMAPINFOHEADER), width, -height, 1, 32, BI_RGB, 0, 0, 0, 0, 0};
        void* bits{};
        bitmap_ = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
        bits_ = static_cast<const std::uint32_t*>(bits);
        if (bitmap_) old_ = SelectObject(dc, bitmap_);
    }
    ~Canvas() {
        if (!bitmap_) return;
        SelectObject(dc_, old_);
        DeleteObject(bitmap_);
    }
    Canvas(const Canvas&) = delete;
    Canvas& operator=(const Canvas&) = delete;
    [[nodiscard]] bool ready() const { return bitmap_ && bits_; }
    // A copy of the pixels drawn so far (--render-screens).
    [[nodiscard]] std::vector<std::uint32_t> pixels() const {
        GdiFlush();
        return {bits_, bits_ + static_cast<std::size_t>(width_) * static_cast<std::size_t>(height_)};
    }
    [[nodiscard]] COLORREF at(const LONG x, const LONG y) const {
        if (x < 0 || y < 0 || x >= width_ || y >= height_) return CLR_INVALID;
        const auto pixel = bits_[static_cast<std::size_t>(y) * static_cast<std::size_t>(width_) + static_cast<std::size_t>(x)];
        return RGB((pixel >> 16) & 0xFF, (pixel >> 8) & 0xFF, pixel & 0xFF);
    }
    // Pixels of `rect` other than `colour`.
    [[nodiscard]] std::size_t differing(const RECT rect, const COLORREF colour) const {
        std::size_t count{};
        for (auto y = rect.top; y < rect.bottom; ++y)
            for (auto x = rect.left; x < rect.right; ++x)
                if (at(x, y) != colour) ++count;
        return count;
    }
    // Pixels of `rect` exactly `colour`, `except` left out.
    [[nodiscard]] std::size_t matching(const RECT rect, const COLORREF colour, const RECT except = {}) const {
        std::size_t count{};
        for (auto y = rect.top; y < rect.bottom; ++y)
            for (auto x = rect.left; x < rect.right; ++x)
                if (!inside(except, {x, y}) && at(x, y) == colour) ++count;
        return count;
    }

private:
    HDC dc_{};
    int width_{}, height_{};
    HBITMAP bitmap_{};
    HGDIOBJ old_{};
    const std::uint32_t* bits_{};
};

// Labels in reading order: each starts lower than the last, or on the same
// line to its right.
[[nodiscard]] bool reading_order(const std::vector<Label>& labels) {
    for (std::size_t i = 1; i < labels.size(); ++i) {
        const auto& a = labels[i - 1].rect;
        const auto& b = labels[i].rect;
        if (!(b.top > a.top || (b.top == a.top && b.left >= a.right))) return false;
    }
    return true;
}

void check_prompts(const HDC dc, const Scale s, const Language language, const Theme& theme,
                   const std::array<std::wstring, 2>& code, const std::vector<std::wstring>& names,
                   const std::function<void(bool, const char*)>& expect) {
    const int ring = s.px(focus_room);
    for (const int kind : {0, 1, 2}) {
        const bool pairing = kind == 2;
        const RECT client{0, 0, s.px(prompt_width), s.px(pairing ? pairing_prompt_height : prompt_height)};
        const auto l = layout_prompt(client, s, pairing);
        // Geometry: everything inside, buttons with room for their ring and
        // never over text, the countdown on the buttons' row.
        std::vector<RECT> text{l.title, l.detail, l.countdown};
        if (pairing) {
            text.push_back(l.code[0]);
            text.push_back(l.code[1]);
        } else {
            text.push_back(l.always_row);
            expect(contains(l.always_row, l.always_box) && contains(l.always_row, l.always_label) &&
                       !overlaps(l.always_box, l.always_label),
                   "prompt: checkbox and its label share the row");
            expect(contains(client, inflated(l.always_row, ring)) && !overlaps(inflated(l.always_row, ring), l.detail),
                   "prompt: room for the checkbox row's focus ring");
        }
        for (const auto& part : text) expect(contains(client, part), "prompt: text inside the window");
        for (const auto& button : {l.decline, l.accept}) {
            expect(contains(client, inflated(button, ring)), "prompt: room for the buttons' focus ring");
            for (const auto& part : text)
                expect(!overlaps(inflated(button, ring), part), "prompt: buttons never cover text");
        }
        expect(!overlaps(inflated(l.decline, ring), inflated(l.accept, ring)) && l.decline.right < l.accept.left,
               "prompt: 拒絕 left of 接受, rings apart");
        for (std::size_t i = 1; i < text.size(); ++i)
            for (std::size_t j = 0; j < i; ++j) expect(!overlaps(text[i], text[j]), "prompt: text boxes never overlap");
        // G3: every text fits its box in this language at this scale.
        const auto box_dip = [&](const RECT r) { return MulDiv(r.right - r.left, 96, static_cast<int>(s.dpi)); };
        expect(l.title.bottom - l.title.top >= line_height(dc, title_face(s)), "prompt: title line tall enough");
        expect(l.countdown.bottom - l.countdown.top >= line_height(dc, small_face(s)), "prompt: countdown tall enough");
        expect(ui::fits(dc, fill_slot(Str::consent_countdown, language, L"120"),
                        {box_dip(l.countdown), small_font, FW_NORMAL, 1}, s),
               "prompt: the countdown fits (120 s)");
        for (const auto key : {decline_key(pairing), accept_key(pairing)})
            expect(ui::measure_text(dc, ui::font(s, label_font, FW_SEMIBOLD), ui::text(key, language)).cx <=
                       l.accept.right - l.accept.left - 2 * s.px(ui::grid_dip),
                   "prompt: button labels fit");
        if (pairing) {
            expect(ui::fits(dc, ui::text(Str::pairing_compare, language), {box_dip(l.detail), small_font, FW_NORMAL, 2}, s) &&
                       l.detail.bottom - l.detail.top >= 2 * line_height(dc, small_face(s)),
                   "prompt: the comparison hint fits in two lines");
            for (std::size_t i = 0; i < code.size(); ++i)
                expect(text_width(dc, code_face(s), code[i]) <= l.code[i].right - l.code[i].left &&
                           line_height(dc, code_face(s)) <= l.code[i].bottom - l.code[i].top,
                       "prompt: each comparison line shows its 8 groups whole");
        } else {
            for (const auto key : {Str::consent_mode_input, Str::consent_mode_view})
                expect(ui::fits(dc, ui::text(key, language), {box_dip(l.detail), small_font, FW_NORMAL, 1}, s) &&
                           l.detail.bottom - l.detail.top >= line_height(dc, small_face(s)),
                       "prompt: the mode line fits");
            expect(ui::fits(dc, ui::text(Str::consent_always, language),
                            {box_dip(l.always_label), label_font, FW_NORMAL, 1}, s),
                   "prompt: 以後這台一律接受 fits");
        }
        for (const auto& name : names) {
            const auto [before, after] = around_slot(title_key(pairing), language);
            const auto runs = layout_runs(dc, l.title, before, name, after, title_face(s), title_face(s));
            expect(runs.before.left >= l.title.left && runs.after.right <= l.title.right,
                   "prompt: the words around the name always show");
            expect(runs.name.right - runs.name.left >= std::min<LONG>(text_width(dc, title_face(s), name), s.px(name_minimum)),
                   "prompt: the device name keeps room");
            expect(runs.shown == name || (runs.shortened && runs.shown.ends_with(L"\u2026") && runs.shown.size() > 1U),
                   "prompt: a long name is shortened with an ellipsis, a short one shown whole");
            expect(runs.name.right == runs.after.left, "prompt: the words follow the name");
            if (name == names.front()) expect(!runs.shortened, "prompt: a short name is never shortened");
            const PromptView view{.name = name,
                                  .pairing = pairing,
                                  .wants_input = kind == 0,
                                  .code = pairing ? code : std::array<std::wstring, 2>{},
                                  .seconds = pairing ? 120 : 30,
                                  .always = kind == 1,
                                  .pressed = Hit::none,
                                  .focus = Hit::decline,
                                  .keyboard = true};
            const auto labels = prompt_labels(view, l, language);
            expect(labels.size() == (pairing ? 7U : 6U), "prompt: one label per thing shown");
            expect(std::ranges::all_of(labels, [&](const Label& label) {
                       return !label.text.empty() && contains(client, label.rect);
                   }),
                   "prompt: labels are named and inside the window");
            expect(labels.front().text == fill_slot(title_key(pairing), language, name),
                   "prompt: the title label carries the whole name");
            expect(reading_order(labels), "prompt: labels follow the visual order");
            if (pairing)
                expect(labels[2].text == code[0] && labels[3].text == code[1], "prompt: the 16 groups are two labels");
            // I1: the buttons and the checkbox carry MSAA roles and states.
            {
                const auto n = labels.size();
                const bool roles = labels[n - 1].role == ROLE_SYSTEM_PUSHBUTTON &&
                                   labels[n - 2].role == ROLE_SYSTEM_PUSHBUTTON &&
                                   labels[n - 3].role == ROLE_SYSTEM_STATICTEXT &&
                                   labels[0].role == ROLE_SYSTEM_STATICTEXT &&
                                   (pairing ? labels[2].role == ROLE_SYSTEM_STATICTEXT
                                            : labels[2].role == ROLE_SYSTEM_CHECKBUTTON &&
                                                  ((labels[2].state & STATE_SYSTEM_CHECKED) != 0) == view.always);
                expect(roles, "prompt: labels carry push button, checkbox and text roles");
                expect((labels[n - 2].state & STATE_SYSTEM_FOCUSED) != 0 &&
                           (labels[n - 1].state & STATE_SYSTEM_FOCUSED) == 0 &&
                           (labels[n - 1].state & STATE_SYSTEM_FOCUSABLE) != 0,
                       "prompt: MSAA marks the focused 拒絕, not 接受");
            }
            // R5.4: drawn in the theme, light and dark alike.
            Canvas canvas(dc, client.right, client.bottom);
            expect(canvas.ready(), "prompt: off-screen bitmap");
            if (!canvas.ready()) continue;
            paint_prompt(dc, client, view, s, theme, language);
            GdiFlush();
            const LONG middle = (l.accept.top + l.accept.bottom) / 2;
            expect(canvas.at(0, client.bottom / 2) == theme.border && canvas.at(s.px(4), client.bottom / 2) ==
                                                                          theme.background,
                   "prompt: theme background and border");
            expect(canvas.at(l.accept.left + s.px(3), middle) == theme.accent, "prompt: 接受 is the accent button");
            expect(canvas.at(l.decline.left + s.px(3), middle) == theme.surface, "prompt: 拒絕 is a secondary button");
            expect(canvas.at(l.decline.left - s.px(2), middle) == ring_color(theme),
                   "prompt: the focus ring shows on 拒絕");
            expect(canvas.at(l.accept.left - s.px(2), middle) == theme.background &&
                       canvas.at(l.accept.right + s.px(2), middle) == theme.background,
                   "prompt: no ring on 接受");
            expect(canvas.differing(l.title, theme.background) > 0 && canvas.differing(l.countdown, theme.background) > 0,
                   "prompt: the title and countdown are drawn");
            if (pairing)
                expect(canvas.differing(l.code[0], theme.background) > 0 && canvas.differing(l.code[1], theme.background) > 0,
                       "prompt: both comparison lines are drawn");
            else
                expect(canvas.at(l.always_box.left + s.px(2), (l.always_box.top + l.always_box.bottom) / 2) ==
                           (view.always ? theme.accent : theme.background),
                       "prompt: the checkbox shows its state");
            // Dark mode draws nothing in the light page's white (no system
            // colour slips through).
            if (theme.dark)
                expect(canvas.matching(client, Theme::light().background) == 0, "prompt: dark mode draws no white");
        }
    }
}

void check_bar(const HDC dc, const Scale s, const Language language, const Theme& theme,
               const std::vector<std::wstring>& names, const std::function<void(bool, const char*)>& expect) {
    const int ring = s.px(focus_room);
    const RECT client{0, 0, s.px(bar_width), s.px(bar_height)};
    const auto l = layout_bar(client, s);
    for (const auto& part : {l.dot, l.label, l.elapsed}) {
        expect(contains(client, part), "bar: parts inside the bar");
        expect(!overlaps(part, inflated(l.disconnect, ring)), "bar: 中斷 never covers text");
        expect(!overlaps(part, l.hide), "bar: 隱藏 never covers text");
    }
    expect(contains(client, inflated(l.disconnect, ring)), "bar: room for 中斷's focus ring");
    expect(contains(client, l.hide) && !overlaps(l.hide, inflated(l.disconnect, ring)), "bar: 隱藏 clear of 中斷");
    expect(ui::measure_text(dc, ui::font(s, label_font, FW_SEMIBOLD), ui::text(Str::controlled_hide, language)).cx <=
               l.hide.right - l.hide.left - 2 * s.px(ui::grid_dip),
           "bar: 隱藏 fits its button");
    expect(l.dot.right <= l.label.left && l.label.right <= l.elapsed.left, "bar: dot, label and time side by side");
    expect(ui::measure_text(dc, label_face(s), clock_text(99 * 3600 + 59 * 60 + 59)).cx <= l.elapsed.right - l.elapsed.left,
           "bar: the elapsed time fits (99:59:59)");
    expect(ui::measure_text(dc, ui::font(s, label_font, FW_SEMIBOLD), ui::text(Str::controlled_disconnect, language)).cx <=
               l.disconnect.right - l.disconnect.left - 2 * s.px(ui::grid_dip),
           "bar: 中斷 fits its button");
    expect(l.label.bottom - l.label.top >= line_height(dc, name_face(s)), "bar: label line tall enough");
    for (const auto& name : names) {
        const auto [before, after] = around_slot(Str::controlled_bar, language);
        const auto runs = layout_runs(dc, l.label, before, name, after, label_face(s), name_face(s));
        expect(runs.before.left >= l.label.left && runs.after.right <= l.label.right,
               "bar: the words around the name always show");
        expect(runs.name.right - runs.name.left >= std::min<LONG>(text_width(dc, name_face(s), name), s.px(name_minimum)),
               "bar: the device name keeps room");
        expect(runs.shown == name || (runs.shortened && runs.shown.ends_with(L"\u2026") && runs.shown.size() > 1U),
               "bar: a long name is shortened with an ellipsis, a short one shown whole");
        expect(runs.name.right == runs.after.left && runs.after.right <= l.label.right, "bar: the words follow the name");
        const BarView view{.name = name, .seconds = 12 * 60 + 34, .pressed = false, .keyboard = true};
        const auto labels = bar_labels(view, l, language);
        expect(labels.size() == 4U && labels[0].text == fill_slot(Str::controlled_bar, language, name) &&
                   labels[1].text == fill_slot(Str::controlled_elapsed, language, L"00:12:34") &&
                   labels[2].text == ui::text(Str::controlled_hide, language) &&
                   labels[3].text == ui::text(Str::controlled_disconnect, language),
               "bar: names who controls, for how long, 隱藏 and 中斷");
        expect(reading_order(labels), "bar: labels follow the visual order");
        Canvas canvas(dc, client.right, client.bottom);
        expect(canvas.ready(), "bar: off-screen bitmap");
        if (!canvas.ready()) continue;
        paint_bar(dc, client, view, s, theme, language);
        GdiFlush();
        const LONG middle = (l.disconnect.top + l.disconnect.bottom) / 2;
        expect(canvas.at(0, client.bottom / 2) == theme.border && canvas.at(s.px(4), client.bottom / 2) == theme.background,
               "bar: theme background and border");
        expect(canvas.at((l.dot.left + l.dot.right) / 2, (l.dot.top + l.dot.bottom) / 2) == theme.error,
               "bar: the controlled dot");
        expect(canvas.at(l.disconnect.left + s.px(3), middle) == theme.error, "bar: 中斷 is the danger button");
        expect(canvas.at(l.disconnect.left - s.px(2), middle) == ring_color(theme), "bar: focus ring on 中斷");
        expect(canvas.differing(l.label, theme.background) > 0 && canvas.differing(l.elapsed, theme.background) > 0,
               "bar: the label and time are drawn");
        // 中斷's white label on red is the one white the bar draws.
        if (theme.dark)
            expect(canvas.matching(client, Theme::light().background, inflated(l.disconnect, ring)) == 0,
                   "bar: dark mode draws no white");
    }
}

}  // namespace

bool host_tray_session_allowed() { return interactive_user(); }

std::array<std::wstring, 2> host_tray_comparison_lines(const std::string_view comparison) {
    if (!host::valid_pairing_comparison(comparison)) return {};
    const std::wstring code(comparison.begin(), comparison.end());
    const auto half = host::pairing_comparison_text_bytes / 2U;  // 8 groups per line
    return {code.substr(0, half), code.substr(half + 1U)};
}

void check_host_tray_layout(const std::function<void(bool, const char*)>& expect) {
    const auto screen = GetDC(nullptr);
    const auto dc = CreateCompatibleDC(screen);
    ReleaseDC(nullptr, screen);
    // The longest names the wire carries: 21 CJK characters (63 bytes of
    // UTF-8) and 64 wide ASCII letters.
    const std::vector<std::wstring> names{
        L"Laptop",
        L"\u9019\u662f\u4e00\u53f0\u540d\u5b57\u975e\u5e38\u975e\u5e38\u9577\u7684\u684c\u4e0a\u578b"
        L"\u96fb\u8166\u7528\u4f86\u6e2c\u8a66",
        std::wstring(64, L'W')};
    host::PairingBinding binding{};
    for (std::size_t i = 0; i < binding.size(); ++i) binding[i] = static_cast<std::uint8_t>(0xdbU - i);
    const auto comparison = host::format_pairing_comparison(binding);
    const auto code = host_tray_comparison_lines(comparison);
    expect(code[0].size() == 39U && code[1].size() == 39U &&
               code[0] + L" " + code[1] == std::wstring(comparison.begin(), comparison.end()) &&
               std::ranges::count(code[0], L' ') == 7 && std::ranges::count(code[1], L' ') == 7,
           "prompt: the comparison is two lines of 8 groups");
    expect(host_tray_comparison_lines("not a comparison")[0].empty(), "prompt: a malformed comparison shows nothing");
    for (const UINT dpi : {96U, 144U, 192U}) {
        const Scale s{dpi};
        for (const auto language : {Language::zh_tw, Language::en}) {
            for (const auto& theme : {Theme::light(), Theme::dark_theme()}) {
                check_prompts(dc, s, language, theme, code, names, expect);
                check_bar(dc, s, language, theme, names, expect);
            }
        }
    }
    // G5: Tab follows the visual order and never starts on accept.
    expect(next_focus(Hit::decline, false, 1) == Hit::accept && next_focus(Hit::decline, false, -1) == Hit::always_accept &&
               next_focus(Hit::accept, false, 1) == Hit::always_accept && next_focus(Hit::decline, true, 1) == Hit::accept &&
               next_focus(Hit::accept, true, 1) == Hit::decline && PromptView{}.focus == Hit::decline,
           "prompt: focus order 一律接受, 拒絕, 接受; it starts on 拒絕");
    // Fix round 1 (M2): Space never holds 相符，配對 down (no pressed look
    // for a key that does nothing); it does on every other control.
    expect(space_target(Hit::accept, true) == Hit::none && space_target(Hit::decline, true) == Hit::decline &&
               space_target(Hit::accept, false) == Hit::accept &&
               space_target(Hit::always_accept, false) == Hit::always_accept,
           "prompt: Space shows no press on a pairing's 相符，配對");
    DeleteDC(dc);
    // Fix round 1 (M7): the comparison fonts (one per DPI drawn above) are
    // freed, as the tray frees them when it stops.
    const auto held = code_font_count();
    const auto objects_before = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    release_code_fonts();
    const auto objects_after = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    expect(held == 3U && code_font_count() == 0U && objects_before - objects_after == held,
           "the comparison fonts are freed (GDI objects returned)");
}

std::vector<HostTrayPicture> render_host_tray_screens(const UINT dpi, const bool dark) {
    const Scale s{dpi};
    const auto theme = dark ? Theme::dark_theme() : Theme::light();
    const auto language = ui::current_language();
    const auto screen = GetDC(nullptr);
    const auto dc = CreateCompatibleDC(screen);
    ReleaseDC(nullptr, screen);
    std::vector<HostTrayPicture> out;
    const auto picture = [&](std::wstring name, const int width_dip, const int height_dip, auto&& paint) {
        const RECT client{0, 0, s.px(width_dip), s.px(height_dip)};
        const Canvas canvas(dc, client.right, client.bottom);
        if (!canvas.ready()) return;
        paint(client);
        out.push_back({std::move(name), client.right, client.bottom, canvas.pixels()});
    };
    // As each appears: no focus ring (the prompt has not been given the
    // keyboard), the countdown running.
    picture(L"consent-desktop-request", prompt_width, prompt_height, [&](const RECT client) {
        paint_prompt(dc, client,
                     {.name = L"Office-Laptop", .pairing = false, .wants_input = true, .code = {}, .seconds = 27,
                      .always = false, .pressed = Hit::none, .focus = Hit::decline, .keyboard = false},
                     s, theme, language);
    });
    host::PairingBinding binding{};
    for (std::size_t i = 0; i < binding.size(); ++i) binding[i] = static_cast<std::uint8_t>(0x5aU + 7U * i);
    picture(L"consent-pairing-request", prompt_width, pairing_prompt_height, [&](const RECT client) {
        paint_prompt(dc, client,
                     {.name = L"New-Laptop", .pairing = true, .wants_input = false,
                      .code = host_tray_comparison_lines(host::format_pairing_comparison(binding)), .seconds = 118,
                      .always = false, .pressed = Hit::none, .focus = Hit::decline, .keyboard = false},
                     s, theme, language);
    });
    picture(L"controlled-bar", bar_width, bar_height, [&](const RECT client) {
        paint_bar(dc, client, {.name = L"Office-Laptop", .seconds = 12 * 60 + 34, .pressed = false, .keyboard = false},
                  s, theme, language);
    });
    DeleteDC(dc);
    release_code_fonts();
    return out;
}

struct EmbeddedHostTray::Impl {
    HANDLE mutex{};
    std::unique_ptr<Tray> tray;
};

EmbeddedHostTray::EmbeddedHostTray(SessionObserver observer, const std::filesystem::path& data_root) : impl_(std::make_unique<Impl>()) {
    if (!interactive_user()) return;
    DWORD session{};
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session)) return;
    // R7.6: one tray per session. A mutex that cannot be created (for
    // example squatted with a hostile DACL) also stops this tray: no tray
    // means the helper rejects, which fails closed.
    const auto mutex = CreateMutexW(nullptr, FALSE, tray_mutex_name);
    if (!mutex) return;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(mutex);
        return;
    }
    impl_->mutex = mutex;
    register_startup(data_root);
    try {
        auto tray = std::make_unique<Tray>(TrayOptions{.pipe_name = win::consent_pipe_name(session),
                                                       .mutex_name = tray_mutex_name,
                                                       .server = win::consent_server_expectation(),
                                                       .countdown = host::consent_prompt_timeout,
                                                       .pairing_countdown = host::pairing_prompt_timeout,
                                                       .register_startup = true,
                                                       .on_session = std::move(observer)});
        if (tray->start()) impl_->tray = std::move(tray);
    } catch (const std::exception&) {
        impl_->tray.reset();
    }
    if (!impl_->tray) {
        CloseHandle(impl_->mutex);
        impl_->mutex = nullptr;
    }
}

EmbeddedHostTray::~EmbeddedHostTray() {
    if (impl_->tray) {
        impl_->tray->stop();
        impl_->tray.reset();
    }
    if (impl_->mutex) CloseHandle(impl_->mutex);
}

bool EmbeddedHostTray::running() const { return impl_->tray != nullptr; }
bool EmbeddedHostTray::prompt_open() const { return impl_->tray && impl_->tray->prompt_open(); }
bool EmbeddedHostTray::respond_to_prompt() { return impl_->tray && impl_->tray->respond_to_prompt(); }
bool EmbeddedHostTray::end_session() { return impl_->tray && impl_->tray->end_session(); }
bool EmbeddedHostTray::session_ending() const { return impl_->tray && impl_->tray->session_ending(); }
bool EmbeddedHostTray::bar_hidden() const { return impl_->tray && impl_->tray->bar_hidden(); }
bool EmbeddedHostTray::show_bar() { return impl_->tray && impl_->tray->show_hidden_bar(); }

#if defined(LANPILOT_TEST_FIXTURES)
int run_host_tray_fixture(const HostTrayFixture& fixture) {
    return run_tray({.pipe_name = fixture.pipe_name,
                     .mutex_name = fixture.mutex_name,
                     .server = fixture.server,
                     .countdown = fixture.countdown,
                     .pairing_countdown = fixture.pairing_countdown,
                     .register_startup = false,
                     .on_session = {}});
}

POINT host_tray_fixture_point(const HWND window, const HostTrayTarget target) {
    RECT client{};
    GetClientRect(window, &client);
    const auto s = Scale::for_window(window);
    wchar_t name[64]{};
    GetClassNameW(window, name, 64);
    if (std::wstring_view(name) == host_tray_bar_class) {
        const auto l = layout_bar(client, s);
        return target == HostTrayTarget::disconnect ? centre(l.disconnect)
               : target == HostTrayTarget::hide     ? centre(l.hide)
                                                    : centre(l.label);
    }
    // Accept, decline and the title sit alike in both kinds of prompt; on a
    // pairing prompt the checkbox's place is plain text (body).
    const auto l = layout_prompt(client, s, false);
    switch (target) {
    case HostTrayTarget::accept:
        return centre(l.accept);
    case HostTrayTarget::decline:
        return centre(l.decline);
    case HostTrayTarget::always_accept:
        return centre(l.always_box);
    case HostTrayTarget::body:
        return centre(l.title);
    case HostTrayTarget::hide:
    case HostTrayTarget::disconnect:
        break;
    }
    return {};
}
#endif

std::wstring host_tray_startup_command(const std::wstring_view executable, const std::filesystem::path& data_root) {
    if (executable.empty() || executable.find(L'"') != std::wstring_view::npos) return {};
    std::wstring value = L"\"" + std::wstring(executable) + L"\" --tray";
    if (data_root.empty()) return value;
    const auto root = std::wstring(trimmed_root(data_root.native()));
    if (root.find(L'"') != std::wstring::npos) return {};
    // The default %LOCALAPPDATA%\LanPilot needs no argument.
    PWSTR known{};
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DEFAULT, nullptr, &known)) && known) {
        const auto standard = (std::filesystem::path(known) / L"LanPilot").native();
        CoTaskMemFree(known);
        if (CompareStringOrdinal(root.c_str(), static_cast<int>(root.size()), standard.c_str(),
                                 static_cast<int>(standard.size()), TRUE) == CSTR_EQUAL)
            return value;
    } else if (known) {
        CoTaskMemFree(known);
    }
    return value + L" --data-root \"" + root + L"\"";
}

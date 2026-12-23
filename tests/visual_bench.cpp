// Local two-end benchmark: the Windows host's visual stream (shared hybrid
// controller, real Media Foundation encoder) sends over a simulated link to
// a model of the Viewer (real Media Foundation decoder, exact pixels applied
// and acknowledged). Same scenes, same links, one codec against another.
//
// Time is a manual clock. What the host really computes (capture diff,
// NV12 conversion, encoding) and what the Viewer really decodes are timed on
// this machine and added to it as it happens, so a faster machine makes
// faster numbers. The
// link is a bottleneck with a send buffer and a round trip (simulated_link).
//
// Not a CTest: run rwn_visual_bench [codec...] and read the table.
#include "../viewer/picture_hold.hpp"
#include "simulated_link.hpp"
#include "windows_hybrid_stream_tests.hpp"

#include <Windows.h>

#include <algorithm>
#include <array>
#include <deque>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <iostream>
#include <limits>
#include <map>
#include <span>
#include <numbers>
#include <optional>
#include <string>
#include <vector>

namespace {

namespace win = rwn::platform::windows;
using rwn::desktop::RawFrame;
using rwn::desktop::VideoCodec;
using rwn::desktop::VisualMessageType;
using windows_hybrid_stream_tests::ModelViewer;

constexpr std::uint32_t width = 1920;
constexpr std::uint32_t height = 1080;

// ---- Scenes ----------------------------------------------------------------

// A desktop drawn with GDI: a photo-like wallpaper, a taskbar, and a window
// of ClearType text (Latin and CJK) that can move, scroll and grow.
class Desk {
public:
    Desk() {
        BITMAPINFO info{};
        info.bmiHeader.biSize = sizeof(info.bmiHeader);
        info.bmiHeader.biWidth = static_cast<LONG>(width);
        info.bmiHeader.biHeight = -static_cast<LONG>(height);
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        info.bmiHeader.biCompression = BI_RGB;
        dc_ = CreateCompatibleDC(nullptr);
        bitmap_ = CreateDIBSection(dc_, &info, DIB_RGB_COLORS, reinterpret_cast<void**>(&bits_), nullptr, 0);
        SelectObject(dc_, bitmap_);
        font_ = CreateFontW(-17, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                            CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Microsoft JhengHei UI");
        title_font_ = CreateFontW(-15, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                  OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH,
                                  L"Segoe UI");
        code_font_ = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                                 CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");
        wallpaper_.resize(static_cast<std::size_t>(width) * height * 4U);
        std::uint32_t seed = 12345;
        for (std::uint32_t y = 0; y < height; ++y) {
            for (std::uint32_t x = 0; x < width; ++x) {
                seed = seed * 1664525U + 1013904223U;
                const int grain = static_cast<int>((seed >> 24) & 15U) - 8;
                const double fx = x / static_cast<double>(width), fy = y / static_cast<double>(height);
                const double hill = 0.5 + 0.5 * std::sin(fx * 7.0 + std::cos(fy * 5.0) * 2.0);
                const auto clamp = [](const double v) { return static_cast<std::uint8_t>(std::clamp(v, 0.0, 255.0)); };
                auto* p = wallpaper_.data() + (static_cast<std::size_t>(y) * width + x) * 4U;
                p[0] = clamp(120 + 100 * fy + 30 * hill + grain);
                p[1] = clamp(70 + 90 * hill + 40 * fx + grain);
                p[2] = clamp(40 + 60 * (1 - fy) + 50 * hill * fx + grain);
                p[3] = 255;
            }
        }
        for (int i = 0; i < 400; ++i) {
            wchar_t line[160];
            std::swprintf(line, 160,
                          L"%03d  LanPilot 遠端桌面測試：The quick brown fox jumps over the lazy dog. "
                          L"畫面延遲、頻寬與畫質 %d ms / %d kbps",
                          i, (i * 37) % 120 + 5, (i * 911) % 9000 + 500);
            lines_.emplace_back(line);
        }
    }
    ~Desk() {
        DeleteObject(font_);
        DeleteObject(title_font_);
        DeleteObject(code_font_);
        DeleteObject(bitmap_);
        DeleteDC(dc_);
    }
    Desk(const Desk&) = delete;
    Desk& operator=(const Desk&) = delete;

    // The window at (x, y), its text scrolled by `scroll` pixels, `typed`
    // characters of a new line at the bottom, the text moved left by `hscroll`.
    RawFrame window(const int x, const int y, const int scroll, const int typed, const int hscroll = 0) {
        std::memcpy(bits_, wallpaper_.data(), wallpaper_.size());
        RECT taskbar{0, static_cast<LONG>(height) - 48, static_cast<LONG>(width), static_cast<LONG>(height)};
        fill(taskbar, RGB(32, 32, 36));
        const int w = 1100, h = 720;
        RECT frame{x, y, x + w, y + h};
        fill(frame, RGB(255, 255, 255));
        RECT title{x, y, x + w, y + 34};
        fill(title, RGB(230, 234, 240));
        SetBkMode(dc_, TRANSPARENT);
        SelectObject(dc_, title_font_);
        SetTextColor(dc_, RGB(20, 20, 20));
        TextOutW(dc_, x + 12, y + 8, L"notes.txt - LanPilot bench", 26);
        SelectObject(dc_, font_);
        RECT text{x + 10, y + 40, x + w - 10, y + h - 40};
        const int line_height = 24;
        const int first = scroll / line_height;
        for (int i = 0; i < (h - 80) / line_height + 2; ++i) {
            const auto& line = lines_[static_cast<std::size_t>(first + i) % lines_.size()];
            ExtTextOutW(dc_, text.left - hscroll, text.top + i * line_height - scroll % line_height, ETO_CLIPPED, &text,
                        line.c_str(), static_cast<UINT>(line.size()), nullptr);
        }
        if (typed > 0) {
            static const std::wstring sentence =
                L"正在輸入新的一行文字 typing a new line of text, one character at a time...";
            const auto count = static_cast<UINT>(std::min<std::size_t>(sentence.size(), static_cast<std::size_t>(typed)));
            SetTextColor(dc_, RGB(0, 70, 160));
            TextOutW(dc_, x + 10, y + h - 32, sentence.c_str(), count);
        }
        return take();
    }

    // A maximised window of text, a different one at every `page`: dark code,
    // white CJK, white Latin, in turn. `photo` puts a picture on it, a new one
    // on every page; `clip` a playing one at frame `clip` of its own.
    RawFrame page(const std::uint32_t page, const bool photo = false, const int clip = -1) {
        const auto style = page % 3U;
        const bool dark = style == 0U;
        RECT all{0, 0, static_cast<LONG>(width), static_cast<LONG>(height)};
        fill(all, dark ? RGB(30, 30, 30) : RGB(255, 255, 255));
        RECT bar{0, static_cast<LONG>(height) - 48, static_cast<LONG>(width), static_cast<LONG>(height)};
        fill(bar, RGB(32, 32, 36));
        RECT side{0, 0, 260, static_cast<LONG>(height) - 48};
        fill(side, dark ? RGB(37, 37, 38) : RGB(243, 243, 246));
        SetBkMode(dc_, TRANSPARENT);
        SelectObject(dc_, style == 0U ? code_font_ : style == 1U ? font_ : title_font_);
        static const wchar_t* const words[3][8]{
            {L"const auto ", L"return ", L"frame.width", L" = ", L"std::uint32_t ", L"(block);", L"if (!ready) ", L"// 等待 "},
            {L"遠端桌面", L"的畫面在", L"換頁時，", L"整張都會", L"改變；文字", L"與背景", L"分開傳送", L"就比較省。"},
            {L"The remote ", L"picture ", L"changes ", L"entirely when ", L"a page is ", L"turned, and ", L"text compresses ", L"very well. "}};
        static constexpr COLORREF colours[3][4]{{RGB(212, 212, 212), RGB(86, 156, 214), RGB(206, 145, 120), RGB(106, 153, 85)},
                                                {RGB(32, 33, 36), RGB(32, 33, 36), RGB(32, 33, 36), RGB(26, 13, 171)},
                                                {RGB(32, 33, 36), RGB(32, 33, 36), RGB(32, 33, 36), RGB(11, 87, 208)}};
        std::uint32_t random = page * 7919U + 17U;
        const auto next = [&] { return (random = random * 1664525U + 1013904223U) >> 12U; };
        for (int y = 12; y + 24 < static_cast<int>(height) - 48; y += 24) {
            int x = 290 + (dark ? static_cast<int>(next() % 4U) * 32 : 0);
            const auto count = 4U + next() % (dark ? 7U : 12U);
            for (std::uint32_t i = 0; i < count && x < static_cast<int>(width) - 200; ++i) {
                const auto* const word = words[style][next() % 8U];
                const auto length = static_cast<int>(std::wcslen(word));
                SetTextColor(dc_, colours[style][next() % 4U]);
                TextOutW(dc_, x, y, word, length);
                SIZE size{};
                GetTextExtentPoint32W(dc_, word, length, &size);
                x += size.cx;
            }
        }
        if (photo || clip >= 0) {
            GdiFlush();
            const std::uint32_t w = 640, h = 400, left = 1000, top = 300;
            const auto shift = clip >= 0 ? static_cast<std::uint32_t>(clip) * 9U : page * 131U;
            for (std::uint32_t y = 0; y < h; ++y)
                for (std::uint32_t x = 0; x < w; ++x)
                    std::memcpy(bits_ + (static_cast<std::size_t>(top + y) * width + left + x) * 4U,
                                wallpaper_.data() + (static_cast<std::size_t>((y + shift / 3U) % height) * width +
                                                     (x + shift) % width) * 4U, 4U);
        }
        return take();
    }

    // Full-screen motion: every pixel changes every frame.
    RawFrame plasma(const std::uint32_t t) {
        static const auto table = [] {
            std::array<int, 1024> values{};
            for (int i = 0; i < 1024; ++i)
                values[static_cast<std::size_t>(i)] =
                    static_cast<int>(64.0 * std::sin(i * 2.0 * std::numbers::pi / 1024.0));
            return values;
        }();
        for (std::uint32_t y = 0; y < height; ++y) {
            auto* row = bits_ + static_cast<std::size_t>(y) * width * 4U;
            const int a = table[(y * 3U + t * 11U) & 1023U];
            for (std::uint32_t x = 0; x < width; ++x) {
                const int v = a + table[(x * 2U + t * 7U) & 1023U] + table[((x + y) + t * 5U) & 1023U];
                row[x * 4U + 0] = static_cast<std::uint8_t>(128 + v / 2);
                row[x * 4U + 1] = static_cast<std::uint8_t>(128 + table[(static_cast<unsigned>(v) + t * 3U) & 1023U]);
                row[x * 4U + 2] = static_cast<std::uint8_t>(128 - v / 3);
            }
        }
        return take();
    }

private:
    void fill(const RECT& rect, const COLORREF color) {
        const auto brush = CreateSolidBrush(color);
        FillRect(dc_, &rect, brush);
        DeleteObject(brush);
    }
    RawFrame take() {
        GdiFlush();
        RawFrame frame{.frame_id = 1, .captured_at_us = 1, .width = width, .height = height,
                       .row_stride = width * 4U, .bgra = {}};
        frame.bgra.resize(static_cast<std::size_t>(width) * height * 4U);
        std::memcpy(frame.bgra.data(), bits_, frame.bgra.size());
        for (std::size_t i = 3; i < frame.bgra.size(); i += 4) frame.bgra[i] = std::byte{255};
        return frame;
    }

    HDC dc_{};
    HBITMAP bitmap_{};
    std::uint8_t* bits_{};
    HFONT font_{};
    HFONT title_font_{};
    HFONT code_font_{};
    std::vector<std::uint8_t> wallpaper_;
    std::vector<std::wstring> lines_;
};

// The input that goes with each motion step, as the host receives it.
enum class SceneInput { none, wheel, drag, keys, game };

struct Scene {
    const char* name;
    std::uint32_t capture_hz;
    std::uint32_t motion_ms;
    // The picture at motion step `i` (0 = the still picture before it).
    std::function<RawFrame(Desk&, std::uint32_t)> picture;
    // The text window at motion step `i` (x, y, width, height), if any.
    std::function<std::optional<std::array<std::uint32_t, 4>>(std::uint32_t)> text;
    SceneInput input{SceneInput::none};
    // Where the pointer is at motion step `i`, if the scene moves it (a drag
    // holds the title bar).
    std::function<std::optional<std::pair<std::int32_t, std::int32_t>>(std::uint32_t)> pointer;
};

// The input events of motion step `step` (1..steps): (kind, pressed).
std::vector<std::pair<rwn::desktop::InputKind, bool>> step_inputs(const SceneInput input, const std::uint32_t step,
                                                                  const std::uint32_t steps) {
    using rwn::desktop::InputKind;
    std::vector<std::pair<InputKind, bool>> events;
    switch (input) {
    case SceneInput::none:
        break;
    case SceneInput::wheel:
        events.emplace_back(InputKind::vertical_wheel, true);
        break;
    case SceneInput::drag:
        if (step == 1) events.emplace_back(InputKind::pointer_button, true);
        events.emplace_back(InputKind::pointer_move, false);
        if (step == steps) events.emplace_back(InputKind::pointer_button, false);
        break;
    case SceneInput::keys:
        events.emplace_back(InputKind::raw_key, true);
        events.emplace_back(InputKind::raw_key, false);
        break;
    case SceneInput::game:
        events.emplace_back(InputKind::pointer_move, false);
        if (step % 6 == 0) {
            events.emplace_back(InputKind::pointer_button, true);
            events.emplace_back(InputKind::pointer_button, false);
        }
        if (step % 10 == 0) {
            events.emplace_back(InputKind::raw_key, true);
            events.emplace_back(InputKind::raw_key, false);
        }
        break;
    }
    return events;
}

std::vector<Scene> scenes() {
    return {
        {"drag", 60, 2000, [](Desk& d, const std::uint32_t i) {
             return d.window(120 + static_cast<int>(i) * 5, 90 + static_cast<int>(i) * 2, 0, 0);
         },
         [](const std::uint32_t i) { return std::optional{std::array<std::uint32_t, 4>{120 + i * 5, 90 + i * 2, 1100, 720}}; },
         SceneInput::drag,
         [](const std::uint32_t i) {
             return std::optional{std::pair{static_cast<std::int32_t>(320 + i * 5), static_cast<std::int32_t>(107 + i * 2)}};
         }},
        {"scroll", 60, 2000, [](Desk& d, const std::uint32_t i) { return d.window(300, 140, static_cast<int>(i) * 6, 0); },
         [](std::uint32_t) { return std::optional{std::array<std::uint32_t, 4>{300, 140, 1100, 720}}; },
         SceneInput::wheel, {}},
        // Notches of the wheel: a third of the window at a time.
        {"notch", 10, 2000, [](Desk& d, const std::uint32_t i) { return d.window(300, 140, static_cast<int>(i) * 240, 0); },
         [](std::uint32_t) { return std::optional{std::array<std::uint32_t, 4>{300, 140, 1100, 720}}; },
         SceneInput::wheel, {}},
        {"hscroll", 60, 2000, [](Desk& d, const std::uint32_t i) { return d.window(300, 140, 0, 0, static_cast<int>(i) * 3); },
         [](std::uint32_t) { return std::optional{std::array<std::uint32_t, 4>{300, 140, 1100, 720}}; },
         SceneInput::wheel, {}},
        {"typing", 8, 2500, [](Desk& d, const std::uint32_t i) { return d.window(300, 140, 0, static_cast<int>(i)); },
         [](std::uint32_t) { return std::optional{std::array<std::uint32_t, 4>{300, 140, 1100, 720}}; },
         SceneInput::keys, {}},
        {"animation", 60, 3000, [](Desk& d, const std::uint32_t i) { return d.plasma(i); },
         [](std::uint32_t) { return std::optional<std::array<std::uint32_t, 4>>{}; }, SceneInput::none, {}},
        // A game: full-screen change, the mouse always moving, clicks and keys.
        {"game", 60, 3000, [](Desk& d, const std::uint32_t i) { return d.plasma(i * 3U + 500U); },
         [](std::uint32_t) { return std::optional<std::array<std::uint32_t, 4>>{}; }, SceneInput::game, {}},
        // A new page of text twice a second; the same with a photo on it; pages
        // turned as fast as a held key; a picture playing on a page.
        {"pages", 2, 5000, [](Desk& d, const std::uint32_t i) { return d.page(i); },
         [](std::uint32_t) { return std::optional<std::array<std::uint32_t, 4>>{}; }, SceneInput::keys, {}},
        {"photo", 2, 5000, [](Desk& d, const std::uint32_t i) { return d.page(i, true); },
         [](std::uint32_t) { return std::optional<std::array<std::uint32_t, 4>>{}; }, SceneInput::keys, {}},
        {"flip", 20, 2000, [](Desk& d, const std::uint32_t i) { return d.page(i); },
         [](std::uint32_t) { return std::optional<std::array<std::uint32_t, 4>>{}; }, SceneInput::keys, {}},
        {"clip", 30, 3000, [](Desk& d, const std::uint32_t i) { return d.page(1, false, static_cast<int>(i)); },
         [](std::uint32_t) { return std::optional<std::array<std::uint32_t, 4>>{}; }, SceneInput::none, {}},
    };
}

struct Link {
    const char* name;
    rwn::test::LinkShape shape;
};

std::vector<Link> links() {
    return {
        {"LAN 100M/1ms", {.bytes_per_second = 12'500'000, .round_trip_us = 1'000}},
        {"direct 14M/16ms", {.bytes_per_second = 1'750'000, .round_trip_us = 16'000}},
        {"relay 8M/85ms", {.bytes_per_second = 1'000'000, .round_trip_us = 85'000}},
    };
}

// ---- The Viewer's screen ----------------------------------------------------

// Whether what is on the screen is one picture or parts of two (torn), block
// by block against every capture. A video picture and a coarse block count as
// the capture they were made from.
class Screen {
public:
    // The host captured `frame` at `at`.
    void captured(const std::uint64_t at, const RawFrame& frame) {
        Capture capture{std::make_shared<const RawFrame>(frame), std::vector<std::uint64_t>(columns * rows)};
        for (std::uint32_t row = 0; row < rows; ++row)
            for (std::uint32_t column = 0; column < columns; ++column)
                capture.blocks[row * columns + column] = content(frame.bgra, column, row);
        captures_[at] = std::move(capture);
    }
    // The picture captured at `at`, or the last one before it (a repeat).
    // Messages follow the captures' order: the pixels before it are done with.
    [[nodiscard]] const RawFrame* capture_at(const std::uint64_t at) {
        auto found = captures_.upper_bound(at);
        if (found == captures_.begin()) return nullptr;
        --found;
        for (auto old = captures_.begin(); old != found; ++old) old->second.frame.reset();
        return found->second.frame.get();
    }
    // The Viewer applied a message; nothing of it is on the screen yet.
    void applied(ModelViewer& viewer) {
        for (const auto& rect : viewer.touched)
            for (auto row = rect.y / block; row * block < rect.y + rect.height; ++row)
                for (auto column = rect.x / block; column * block < rect.x + rect.width; ++column)
                    blocks_[row * columns + column] = content(viewer.represented(), column, row);
        viewer.touched.clear();
    }
    // The Viewer shows what it has applied. The newest capture that this is,
    // or nothing when it is parts of several.
    [[nodiscard]] std::optional<std::uint64_t> present(const std::uint64_t at) {
        std::optional<std::uint64_t> whole;
        for (auto capture = captures_.rbegin(); capture != captures_.rend() && !whole; ++capture)
            if (capture->second.blocks == blocks_) whole = capture->first;
        if (whole) finish(at);
        else if (counting) {
            ++torn;
            if (!torn_since_) torn_since_ = at;
        }
        return whole;
    }
    void finish(const std::uint64_t at) {
        if (torn_since_ && at > *torn_since_) {
            torn_us += at - *torn_since_;
            longest_us = std::max(longest_us, at - *torn_since_);
        }
        torn_since_.reset();
    }
    bool counting{};
    std::uint64_t torn{};
    std::uint64_t torn_us{};
    std::uint64_t longest_us{};

private:
    static constexpr std::uint32_t block = 64;
    static constexpr std::uint32_t columns = (width + block - 1U) / block;
    static constexpr std::uint32_t rows = (height + block - 1U) / block;
    struct Capture {
        std::shared_ptr<const RawFrame> frame;
        std::vector<std::uint64_t> blocks;
    };
    [[nodiscard]] static std::uint64_t content(const std::vector<std::byte>& bgra, const std::uint32_t column,
                                               const std::uint32_t row) {
        std::uint64_t value = 0x9E3779B97F4A7C15ULL;
        const auto bytes = std::min(block, width - column * block) * 4U;
        for (auto y = row * block; y < std::min(height, (row + 1U) * block); ++y) {
            const auto* from = bgra.data() + (static_cast<std::size_t>(y) * width + column * block) * 4U;
            for (std::uint32_t i = 0; i < bytes; i += 8U) {
                std::uint64_t word{};
                std::memcpy(&word, from + i, 8U);
                value = (value ^ word) * 0x9FB21C651E98DF25ULL;
                value ^= value >> 32U;
            }
        }
        return value;
    }

    std::map<std::uint64_t, Capture> captures_;
    std::vector<std::uint64_t> blocks_ = std::vector<std::uint64_t>(columns * rows);
    std::optional<std::uint64_t> torn_since_;
};

// ---- One run ---------------------------------------------------------------

// 0.3.3 (snapshots, RAW_RECT), 0.4 (progressive patches), 0.5p1 (and activity
// pacing), 0.5p2 (and moved blocks: surface copies, coarse patches), 0.5p3
// (and coded batches; 0.4.0 to 0.4.2), whole (and whole pictures: the Viewer
// holds the parts of a picture until it has all of them).
enum class Version { v033, v04, v05p1, v05p2, v05p3, whole };
const char* version_name(const Version version) {
    return version == Version::v033 ? "0.3.3"
           : version == Version::v04  ? "0.4"
           : version == Version::v05p1 ? "0.5p1"
           : version == Version::v05p2 ? "0.5p2"
           : version == Version::v05p3 ? "0.5p3"
                                       : "whole";
}

bool log_decisions = false;

struct Result {
    // Fresh pictures a second after the first second of motion (once a mode
    // that needs a second to be told is in force).
    double late_fps{};
    // Input to the Viewer showing it (or a later picture): one-way input,
    // the host's capture wait, encode, the link and decode.
    double in_show_p50_ms{};
    double in_show_max_ms{};
    // The same until the whole picture is there: what is on the screen is that
    // capture or a later one, not the first part of it.
    double whole_p50_ms{};
    double whole_max_ms{};
    // How long the screen showed parts of two pictures, the longest time of
    // it, and how many times it was shown such a picture.
    double torn_ms{};
    double torn_longest_ms{};
    std::uint64_t torn{};
    double fresh_fps{};
    double latency_p50_ms{};
    double latency_p95_ms{};
    double latency_max_ms{};
    double psnr_mean{};
    double psnr_min{};
    std::optional<double> exact_after_ms;  // from the last motion capture
    std::optional<double> text_after_ms;   // the text window exact, from the same
    // Typing: each keystroke's capture to its exact commit; never if any
    // keystroke was not exact by the end.
    double key_p50_ms{};
    double key_max_ms{};
    bool key_never{};
    double megabytes{};
    double video_megabytes{};
    // Objects: surface copies and coarse blocks sent.
    std::uint64_t copies{};
    std::uint64_t coarse{};
    std::uint64_t snapshot_cancels{};
    double host_ms_per_pass{};
};

double percentile(std::vector<double> values, const double p) {
    if (values.empty()) return 0.0;
    std::ranges::sort(values);
    return values[std::min(values.size() - 1, static_cast<std::size_t>(p * static_cast<double>(values.size())))];
}

double luma_psnr(const std::vector<std::uint8_t>& expected, const win::WindowsNv12Frame& picture) {
    double squared{};
    for (std::uint32_t y = 0; y < picture.height; ++y) {
        const auto* a = expected.data() + static_cast<std::size_t>(y) * picture.width;
        const auto* b = reinterpret_cast<const std::uint8_t*>(picture.nv12.data()) +
                        static_cast<std::size_t>(y) * picture.row_stride;
        for (std::uint32_t x = 0; x < picture.width; ++x) {
            const double d = static_cast<double>(a[x]) - b[x];
            squared += d * d;
        }
    }
    if (squared == 0.0) return 99.0;
    return 10.0 * std::log10(255.0 * 255.0 * picture.width * picture.height / squared);
}

using Wall = std::chrono::steady_clock;
std::uint64_t wall_us(const Wall::time_point since) {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(Wall::now() - since).count());
}

// The time this thread itself worked: other programs that keep this PC busy
// are not the host's or the Viewer's work. Not for the graphics card or the
// decoder's threads, which this thread waits for.
// "wall": all the time that passed instead, as on a PC that is busy.
bool wall_clock = false;

std::uint64_t worked_us() {
    if (wall_clock) return wall_us({});
    const auto cycles = [] {
        ULONG64 value{};
        QueryThreadCycleTime(GetCurrentThread(), &value);
        return value;
    };
    static const double cycles_per_us = [&] {
        double best{};
        for (int i = 0; i < 40; ++i) {
            const auto started = Wall::now();
            const auto before = cycles();
            while (wall_us(started) < 500U) {}
            const auto spent = cycles() - before;
            best = std::max(best, static_cast<double>(spent) / static_cast<double>(wall_us(started)));
        }
        return best;
    }();
    return static_cast<std::uint64_t>(static_cast<double>(cycles()) / cycles_per_us);
}

// What the host computes in a pass moves the clock before each message it
// writes, not only at the end of the pass: a message cannot leave before it
// was made.
class ComputeClock {
public:
    explicit ComputeClock(std::uint64_t& clock) : clock_(clock) {}
    void start() { since_ = worked_us(), running_ = true, total_ = 0; }
    void stop() { sync(), running_ = false; }
    void sync() {
        if (!running_) return;
        const auto at = worked_us();
        const auto us = at - since_;
        since_ = at;
        clock_ += us;
        total_ += us;
    }
    // Waited for the graphics card: all of that time.
    void waited(const Wall::time_point since, const std::uint64_t worked_before) {
        const auto all = wall_us(since), own = worked_us() - worked_before;
        if (!running_ || all <= own) return;
        clock_ += all - own;
        total_ += all - own;
    }
    [[nodiscard]] std::uint64_t total() const { return total_; }

private:
    std::uint64_t& clock_;
    std::uint64_t since_{};
    bool running_{};
    std::uint64_t total_{};
};

class TimedEncoder final : public rwn::desktop::VideoEncoder {
public:
    TimedEncoder(std::unique_ptr<rwn::desktop::VideoEncoder> inner, ComputeClock& compute)
        : inner_(std::move(inner)), compute_(compute) {}
    rwn::desktop::VideoFrame encode(const RawFrame& frame, const rwn::desktop::VideoSettings& settings,
                                    const bool force_keyframe) override {
        const auto started = Wall::now();
        const auto worked = worked_us();
        auto unit = inner_->encode(frame, settings, force_keyframe);
        compute_.waited(started, worked);
        return unit;
    }

private:
    std::unique_ptr<rwn::desktop::VideoEncoder> inner_;
    ComputeClock& compute_;
};

class TimedWire final : public rwn::desktop::HybridVisualWire {
public:
    TimedWire(rwn::desktop::HybridVisualWire& wire, ComputeClock& compute) : wire_(wire), compute_(compute) {}
    void write(const VisualMessageType type, const std::uint8_t flags, const std::uint64_t epoch,
               const std::uint64_t frame_id, const std::uint64_t captured_at_us,
               const std::span<const std::byte> payload, const bool flush) override {
        compute_.sync();
        wire_.write(type, flags, epoch, frame_id, captured_at_us, payload, flush);
    }
    void flush() override { wire_.flush(); }

private:
    rwn::desktop::HybridVisualWire& wire_;
    ComputeClock& compute_;
};

Result run(Desk& desk, const Scene& scene, const Link& link_shape, const VideoCodec codec, const Version version) {
    const bool progressive = version != Version::v033;
    std::uint64_t clock = 1'000'000;
    rwn::test::SimulatedLink link(link_shape.shape, clock);
    ComputeClock compute(clock);
    TimedWire wire(link, compute);
    // The Viewer decodes one message after the other.
    std::uint64_t viewer_free_us{};
    ModelViewer viewer(true, codec);
    // Before 0.5 the encoder ran at 30 fps and no input reached the stream.
    rwn::preview::WindowsVideoTuning tuning;
    const bool paced = version >= Version::v05p1;
    if (!paced) tuning.maximum_frames_per_second = tuning.frames_per_second;
    // "log": what the host decided, and when.
    const auto report = [&](const rwn::desktop::HybridReportKind, const std::string_view text) {
        std::fprintf(stderr, "%9.1f ms  %.*s\n", static_cast<double>(clock) / 1000.0, static_cast<int>(text.size()),
                     text.data());
    };
    rwn::preview::WindowsHybridVisualStream stream(
        wire, 1, [&] { compute.sync(); return clock; },
        log_decisions ? rwn::preview::WindowsHybridVisualStream::Report(report)
                      : rwn::preview::WindowsHybridVisualStream::Report{},
        tuning);
    std::deque<std::uint64_t> pending_inputs;
    std::vector<double> in_show;
    std::deque<std::uint64_t> pending_whole;
    std::vector<double> whole;
    stream.use_video(
        [codec, &compute](const rwn::desktop::VideoSettings& settings) -> std::unique_ptr<rwn::desktop::VideoEncoder> {
            return std::make_unique<TimedEncoder>(
                std::make_unique<win::WindowsMediaFoundationH264Encoder>(
                    settings, win::WindowsH264EncoderOptions{.allow_hardware = true,
                                                             .allow_software = codec == VideoCodec::h264,
                                                             .codec = codec}),
                compute);
        },
        codec);
    if (version >= Version::v05p2) {
        viewer.progressive = true;
        viewer.objects = true;
        stream.use_objects();
        if (version >= Version::v05p3) {
            viewer.coded = true;
            stream.use_coded();
        }
        if (version == Version::whole) stream.use_whole_pictures();
    } else if (progressive) {
        viewer.progressive = true;
        stream.use_progressive();
    }

    // What the Viewer applied and has not shown yet: shown at the end of each
    // read batch, or once the picture is whole.
    const bool whole_pictures = version == Version::whole;
    rwn::viewer::PictureHold hold(true);
    struct Unshown {
        std::uint64_t at_us{};
        std::uint64_t captured_at_us{};
        bool exact{};
    };
    std::optional<Unshown> unshown;
    Screen screen;
    viewer.capture_at = [&](const std::uint64_t at) { return screen.capture_at(at); };

    // Luma of every capture, by its capture time, for quality.
    std::map<std::uint64_t, std::vector<std::uint8_t>> luma;
    std::map<std::uint64_t, double> first_psnr;
    viewer.on_picture = [&](const win::WindowsNv12Frame& picture) {
        if (first_psnr.contains(picture.captured_at_us)) return;
        if (const auto found = luma.find(picture.captured_at_us); found != luma.end())
            first_psnr[picture.captured_at_us] = luma_psnr(found->second, picture);
    };

    // The still picture first, until the Viewer shows it exactly (a desktop
    // sat still before anyone scrolls it), at least settle_us, at most
    // settle_limit_us.
    const std::uint64_t settle_us = 1'500'000;
    const std::uint64_t settle_limit_us = 15'000'000;
    const std::uint64_t first_us = clock;
    // After the motion: long enough for the slowest target (4.5 s on a relay).
    const std::uint64_t quiet_us = 6'000'000;
    const std::uint64_t interval_us = 1'000'000U / scene.capture_hz;
    std::uint64_t motion_start = std::numeric_limits<std::uint64_t>::max() / 4U;
    std::uint64_t motion_end = motion_start + scene.motion_ms * 1000ULL;
    std::uint64_t end = motion_end + quiet_us;
    RawFrame still_picture;
    const auto steps = static_cast<std::uint32_t>(scene.motion_ms * 1000ULL / interval_us);

    std::uint32_t next_step = 0;  // 0: the still picture
    std::uint64_t last_motion_capture_us{};
    RawFrame final_picture;
    std::vector<double> latencies;
    std::map<std::uint64_t, bool> seen_capture;
    std::uint64_t fresh_in_motion{};
    std::uint64_t fresh_late{};
    std::uint64_t bytes_at_start{}, video_bytes_at_start{};
    std::uint64_t host_us{}, passes{};
    std::optional<double> exact_after_ms;
    bool measuring = false;
    std::uint64_t last_commit_arrival_us{};
    std::optional<double> text_after_ms;
    // Typing: each keystroke's capture time and its typed line (the bottom
    // line of the window, packed); a keystroke counts once the Viewer shows
    // that line, or a later one, exactly.
    struct Key {
        std::uint64_t at{};
        std::vector<std::byte> line;
    };
    constexpr std::uint32_t line_x = 310, line_y = 826, line_w = 1080, line_h = 28;
    const auto typed_line = [&](const RawFrame& frame) {
        std::vector<std::byte> line(static_cast<std::size_t>(line_w) * line_h * 4U);
        for (std::uint32_t row = 0; row < line_h; ++row)
            std::memcpy(line.data() + static_cast<std::size_t>(row) * line_w * 4U,
                        frame.bgra.data() + (static_cast<std::size_t>(line_y + row) * width + line_x) * 4U, line_w * 4U);
        return line;
    };
    std::vector<Key> keystrokes;
    std::vector<std::byte> last_typed_line;
    std::vector<double> key_ms;
    std::uint64_t last_exact_arrival_us{};
    const bool typing = std::string_view(scene.name) == "typing";

    // What the Viewer has applied goes on the screen at `at_us`.
    const auto present = [&](const std::uint64_t at_us) {
        const auto what = *std::exchange(unshown, std::nullopt);
        const auto one = screen.present(at_us);
        if (what.exact) {
            if (!text_after_ms && last_motion_capture_us != 0 && next_step > steps) {
                if (const auto rect = scene.text(steps);
                    rect && viewer.region_shows(final_picture, (*rect)[0], (*rect)[1], (*rect)[2], (*rect)[3]))
                    text_after_ms = static_cast<double>(at_us - last_motion_capture_us) / 1000.0;
            }
            last_exact_arrival_us = at_us;
        }
        if (typing && what.exact && !keystrokes.empty()) {
            for (auto newest = keystrokes.size(); newest-- > 0;) {
                if (!viewer.region_equals(keystrokes[newest].line, line_x, line_y, line_w, line_h)) continue;
                for (std::size_t k = 0; k <= newest; ++k) {
                    const auto at = keystrokes[k].at;
                    key_ms.push_back(static_cast<double>(at_us - at) / 1000.0);
                    // A keystroke shown exactly is a new picture shown.
                    if (measuring && !seen_capture[at]) {
                        seen_capture[at] = true;
                        latencies.push_back(static_cast<double>(at_us - at) / 1000.0);
                        if (at <= motion_end) ++fresh_in_motion;
                    }
                }
                keystrokes.erase(keystrokes.begin(), keystrokes.begin() + static_cast<std::ptrdiff_t>(newest + 1));
                break;
            }
        }
        const auto since_input = [&](const std::uint64_t input) {
            return static_cast<double>(at_us - input + link_shape.shape.round_trip_us / 2U) / 1000.0;
        };
        while (one && !pending_whole.empty() && pending_whole.front() <= *one) {
            whole.push_back(since_input(pending_whole.front()));
            pending_whole.pop_front();
        }
        while (!pending_inputs.empty() && pending_inputs.front() <= what.captured_at_us) {
            in_show.push_back(since_input(pending_inputs.front()));
            pending_inputs.pop_front();
        }
        if (measuring && what.captured_at_us >= motion_start && !seen_capture[what.captured_at_us]) {
            seen_capture[what.captured_at_us] = true;
            latencies.push_back(static_cast<double>(at_us - what.captured_at_us) / 1000.0);
            if (what.captured_at_us <= motion_end) ++fresh_in_motion;
            if (what.captured_at_us >= motion_start + 1'000'000U && what.captured_at_us <= motion_end) ++fresh_late;
        }
    };

    while (clock < end) {
        const auto tick = clock;
        // What has arrived at the Viewer by now.
        link.deliver([&](const rwn::test::LinkMessage& message) {
            // Anything else after patches: they are shown first (or, not whole,
            // never).
            if (message.type == VisualMessageType::state_reset && unshown) {
                if (whole_pictures) unshown.reset();
                else present(unshown->at_us);
                hold.dropped();
            }
            const bool video = message.type == VisualMessageType::h264_access_unit ||
                               message.type == VisualMessageType::h265_access_unit;
            const auto started = Wall::now();
            const auto worked = worked_us();
            viewer.write(message.type, message.flags, message.epoch, message.frame_id, message.captured_at_us,
                         message.payload, true);
            const auto decode_us = video ? wall_us(started) : worked_us() - worked;
            screen.applied(viewer);
            const auto ready_us = std::max(viewer_free_us, message.arrives_at_us);
            viewer_free_us = ready_us + decode_us;
            if (measuring && decode_us > 200'000U)
                std::fprintf(stderr, "disturbed: one decode took %llu ms\n", static_cast<unsigned long long>(decode_us / 1000U));
            // On screen: a commit only checks what is already there.
            const auto shown_us = message.type == VisualMessageType::frame_commit ? ready_us : viewer_free_us;
            if (auto ack = viewer.take_ack()) {
                auto done = message;
                done.arrives_at_us = viewer_free_us;
                link.send_back(*ack, done);
            }
            if (progressive) link.send_receipt(viewer.bytes, message);
            const bool exact_step = message.type == VisualMessageType::frame_commit ||
                                    message.type == VisualMessageType::lz4_rect ||
                                    message.type == VisualMessageType::exact_restore ||
                                    message.type == VisualMessageType::surface_copy ||
                                    message.type == VisualMessageType::lz4_coarse_rect ||
                                    message.type == VisualMessageType::pixel_batch;
            // A capture is on screen when its first video unit, its exact commit
            // or a progressive step of it arrives (and is decoded).
            if (video || exact_step)
                unshown = Unshown{shown_us, message.captured_at_us, exact_step || (unshown && unshown->exact)};
            if (video || message.type == VisualMessageType::frame_commit ||
                (whole_pictures && exact_step && (message.flags & rwn::desktop::visual_flag_frame_final) != 0U)) {
                present(shown_us);
                hold.shown(shown_us);
            } else if (exact_step) {
                hold.applied(shown_us);
            }
            if (message.type == VisualMessageType::frame_commit) last_commit_arrival_us = shown_us;
            if (message.type == VisualMessageType::frame_commit && !exact_after_ms && last_motion_capture_us != 0 &&
                next_step > steps && viewer.shows_exact(final_picture))
                exact_after_ms = static_cast<double>(shown_us - last_motion_capture_us) / 1000.0;
        });
        // The read batch ends: the Viewer shows each as it lands, or parts that
        // waited long enough.
        if (unshown && !whole_pictures) {
            present(unshown->at_us);
        } else if (unshown && hold.due(clock)) {
            present(clock);
            hold.given_up(clock);
        }
        if (motion_start > clock && next_step == 1 && clock - first_us >= settle_us &&
            (viewer.shows_exact(still_picture) || clock - first_us >= settle_limit_us)) {
            motion_start = clock;
            motion_end = motion_start + scene.motion_ms * 1000ULL;
            end = motion_end + quiet_us;
        }
        // The latest capture that is due (a host that fell behind skips the
        // ones in between, as DXGI hands over only the latest picture).
        std::optional<RawFrame> capture;
        if (next_step == 0 || (clock >= motion_start && next_step <= steps)) {
            std::uint32_t step = next_step;
            if (next_step > 0) {
                const auto due = static_cast<std::uint32_t>((clock - motion_start) / interval_us) + 1U;
                step = std::min(due, steps);
                if (step < next_step) step = 0;
            }
            if (next_step == 0 || step >= next_step) {
                if (next_step == 1 && !measuring) {
                    measuring = true;
                    screen.counting = true;
                    bytes_at_start = link.bytes_written;
                    video_bytes_at_start = stream.counters().video_bytes;
                }
                auto frame = scene.picture(desk, step);
                frame.frame_id = clock;
                frame.captured_at_us = clock;
                // As the host sends it: opaque.
                screen.captured(clock, frame);
                const auto nv12 = win::convert_bgra_to_nv12_bt709(frame);
                luma[clock].assign(reinterpret_cast<const std::uint8_t*>(nv12.data()),
                                   reinterpret_cast<const std::uint8_t*>(nv12.data()) +
                                       static_cast<std::size_t>(width) * height);
                if (step > 0) last_motion_capture_us = clock;
                if (step > 0) {
                    bool any = false;
                    for (auto s = std::max<std::uint32_t>(next_step, 1U); s <= step; ++s)
                        for (const auto& [kind, pressed] : step_inputs(scene.input, s, steps)) {
                            any = true;
                            if (paced) stream.note_input(kind, pressed, clock);
                        }
                    if (any && measuring) {
                        pending_inputs.push_back(clock);
                        pending_whole.push_back(clock);
                    }
                }
                // After the button went down: the pointer moves the window.
                if (version >= Version::v05p2 && scene.pointer)
                    if (const auto at = scene.pointer(step)) stream.note_pointer(at->first, at->second);
                if (step > 0 && typing) {
                    // A typed space draws nothing: the keystroke before it stands.
                    auto line = typed_line(frame);
                    if (line != last_typed_line) {
                        last_typed_line = line;
                        keystrokes.push_back({clock, std::move(line)});
                    }
                }
                if (step == 0) still_picture = frame;
                final_picture = frame;
                capture = std::move(frame);
                next_step = step + 1;
            }
        }
        // Old luma is not needed any more.
        while (!luma.empty() && luma.begin()->first + 3'000'000 < clock) luma.erase(luma.begin());
        compute.start();
        stream.pass(std::move(capture), false, link.take_ack(), progressive ? link.take_receipt() : std::nullopt);
        compute.stop();
        host_us += compute.total();
        ++passes;
        if (measuring && compute.total() > 200'000U)
            std::fprintf(stderr, "disturbed: one host pass took %llu ms\n",
                         static_cast<unsigned long long>(compute.total() / 1000U));
        clock = std::max(clock, tick + 1'000);
    }

    // The last capture may equal the one before it (a typed space): then the
    // commit that made the picture exact came before it.
    if (!exact_after_ms && viewer.shows_exact(final_picture) && last_commit_arrival_us != 0)
        exact_after_ms = last_commit_arrival_us > last_motion_capture_us
                             ? static_cast<double>(last_commit_arrival_us - last_motion_capture_us) / 1000.0
                             : 0.0;
    if (!text_after_ms && last_motion_capture_us != 0 && last_exact_arrival_us != 0) {
        if (const auto rect = scene.text(steps);
            rect && viewer.region_shows(final_picture, (*rect)[0], (*rect)[1], (*rect)[2], (*rect)[3]))
            text_after_ms = last_exact_arrival_us > last_motion_capture_us
                                ? static_cast<double>(last_exact_arrival_us - last_motion_capture_us) / 1000.0
                                : 0.0;
    }
    screen.finish(clock);
    Result result;
    result.torn = screen.torn;
    result.torn_ms = static_cast<double>(screen.torn_us) / 1000.0;
    result.torn_longest_ms = static_cast<double>(screen.longest_us) / 1000.0;
    const auto motion_seconds = scene.motion_ms / 1000.0;
    result.fresh_fps = static_cast<double>(fresh_in_motion) / motion_seconds;
    result.late_fps = motion_seconds > 1.0 ? static_cast<double>(fresh_late) / (motion_seconds - 1.0) : 0.0;
    result.latency_p50_ms = percentile(latencies, 0.5);
    result.latency_p95_ms = percentile(latencies, 0.95);
    result.latency_max_ms = latencies.empty() ? 0.0 : *std::ranges::max_element(latencies);
    double sum{}, minimum{99.0};
    for (const auto& [at, value] : first_psnr) {
        if (at < motion_start) continue;
        sum += value;
        minimum = std::min(minimum, value);
    }
    std::size_t counted{};
    for (const auto& [at, value] : first_psnr) counted += at >= motion_start ? 1U : 0U;
    result.psnr_mean = counted == 0 ? 0.0 : sum / static_cast<double>(counted);
    result.psnr_min = counted == 0 ? 0.0 : minimum;
    result.exact_after_ms = exact_after_ms;
    result.text_after_ms = text_after_ms;
    result.key_p50_ms = percentile(key_ms, 0.5);
    result.key_max_ms = key_ms.empty() ? 0.0 : *std::ranges::max_element(key_ms);
    result.key_never = !keystrokes.empty();
    result.in_show_p50_ms = percentile(in_show, 0.5);
    result.in_show_max_ms = in_show.empty() ? 0.0 : *std::ranges::max_element(in_show);
    result.whole_p50_ms = percentile(whole, 0.5);
    result.whole_max_ms = whole.empty() ? 0.0 : *std::ranges::max_element(whole);
    result.megabytes = static_cast<double>(link.bytes_written - bytes_at_start) / 1e6;
    result.video_megabytes = static_cast<double>(stream.counters().video_bytes - video_bytes_at_start) / 1e6;
    result.copies = stream.controller().metrics().surface_copies;
    result.coarse = stream.controller().metrics().coarse_blocks;
    result.snapshot_cancels = stream.controller().metrics().snapshot_cancels;
    result.host_ms_per_pass = passes == 0 ? 0.0 : static_cast<double>(host_us) / 1000.0 / static_cast<double>(passes);
    return result;
}

const char* codec_name(const VideoCodec codec) { return codec == VideoCodec::hevc ? "H.265" : "H.264"; }

}  // namespace

int main(int argc, char** argv) {
    std::vector<VideoCodec> codecs{VideoCodec::h264, VideoCodec::hevc};
    std::vector<Version> versions{Version::v033, Version::v04, Version::v05p1};
    std::string only_scene, only_link;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "h264") codecs = {VideoCodec::h264};
        else if (arg == "h265") codecs = {VideoCodec::hevc};
        else if (arg == "old") versions = {Version::v033};
        else if (arg == "new") versions = {Version::v04};
        else if (arg == "p1") versions = {Version::v04, Version::v05p1};
        else if (arg == "p2") versions = {Version::v04, Version::v05p2};
        else if (arg == "p3") versions = {Version::v05p2, Version::v05p3};
        else if (arg == "coded") versions = {Version::v05p3};
        else if (arg == "whole") versions = {Version::v05p3, Version::whole};
        else if (arg == "whole-only") versions = {Version::whole};
        else if (arg == "log") log_decisions = true;
        else if (arg == "wall") wall_clock = true;
        else if (arg == "LAN" || arg == "direct" || arg == "relay") only_link = arg;
        else only_scene = arg;
    }
    if (std::ranges::find(codecs, VideoCodec::hevc) != codecs.end() &&
        (!win::windows_hardware_video_encoder_available(VideoCodec::hevc) ||
         !win::windows_video_decoder_available(VideoCodec::hevc))) {
        std::cout << "no hardware H.265 encoder or no H.265 decoder here\n";
        return 77;
    }
    Desk desk;
    std::printf("%-10s %-16s %-6s %-5s %6s %5s %22s %15s %15s %18s %12s %9s %9s %14s %8s %8s %7s %7s %7s\n", "scene", "link", "codec", "ver",
                "fps", "late", "latency p50/p95/max ms", "in-show p50/max", "whole p50/max", "torn ms/max/times", "PSNR mean/min", "exact ms", "text ms",
                "key p50/max ms", "MB", "videoMB", "copies", "coarse", "host ms");
    for (const auto& scene : scenes()) {
        if (!only_scene.empty() && only_scene != scene.name) continue;
        for (const auto& link : links()) {
            if (!only_link.empty() && !std::string_view(link.name).starts_with(only_link)) continue;
            for (const auto codec : codecs) for (const auto version : versions) {
                try {
                    const auto r = run(desk, scene, link, codec, version);
                    const auto ms = [](const std::optional<double>& value) {
                        char text[16];
                        if (value) std::snprintf(text, sizeof text, "%.0f", *value);
                        else std::snprintf(text, sizeof text, "never");
                        return std::string(text);
                    };
                    char keys[32] = "-";
                    if (std::string_view(scene.name) == "typing")
                        std::snprintf(keys, sizeof keys, "%.0f/%s", r.key_p50_ms,
                                      r.key_never ? "never" : std::to_string(static_cast<int>(r.key_max_ms + 0.5)).c_str());
                    std::printf("%-10s %-16s %-6s %-5s %6.1f %5.1f %8.0f/%5.0f/%6.0f %9.0f/%5.0f %9.0f/%5.0f %7.0f/%5.0f/%4llu %6.1f/%5.1f %9s %9s %14s %8.2f %8.2f %7llu %7llu %7.2f\n",
                                scene.name, link.name, codec_name(codec), version_name(version), r.fresh_fps, r.late_fps,
                                r.latency_p50_ms, r.latency_p95_ms, r.latency_max_ms, r.in_show_p50_ms,
                                r.in_show_max_ms, r.whole_p50_ms, r.whole_max_ms, r.torn_ms, r.torn_longest_ms,
                                static_cast<unsigned long long>(r.torn), r.psnr_mean, r.psnr_min,
                                ms(r.exact_after_ms).c_str(), ms(r.text_after_ms).c_str(), keys, r.megabytes,
                                r.video_megabytes, static_cast<unsigned long long>(r.copies),
                                static_cast<unsigned long long>(r.coarse), r.host_ms_per_pass);
                    std::fflush(stdout);
                } catch (const std::exception& error) {
                    std::printf("%-10s %-16s %-6s %-5s FAILED: %s\n", scene.name, link.name, codec_name(codec),
                                version_name(version), error.what());
                }
            }
        }
    }
    return 0;
}

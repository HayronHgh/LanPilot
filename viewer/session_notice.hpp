#pragma once

#include "ui/ui_kit.hpp"

#include <windows.h>

#include <chrono>
#include <optional>
#include <string>
#include <string_view>

namespace rwn::viewer {

// The card a message takes at this scale: it wraps within `maximum_width` px.
[[nodiscard]] SIZE session_notice_size(std::wstring_view text, ui::Scale scale, int maximum_width);
void paint_session_notice(HDC dc, const RECT& card, std::wstring_view text, ui::Scale scale);
// Over the last picture until the next attempt. `refused`: the other computer
// is there but has let none in for a while, so what helps comes first.
[[nodiscard]] std::wstring reconnecting_notice(unsigned attempt, bool refused);

// One message over the remote picture: the connection is being made again, a
// click resumes control. It is a window of its own, owned by the viewer's,
// because the picture covers whatever that one paints. It takes no click and
// no focus, moves with the viewer's window and goes away with it. For the
// window's thread only.
class SessionNotice {
public:
    SessionNotice() = default;
    ~SessionNotice() { hide(); }
    SessionNotice(const SessionNotice&) = delete;
    SessionNotice& operator=(const SessionNotice&) = delete;

    // Stays for `stay`, or until the next show() or hide(). Nothing appears
    // over a viewer window that is not shown itself.
    void show(HWND viewer, std::wstring text, std::optional<std::chrono::milliseconds> stay = std::nullopt);
    void hide() noexcept;
    // What it says; empty when hidden.
    [[nodiscard]] const std::wstring& text() const noexcept { return text_; }
    [[nodiscard]] HWND window() const noexcept { return window_; }

    // The viewer's window moved, changed size or was restored.
    static void follow(HWND viewer) noexcept;

private:
    static LRESULT CALLBACK procedure(HWND window, UINT message, WPARAM wparam, LPARAM lparam);
    void place() noexcept;

    HWND window_{};
    HWND viewer_{};
    std::wstring text_;
};

}  // namespace rwn::viewer

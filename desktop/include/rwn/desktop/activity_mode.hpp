#pragma once

// What the person at the Viewer is doing, told from the input the host
// receives and from how the picture changes (shared by the Windows and Mac
// hosts):
//   work      the default: changes get exact pixels as soon as they settle;
//   rapid     input, and every frame a large change for a second (a game):
//             video only, as fast as the link allows;
//   playback  no key, mouse button or wheel for a second while video keeps
//             coming (a film): smooth rather than prompt.
// Pointer moves alone are not input: moving the mouse over a film must not
// end playback. A key, mouse button or wheel ends it at once.

#include "rwn/desktop/desktop.hpp"

#include <cstdint>
#include <deque>
#include <vector>
#include <string_view>

namespace rwn::desktop {

enum class ActivityMode : std::uint8_t { work = 0, rapid = 1, playback = 2 };

[[nodiscard]] std::string_view activity_mode_name(ActivityMode mode) noexcept;

class ActivityClassifier {
public:
    static constexpr std::uint64_t input_window_us = 1'000'000U;
    static constexpr std::uint64_t change_window_us = 1'000'000U;
    // Large frames within change_window_us that make the change continuous.
    static constexpr std::uint32_t continuous_frames = 20;
    // A longer pause between large frames ends a run.
    static constexpr std::uint64_t run_gap_us = 200'000U;

    // `code`: the key or button (InputEvent::value_a); a repeated down of a
    // held one changes nothing.
    void input(InputKind kind, bool pressed, std::uint64_t at_us, std::uint32_t code = 0);
    // The Viewer released everything (it lost focus): nothing is held.
    void release_all(std::uint64_t at_us) noexcept;
    // One captured frame: a large change (sent as video) or not.
    void frame(bool large_change, std::uint64_t at_us);
    [[nodiscard]] ActivityMode mode(std::uint64_t now_us) const noexcept;
    // A mouse button or key held, or a discrete input within input_window_us.
    [[nodiscard]] bool input_active(std::uint64_t now_us) const noexcept;
    // A mouse button held (a drag, when the pointer moves).
    [[nodiscard]] bool button_held() const noexcept { return !held_buttons_.empty(); }
    // A key down, a text commit, a wheel, or a mouse button down or up.
    [[nodiscard]] static bool discrete(InputKind kind, bool pressed) noexcept;

private:
    [[nodiscard]] bool continuous(std::uint64_t now_us) const noexcept;

    // The buttons and keys held now, by code.
    // At most max_held of each: no more keys than hands (more are ignored).
    static constexpr std::size_t max_held = 32;
    std::vector<std::uint32_t> held_buttons_;
    std::vector<std::uint32_t> held_keys_;
    bool any_input_{};
    std::uint64_t last_input_us_{};
    std::deque<std::uint64_t> large_;
    // When the current run of large frames began (no small frame, no gap).
    std::uint64_t run_started_us_{};
    bool any_small_{};
    std::uint64_t last_small_us_{};
    std::uint64_t newest_frame_us_{};
};

// The link has room for more video: capacity x 8 >= bitrate x 2.5. A
// capacity of 0 is unknown (no room).
[[nodiscard]] bool link_has_room(std::uint64_t capacity_bytes_per_second, std::uint32_t bitrate_kbps) noexcept;
// The video frame rate: 60 when the link has room and someone is watching
// or operating (rapid, playback, or work with input active), else 30.
[[nodiscard]] std::uint32_t paced_frames_per_second(ActivityMode mode, bool input_active,
                                                    std::uint64_t capacity_bytes_per_second,
                                                    std::uint32_t bitrate_kbps) noexcept;

}  // namespace rwn::desktop

#include "rwn/desktop/activity_mode.hpp"

#include <algorithm>

namespace rwn::desktop {
namespace {

// now - then, or 0 when then is later (timestamps from another thread).
std::uint64_t since(const std::uint64_t now_us, const std::uint64_t then_us) noexcept {
    return now_us > then_us ? now_us - then_us : 0U;
}

// Holds `code` on a down (once, whatever the repeats) and lets it go on an up.
void hold(std::vector<std::uint32_t>& held, const std::uint32_t code, const bool pressed, const std::size_t limit) {
    const auto found = std::ranges::find(held, code);
    if (pressed && found == held.end() && held.size() < limit) held.push_back(code);
    else if (!pressed && found != held.end()) held.erase(found);
}

}  // namespace

std::string_view activity_mode_name(const ActivityMode mode) noexcept {
    switch (mode) {
    case ActivityMode::work:
        return "work";
    case ActivityMode::rapid:
        return "rapid";
    case ActivityMode::playback:
        return "playback";
    }
    return "work";
}

bool ActivityClassifier::discrete(const InputKind kind, const bool pressed) noexcept {
    switch (kind) {
    case InputKind::raw_key:
        return pressed;
    case InputKind::text_commit:
    case InputKind::vertical_wheel:
    case InputKind::horizontal_wheel:
    case InputKind::pointer_button:
        return true;
    case InputKind::pointer_move:
        return false;
    }
    return false;
}

void ActivityClassifier::input(const InputKind kind, const bool pressed, const std::uint64_t at_us,
                               const std::uint32_t code) {
    if (kind == InputKind::pointer_button) hold(held_buttons_, code, pressed, max_held);
    else if (kind == InputKind::raw_key) hold(held_keys_, code, pressed, max_held);
    if (!discrete(kind, pressed)) return;
    if (!any_input_ || at_us > last_input_us_) last_input_us_ = at_us;
    any_input_ = true;
}

void ActivityClassifier::release_all(const std::uint64_t) noexcept {
    held_buttons_.clear();
    held_keys_.clear();
}

void ActivityClassifier::frame(const bool large_change, const std::uint64_t at_us) {
    if (at_us < newest_frame_us_) return;
    newest_frame_us_ = at_us;
    if (large_change) {
        if (large_.empty() || since(at_us, large_.back()) > run_gap_us || (any_small_ && last_small_us_ > large_.back()))
            run_started_us_ = at_us;
        large_.push_back(at_us);
    } else {
        any_small_ = true;
        last_small_us_ = at_us;
    }
    while (!large_.empty() && since(at_us, large_.front()) > change_window_us) large_.pop_front();
}

bool ActivityClassifier::input_active(const std::uint64_t now_us) const noexcept {
    if (!held_buttons_.empty() || !held_keys_.empty()) return true;
    return any_input_ && since(now_us, last_input_us_) <= input_window_us;
}

bool ActivityClassifier::continuous(const std::uint64_t now_us) const noexcept {
    if (any_small_ && since(now_us, last_small_us_) <= change_window_us) return false;
    std::uint32_t recent{};
    for (const auto at : large_)
        if (since(now_us, at) <= change_window_us) ++recent;
    // The newest large frame must be recent too: a stopped picture is not
    // continuous, however busy the second before it was.
    return recent >= continuous_frames && !large_.empty() && since(now_us, large_.back()) <= run_gap_us &&
           since(now_us, run_started_us_) >= change_window_us;
}

ActivityMode ActivityClassifier::mode(const std::uint64_t now_us) const noexcept {
    if (!continuous(now_us)) return ActivityMode::work;
    return input_active(now_us) ? ActivityMode::rapid : ActivityMode::playback;
}

bool link_has_room(const std::uint64_t capacity_bytes_per_second, const std::uint32_t bitrate_kbps) noexcept {
    // capacity x 8 >= bitrate x 1000 x 2.5
    return capacity_bytes_per_second != 0 &&
           capacity_bytes_per_second * 8U * 2U >= static_cast<std::uint64_t>(bitrate_kbps) * 1000U * 5U;
}

std::uint32_t paced_frames_per_second(const ActivityMode mode, const bool input_active,
                                      const std::uint64_t capacity_bytes_per_second,
                                      const std::uint32_t bitrate_kbps) noexcept {
    if (mode == ActivityMode::work && !input_active) return 30;
    return link_has_room(capacity_bytes_per_second, bitrate_kbps) ? 60 : 30;
}

}  // namespace rwn::desktop

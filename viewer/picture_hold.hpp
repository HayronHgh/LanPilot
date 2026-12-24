#pragma once
// When the Viewer shows a patched picture. Its parts arrive one message after
// the other; shown as they come they are the new picture over the one before
// it (torn). They wait here until the host says that the picture is whole
// (visual_flag_frame_final on the message that completes it) or commits it,
// but never longer than the limit: a link that needs more is better shown
// working than standing still.
//
// Apart from the compositor, on its clock (microseconds).

#include <algorithm>
#include <cstdint>
#include <optional>
#include <utility>

namespace rwn::viewer {

class PictureHold {
public:
    static constexpr std::uint64_t marked_limit_us = 250'000U;
    // A host from before the mark (0.4.0 to 0.4.2) only commits: most of its
    // pictures are there within this, and typing over a slow link must not
    // wait for more.
    static constexpr std::uint64_t unmarked_limit_us = 30'000U;

    explicit PictureHold(const bool marked) noexcept
        : marked_(marked), limit_us_(marked ? marked_limit_us : unmarked_limit_us) {}

    // Parts were applied that are not shown yet.
    void applied(const std::uint64_t now_us) noexcept {
        if (!since_us_) since_us_ = now_us;
    }
    [[nodiscard]] bool holding() const noexcept { return since_us_.has_value(); }
    // They have waited long enough: show them as they are.
    [[nodiscard]] bool due(const std::uint64_t now_us) const noexcept {
        return since_us_ && now_us >= *since_us_ && now_us - *since_us_ >= limit_us_;
    }
    // The whole picture is on the screen.
    void shown(const std::uint64_t now_us) noexcept {
        ++counts_.whole;
        end(now_us);
    }
    // What there is of it is on the screen (due).
    void given_up(const std::uint64_t now_us) noexcept {
        ++counts_.unfinished;
        end(now_us);
    }
    // The host starts the picture over while parts of it wait. Are they shown
    // first? One that marks its pictures does it to go to video, and the
    // video's picture comes next. An older one without video may start over
    // again and again, sooner than the limit, for as long as more changes than
    // the connection carries: waiting on, the picture stood still until the
    // motion ended.
    [[nodiscard]] bool shown_on_reset() const noexcept { return !marked_ && holding(); }
    // Another picture takes over; the parts are never shown.
    void dropped() noexcept { since_us_.reset(); }

    // Since the last call, for the log.
    struct Counts {
        std::uint64_t whole{};
        std::uint64_t unfinished{};
        std::uint64_t longest_us{};
    };
    [[nodiscard]] Counts take_counts() noexcept { return std::exchange(counts_, {}); }

private:
    void end(const std::uint64_t now_us) noexcept {
        if (since_us_ && now_us > *since_us_) counts_.longest_us = std::max(counts_.longest_us, now_us - *since_us_);
        since_us_.reset();
    }

    bool marked_;
    std::uint64_t limit_us_;
    std::optional<std::uint64_t> since_us_;
    Counts counts_;
};

}  // namespace rwn::viewer

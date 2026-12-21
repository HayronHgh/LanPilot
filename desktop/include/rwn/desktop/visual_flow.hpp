#pragma once

// How many visual bytes a host may have on the way to the Viewer while it
// sends progressive patches: enough to keep the link busy (its rate x the
// round trip) plus 30 ms of queue, so a video frame or a cursor written
// after the patches waits at most about 30 ms (30 ms: measured, keystrokes during patching stay faster than
// 0.3.3 video while a relay still fills its link). Measured from the Viewer's
// visual_receipt (bytes received), the way BBR measures delivery rate:
// each receipt is compared with what had been received when the bytes it
// covers were written.

#include <cstdint>
#include <deque>
#include <utility>

namespace rwn::desktop {

class VisualFlowWindow {
public:
    static constexpr std::uint64_t minimum_budget = 64U * 1024U;
    static constexpr std::uint64_t queue_target_us = 30'000U;
    static constexpr std::uint64_t rate_window_us = 1'000'000U;
    static constexpr std::uint64_t rtt_window_us = 10'000'000U;

    // After each write: the session's total visual bytes written so far.
    void wrote(std::uint64_t total_bytes_written, std::uint64_t now_us);
    // A receipt: the Viewer's total visual bytes received. Stale ones are
    // ignored.
    void received(std::uint64_t total_bytes_received, std::uint64_t now_us);

    [[nodiscard]] std::uint64_t in_flight() const noexcept { return written_ - received_; }
    // max(64 KiB, rate x (min RTT + 30 ms)); 64 KiB while the rate is unknown.
    [[nodiscard]] std::uint64_t budget() const noexcept;
    [[nodiscard]] bool may_write() const noexcept { return in_flight() < budget(); }
    // Bytes per second, the largest delivery-rate sample of the last second
    // that was not limited by having too little to send (the last such
    // sample once they are all older); 0 unknown.
    [[nodiscard]] std::uint64_t rate_bytes_per_second() const noexcept { return rate_; }
    // The smallest round trip of the last 10 s (the last one once older);
    // 0 unknown.
    [[nodiscard]] std::uint64_t min_rtt_us() const noexcept { return min_rtt_; }

private:
    struct Mark {
        std::uint64_t total{};
        std::uint64_t at_us{};
        // The receipt state when these bytes were written.
        std::uint64_t received_then{};
        std::uint64_t receipt_at_then{};
        bool app_limited{};
    };
    void update_rate(std::uint64_t now_us) noexcept;
    void update_rtt(std::uint64_t now_us) noexcept;

    std::deque<Mark> marks_;
    std::uint64_t written_{};
    std::uint64_t received_{};
    std::uint64_t last_receipt_at_us_{};
    std::deque<std::pair<std::uint64_t, std::uint64_t>> rate_samples_;
    std::deque<std::pair<std::uint64_t, std::uint64_t>> rtt_samples_;
    std::uint64_t rate_{};
    std::uint64_t min_rtt_{};
};

}  // namespace rwn::desktop

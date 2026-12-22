#include "rwn/desktop/visual_flow.hpp"

#include <algorithm>

namespace rwn::desktop {
namespace {

constexpr std::size_t maximum_marks = 4096;

}  // namespace

std::uint64_t VisualFlowWindow::budget() const noexcept {
    if (rate_ == 0) return minimum_budget;
    // u64 holds it: a rate under 10 GB/s times a round trip under 10 s.
    const auto window = std::min<std::uint64_t>(rate_, 10'000'000'000U) *
                        (std::min<std::uint64_t>(min_rtt_, 10'000'000U) + queue_target_us) / 1'000'000U;
    return std::max(minimum_budget, window);
}

void VisualFlowWindow::wrote(const std::uint64_t total_bytes_written, const std::uint64_t now_us) {
    if (total_bytes_written <= written_) return;
    // Nothing on the way: the time since the last receipt was idle, not spent
    // on these bytes.
    if (in_flight() == 0U && last_receipt_at_us_ != 0U) last_receipt_at_us_ = now_us;
    written_ = total_bytes_written;
    // Too little on the way to measure the link with: the receipts for these
    // bytes show how fast the host wrote, not how fast the link is.
    const bool app_limited = in_flight() < budget() * 3U / 4U;
    marks_.push_back({total_bytes_written, now_us, received_, last_receipt_at_us_, app_limited});
    if (marks_.size() > maximum_marks) marks_.pop_front();
}

void VisualFlowWindow::received(const std::uint64_t total_bytes_received, const std::uint64_t now_us) {
    if (total_bytes_received <= received_ || total_bytes_received > written_) return;
    // The mark of the last byte this receipt covers.
    const Mark* covered{};
    while (!marks_.empty() && marks_.front().total <= total_bytes_received) {
        covered = &marks_.front();
        if (marks_.size() == 1 || marks_[1].total > total_bytes_received) break;
        marks_.pop_front();
    }
    if (covered != nullptr) {
        const auto mark = *covered;
        marks_.pop_front();
        if (now_us > mark.at_us) {
            rtt_samples_.emplace_back(now_us, now_us - mark.at_us);
            update_rtt(now_us);
        }
        const auto since = mark.receipt_at_then != 0 ? mark.receipt_at_then : mark.at_us;
        if (!mark.app_limited && now_us > since && total_bytes_received > mark.received_then) {
            const auto rate = static_cast<std::uint64_t>(
                static_cast<long double>(total_bytes_received - mark.received_then) * 1'000'000.0L /
                static_cast<long double>(now_us - since));
            rate_samples_.emplace_back(now_us, rate);
            update_rate(now_us);
        }
    }
    received_ = total_bytes_received;
    last_receipt_at_us_ = now_us;
}

void VisualFlowWindow::update_rate(const std::uint64_t now_us) noexcept {
    while (rate_samples_.size() > 1 && now_us - rate_samples_.front().first > rate_window_us)
        rate_samples_.pop_front();
    rate_ = 0;
    for (const auto& [at, rate] : rate_samples_) rate_ = std::max(rate_, rate);
}

void VisualFlowWindow::update_rtt(const std::uint64_t now_us) noexcept {
    while (rtt_samples_.size() > 1 && now_us - rtt_samples_.front().first > rtt_window_us)
        rtt_samples_.pop_front();
    min_rtt_ = rtt_samples_.front().second;
    for (const auto& [at, rtt] : rtt_samples_) min_rtt_ = std::min(min_rtt_, rtt);
}

}  // namespace rwn::desktop

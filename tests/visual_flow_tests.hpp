#pragma once
// The in-flight budget progressive patches use: written minus received
// bytes, capped at max(64 KiB, rate x (min RTT + 50 ms)), from the Viewer's
// receipts. Driven by a small simulated link: one queue at a fixed rate and
// a fixed one-way delay each way.
#include "rwn/desktop/visual_flow.hpp"
#include "test_support.hpp"

#include <cstdint>
#include <deque>

namespace visual_flow_tests {

using rwn::desktop::VisualFlowWindow;

// Bytes leave a queue at `rate` (bytes per second), arrive after `one_way_us`,
// and their receipt is back after another `one_way_us`.
struct Link {
    std::uint64_t rate{};
    std::uint64_t one_way_us{};
    std::uint64_t queue_free_at_us{};
    std::uint64_t sent{};
    std::deque<std::pair<std::uint64_t, std::uint64_t>> receipts;  // (at, total)

    void write(const std::uint64_t bytes, const std::uint64_t now_us) {
        queue_free_at_us = std::max(queue_free_at_us, now_us) + bytes * 1'000'000U / rate;
        sent += bytes;
        receipts.emplace_back(queue_free_at_us + 2U * one_way_us, sent);
    }
    void deliver(VisualFlowWindow& window, const std::uint64_t now_us) {
        while (!receipts.empty() && receipts.front().first <= now_us) {
            window.received(receipts.front().second, receipts.front().first);
            receipts.pop_front();
        }
    }
};

// Writes 16 KiB messages whenever the window allows, for `duration_us`.
inline void saturate(VisualFlowWindow& window, Link& link, std::uint64_t& now_us, const std::uint64_t duration_us) {
    const auto end = now_us + duration_us;
    std::uint64_t written = link.sent;
    for (; now_us < end; now_us += 500U) {
        link.deliver(window, now_us);
        while (window.may_write()) {
            link.write(16U * 1024U, now_us);
            written += 16U * 1024U;
            window.wrote(written, now_us);
        }
    }
}

inline void starts_with_64_kib() {
    VisualFlowWindow window;
    RWN_CHECK(window.budget() == 64U * 1024U);
    RWN_CHECK(window.rate_bytes_per_second() == 0U && window.in_flight() == 0U && window.may_write());
    window.wrote(64U * 1024U, 1);
    RWN_CHECK(!window.may_write());
}

inline void in_flight_is_written_minus_received() {
    VisualFlowWindow window;
    window.wrote(1000, 10);
    window.wrote(3000, 20);
    RWN_CHECK(window.in_flight() == 3000U);
    window.received(1000, 30);
    RWN_CHECK(window.in_flight() == 2000U);
    // A stale or repeated receipt changes nothing.
    window.received(500, 40);
    RWN_CHECK(window.in_flight() == 2000U);
}

inline void budget_follows_rate_and_rtt() {
    VisualFlowWindow window;
    Link link{.rate = 1'000'000U, .one_way_us = 42'500U};
    std::uint64_t now{1};
    saturate(window, link, now, 3'000'000U);
    const auto rate = window.rate_bytes_per_second();
    RWN_CHECK(rate >= 900'000U && rate <= 1'100'000U);
    // The base RTT, plus at most one message's time in the queue.
    RWN_CHECK(window.min_rtt_us() >= 85'000U && window.min_rtt_us() <= 85'000U + 17'000U);
    RWN_CHECK(window.budget() == rate * (window.min_rtt_us() + rwn::desktop::VisualFlowWindow::queue_target_us) / 1'000'000U);
    // What waits in the queue beyond the pipe is about 50 ms of the link.
    const auto pipe = rate * window.min_rtt_us() / 1'000'000U;
    RWN_CHECK(window.in_flight() <= pipe + rate * rwn::desktop::VisualFlowWindow::queue_target_us / 1'000'000U + 16U * 1024U);
}

inline void rtt_is_the_minimum() {
    VisualFlowWindow window;
    Link link{.rate = 1'750'000U, .one_way_us = 8'000U};
    std::uint64_t now{1};
    saturate(window, link, now, 2'000'000U);
    RWN_CHECK(window.min_rtt_us() >= 16'000U && window.min_rtt_us() <= 16'000U + 10'000U);
}

// Receipts that only show how little was sent do not lower the rate.
inline void idle_link_keeps_its_rate() {
    VisualFlowWindow window;
    Link link{.rate = 1'000'000U, .one_way_us = 42'500U};
    std::uint64_t now{1};
    saturate(window, link, now, 2'000'000U);
    const auto rate = window.rate_bytes_per_second();
    std::uint64_t written = link.sent;
    for (const auto end = now + 3'000'000U; now < end; now += 100'000U) {
        link.deliver(window, now);
        link.write(1000, now);
        written += 1000U;
        window.wrote(written, now);
    }
    link.deliver(window, now + 1'000'000U);
    RWN_CHECK(window.rate_bytes_per_second() >= rate * 9U / 10U);
}

// A page after half a second of nothing: the link was idle, not slow.
inline void idle_time_is_not_transfer_time() {
    VisualFlowWindow window;
    window.wrote(1'000, 1);
    window.received(1'000, 1'001);
    window.wrote(1'000U + 64U * 1024U, 500'000);
    window.received(1'000U + 64U * 1024U, 506'000);
    RWN_CHECK(window.rate_bytes_per_second() > 10'000'000U);
}

// A page of 160 KB after a pause, 14 Mbit/s and 16 ms: too short to fill the
// link for several round trips, long enough to tell its rate.
inline void a_short_burst_tells_the_rate() {
    VisualFlowWindow window;
    Link link{.rate = 1'750'000U, .one_way_us = 8'000U};
    std::uint64_t now{1};
    const auto write = [&](const std::uint64_t bytes) {
        link.write(bytes, now);
        window.wrote(link.sent, now);
    };
    write(1'000);
    for (; now < 500'000U; now += 1'000U) link.deliver(window, now);
    for (int left = 10; now < 800'000U; now += 1'000U) {
        link.deliver(window, now);
        for (; left > 0 && window.may_write(); --left) write(16U * 1024U);
    }
    RWN_CHECK(window.rate_bytes_per_second() > 1'600'000U);
    RWN_CHECK(window.rate_bytes_per_second() < 1'950'000U);
}

}  // namespace visual_flow_tests

#pragma once
// How long a Viewer can hold a Windows host session: a slow Viewer cannot
// keep one visual message on the wire past its deadline, and the owner's end
// decision interrupts a write that is blocked.
#include "../desktop-agent/windows_lan_session_io.hpp"
#include "test_support.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

namespace windows_session_io_tests {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

// A TLS channel whose peer drains `bytes_per_tick` every `tick`, or never
// (bytes_per_tick == 0) until cancelled.
class SlowChannel final : public rwn::transport::TlsByteChannel {
public:
    SlowChannel(const std::size_t bytes_per_tick, const std::chrono::milliseconds tick)
        : bytes_per_tick_(bytes_per_tick), tick_(tick) {}
    [[nodiscard]] const rwn::transport::AuthenticatedPeerEvidence& peer() const noexcept override { return peer_; }
    void write(std::span<const std::byte> bytes, const std::chrono::milliseconds timeout) override {
        const auto deadline = Clock::now() + timeout;
        std::unique_lock lock(mutex_);
        while (!bytes.empty()) {
            if (cancelled_)
                throw rwn::transport::TlsTransportInterrupted(
                    rwn::transport::TlsTransportInterrupted::Reason::cancelled, "cancelled");
            if (bytes_per_tick_ != 0 && Clock::now() + tick_ <= deadline) {
                changed_.wait_for(lock, tick_, [&] { return cancelled_; });
                if (cancelled_) continue;
                const auto taken = std::min(bytes.size(), bytes_per_tick_);
                written_ += taken;
                bytes = bytes.subspan(taken);
                continue;
            }
            if (!changed_.wait_until(lock, deadline, [&] { return cancelled_; }))
                throw rwn::transport::TlsTransportInterrupted(
                    rwn::transport::TlsTransportInterrupted::Reason::timeout, "timeout");
        }
    }
    [[nodiscard]] std::vector<std::byte> read_some(std::chrono::milliseconds) override {
        throw std::logic_error("not read");
    }
    void cancel() noexcept override {
        {
            std::lock_guard lock(mutex_);
            cancelled_ = true;
        }
        changed_.notify_all();
    }
    [[nodiscard]] std::size_t written() {
        std::lock_guard lock(mutex_);
        return written_;
    }

private:
    rwn::transport::AuthenticatedPeerEvidence peer_{};
    std::size_t bytes_per_tick_;
    std::chrono::milliseconds tick_;
    std::mutex mutex_;
    std::condition_variable changed_;
    bool cancelled_{};
    std::size_t written_{};
};

inline void message_deadline_scales_with_size() {
    const rwn::preview::VisualWriteBudget budget{};
    rwn::test::require(rwn::preview::visual_message_deadline(56, budget) == 10s, "a small message gets 10 s");
    rwn::test::require(rwn::preview::visual_message_deadline(14U * 1024U * 1024U, budget) == 448s,
                       "a large message gets its size at 32 KiB/s");
}

// A Viewer that takes a few bytes at a time never times out one piece, yet
// the message as a whole ends at its deadline.
inline void slow_drip_viewer_cannot_hold_a_message() {
    SlowChannel channel(1024, 20ms);  // ~50 KiB/s: each piece would make progress
    rwn::transport::TlsStreamIo io(channel);
    const rwn::preview::VisualWriteBudget budget{
        .minimum = 300ms, .floor_bytes_per_second = 1024U * 1024U, .piece_timeout = 5s};
    std::vector<std::byte> header(56), payload(256U * 1024U);
    const auto started = Clock::now();
    rwn::test::require_throws<std::exception>(
        [&] { rwn::preview::write_windows_visual_message(io, header, payload, budget); },
        "the message ends at its deadline");
    const auto took = Clock::now() - started;
    rwn::test::require(took < 1s, "the slow Viewer held the message for no longer than its deadline");
    rwn::test::require(channel.written() < header.size() + payload.size(), "the message was not complete");
    // A Viewer that keeps up completes the same message.
    SlowChannel fast(64U * 1024U, 1ms);
    rwn::transport::TlsStreamIo fast_io(fast);
    rwn::preview::write_windows_visual_message(fast_io, header, payload, budget);
    rwn::test::require(fast.written() == header.size() + payload.size(), "a prompt Viewer gets everything");
}

// The host's Disconnect while a write is blocked (a Viewer that stopped
// reading): the watcher wakes the loop, and when the loop does not take the
// decision it interrupts the write, well within a second.
inline void disconnect_interrupts_a_blocked_write() {
    SlowChannel channel(0, 1ms);  // never drains
    rwn::transport::TlsStreamIo io(channel);
    std::atomic_bool disconnect{};
    std::atomic_int woken{};
    rwn::preview::SessionEndWatcher<int> watcher(
        [&]() -> std::optional<int> { return disconnect ? std::optional<int>{5} : std::nullopt; },
        [&] { ++woken; }, [&] { channel.cancel(); }, 50ms, 300ms);
    std::vector<std::byte> header(56), payload(64U * 1024U);
    std::jthread press([&] {
        std::this_thread::sleep_for(200ms);
        disconnect = true;
    });
    const auto started = Clock::now();
    rwn::test::require_throws<std::exception>(
        [&] { rwn::preview::write_windows_visual_message(io, header, payload); },
        "the blocked write is interrupted");
    const auto took = Clock::now() - started;
    rwn::test::require(took < 1500ms, "the Disconnect ended the write within about a second");
    rwn::test::require(watcher.reason() == 5 && woken == 1 && watcher.cancelled(), "the reason is kept");
}

// A loop that takes the decision in time is not interrupted.
inline void acknowledged_end_is_not_cancelled() {
    std::atomic_bool cancelled{};
    std::mutex mutex;
    std::condition_variable changed;
    bool woke{};
    rwn::preview::SessionEndWatcher<int> watcher(
        [] { return std::optional<int>{1}; },
        [&] {
            {
                std::lock_guard lock(mutex);
                woke = true;
            }
            changed.notify_all();
        },
        [&] { cancelled = true; }, 20ms, 500ms);
    {
        std::unique_lock lock(mutex);
        rwn::test::require(changed.wait_for(lock, 2s, [&] { return woke; }), "the loop is woken");
    }
    watcher.acknowledge();
    std::this_thread::sleep_for(700ms);
    rwn::test::require(!cancelled && !watcher.cancelled() && watcher.reason() == 1, "no cancel after the loop took it");
    // A throwing decision is kept as the error.
    rwn::preview::SessionEndWatcher<int> failing(
        []() -> std::optional<int> { throw std::invalid_argument("bad reason"); }, [] {}, [] {}, 20ms, 50ms);
    const auto until = Clock::now() + 2s;
    while (!failing.ended() && Clock::now() < until) std::this_thread::sleep_for(5ms);
    rwn::test::require(failing.error() != nullptr && !failing.reason(), "the error is kept");
}

}  // namespace windows_session_io_tests

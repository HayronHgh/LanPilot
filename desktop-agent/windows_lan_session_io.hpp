#pragma once

// Bounds on how long a Windows host session can be held by its Viewer:
// each visual message must go out within its own deadline, and the owner's
// end decision (idle, revoked, the host's Disconnect) is watched on its own
// thread, so that it takes effect even while a write is blocked.

#include "rwn/transport/tls_stream_io.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <exception>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <stop_token>
#include <thread>
#include <utility>

namespace rwn::preview {

struct VisualWriteBudget {
    // No message, however small, may take longer than this...
    std::chrono::milliseconds minimum{10'000};
    // ...or than its size at this rate, whichever is longer.
    std::size_t floor_bytes_per_second{32U * 1024U};
    // The longest a single piece of at most 64 KiB may wait.
    std::chrono::milliseconds piece_timeout{5'000};
};

[[nodiscard]] inline std::chrono::milliseconds visual_message_deadline(const std::size_t bytes,
                                                                       const VisualWriteBudget& budget) {
    const auto rate = std::max<std::size_t>(budget.floor_bytes_per_second, 1U);
    const auto at_floor = std::chrono::milliseconds{
        static_cast<std::chrono::milliseconds::rep>(static_cast<unsigned long long>(bytes) * 1000ULL / rate)};
    return std::max(budget.minimum, at_floor);
}

// Writes one RWV2 message (header, then payload) in pieces of at most
// 64 KiB, the whole within visual_message_deadline: a Viewer that drains
// slowly cannot hold a message, and with it the session, open for longer.
inline void write_windows_visual_message(transport::TlsStreamIo& io, const std::span<const std::byte> header,
                                         const std::span<const std::byte> payload,
                                         const VisualWriteBudget& budget = {}) {
    using Clock = std::chrono::steady_clock;
    const auto deadline = Clock::now() + visual_message_deadline(header.size() + payload.size(), budget);
    const auto write = [&](std::span<const std::byte> bytes) {
        constexpr std::size_t piece = 64U * 1024U;
        while (!bytes.empty()) {
            const auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
            if (left.count() <= 0)
                throw std::runtime_error("Windows visual message exceeded its write deadline");
            const auto size = std::min(bytes.size(), piece);
            io.write_all(bytes.first(size), std::min(left, budget.piece_timeout));
            bytes = bytes.subspan(size);
        }
    };
    write(header);
    write(payload);
}

// Polls the owner's end decision every `interval` on its own thread. When it
// returns a reason (or throws), `wake` runs so that the session loop takes
// it; if the loop has not acknowledged it within `grace` (it is blocked in a
// write), `cancel` runs to interrupt that write. It then stops polling.
template <class Reason>
class SessionEndWatcher {
public:
    SessionEndWatcher(std::function<std::optional<Reason>()> poll, std::function<void()> wake,
                      std::function<void()> cancel,
                      const std::chrono::milliseconds interval = std::chrono::milliseconds{250},
                      const std::chrono::milliseconds grace = std::chrono::milliseconds{750})
        : poll_(std::move(poll)), wake_(std::move(wake)), cancel_(std::move(cancel)), interval_(interval),
          grace_(grace) {
        if (!poll_ || !wake_ || !cancel_) throw std::invalid_argument("session end watcher needs its hooks");
        thread_ = std::jthread([this](const std::stop_token stop) { run(stop); });
    }
    SessionEndWatcher(const SessionEndWatcher&) = delete;
    SessionEndWatcher& operator=(const SessionEndWatcher&) = delete;
    ~SessionEndWatcher() { stop(); }

    // No more polling; returns once the thread has stopped.
    void stop() noexcept {
        thread_.request_stop();
        if (thread_.joinable() && thread_.get_id() != std::this_thread::get_id()) thread_.join();
    }
    // The session loop took the reason or the error: no cancel.
    void acknowledge() {
        {
            std::lock_guard lock(mutex_);
            acknowledged_ = true;
        }
        changed_.notify_all();
    }
    [[nodiscard]] bool ended() const {
        std::lock_guard lock(mutex_);
        return reason_.has_value() || error_ != nullptr;
    }
    [[nodiscard]] std::optional<Reason> reason() const {
        std::lock_guard lock(mutex_);
        return reason_;
    }
    [[nodiscard]] std::exception_ptr error() const {
        std::lock_guard lock(mutex_);
        return error_;
    }
    [[nodiscard]] bool cancelled() const {
        std::lock_guard lock(mutex_);
        return cancelled_;
    }

private:
    void run(const std::stop_token stop) {
        std::unique_lock lock(mutex_);
        while (!stop.stop_requested()) {
            if (changed_.wait_for(lock, stop, interval_, [] { return false; }) || stop.stop_requested()) return;
            lock.unlock();
            std::optional<Reason> found;
            std::exception_ptr failed;
            try {
                found = poll_();
            } catch (...) {
                failed = std::current_exception();
            }
            lock.lock();
            if (!found && !failed) continue;
            reason_ = found;
            error_ = failed;
            lock.unlock();
            wake_();
            lock.lock();
            if (!changed_.wait_for(lock, stop, grace_, [&] { return acknowledged_; }) &&
                !stop.stop_requested()) {
                cancelled_ = true;
                lock.unlock();
                cancel_();
            }
            return;
        }
    }

    std::function<std::optional<Reason>()> poll_;
    std::function<void()> wake_;
    std::function<void()> cancel_;
    std::chrono::milliseconds interval_;
    std::chrono::milliseconds grace_;
    mutable std::mutex mutex_;
    std::condition_variable_any changed_;
    std::optional<Reason> reason_;
    std::exception_ptr error_;
    bool acknowledged_{};
    bool cancelled_{};
    std::jthread thread_;
};

}  // namespace rwn::preview

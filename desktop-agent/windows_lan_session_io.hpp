#pragma once

// Bounds on how long a Windows host session can be held by its Viewer:
// each visual message must go out within its own deadline, and the owner's
// end decision (idle, revoked, the host's Disconnect) is watched on its own
// thread, so that it takes effect even while a write is blocked. And what a
// session needs of this computer: that it stays awake, and that input meets
// the monitor the Viewer is shown.

#include "rwn/desktop/desktop.hpp"
#include "rwn/transport/tls_stream_io.hpp"

#include <windows.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <stop_token>
#include <string_view>
#include <thread>
#include <utility>

namespace rwn::preview {

struct VisualWriteBudget {
    // No message, however small, may take longer than this...
    std::chrono::milliseconds minimum{transport::connection_stall_limit};
    // ...or than its size at this rate, whichever is longer.
    std::size_t floor_bytes_per_second{32U * 1024U};
    // The longest a single piece of at most 64 KiB may wait.
    std::chrono::milliseconds piece_timeout{transport::connection_stall_limit};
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

// The computer and its display stay on for as long as this lives; for the
// thread that made it, which has to be the one that ends it.
class KeepAwake {
public:
    KeepAwake() noexcept {
        static_cast<void>(SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED));
    }
    ~KeepAwake() { static_cast<void>(SetThreadExecutionState(ES_CONTINUOUS)); }
    KeepAwake(const KeepAwake&) = delete;
    KeepAwake& operator=(const KeepAwake&) = delete;
};

// Input meant for the monitor in the picture. For a moment after a monitor
// was plugged in, unplugged or switched off, the primary one is another than
// the one the Viewer is shown (`shown` says so): a position or a press would
// land where the user does not see it and is dropped, a press together with
// its release. Keys go to the focused window whatever the monitor.
class ShownMonitorInput final : public desktop::InputBackend {
public:
    ShownMonitorInput(desktop::InputBackend& next, std::function<bool()> shown)
        : next_(next), shown_(std::move(shown)) {}

    void raw_key(const std::uint32_t hid_usage, const bool pressed) override { next_.raw_key(hid_usage, pressed); }
    void text_commit(const std::string_view utf8) override { next_.text_commit(utf8); }
    void pointer_move(const std::uint16_t x, const std::uint16_t y) override {
        if (shown_()) next_.pointer_move(x, y);
    }
    void pointer_button(const std::uint8_t button, const bool pressed) override {
        if (pressed && !shown_()) {
            dropped_.insert(button);
            return;
        }
        if (dropped_.erase(button) != 0 && !pressed) return;
        next_.pointer_button(button, pressed);
    }
    void pointer_wheel(const std::int32_t delta, const bool horizontal) override {
        if (shown_()) next_.pointer_wheel(delta, horizontal);
    }

private:
    desktop::InputBackend& next_;
    std::function<bool()> shown_;
    std::set<std::uint8_t> dropped_;
};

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

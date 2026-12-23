#pragma once
// How long a Viewer can hold a Windows host session: a slow Viewer cannot
// keep one visual message on the wire past its deadline, and the owner's end
// decision interrupts a write that is blocked.
#include <winsock2.h>
#include <ws2tcpip.h>

#include "../desktop-agent/windows_lan_session_io.hpp"
#include "rwn/audio/pcm_stream.hpp"
#include "rwn/platform/windows/desktop_runtime.hpp"
#include "rwn/platform/windows/detached_thread.hpp"
#include "rwn/platform/windows/socket_io_retry.hpp"
#include "test_support.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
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
    rwn::test::require(rwn::preview::visual_message_deadline(56, budget) == 20s, "a small message gets 20 s");
    rwn::test::require(budget.piece_timeout == 20s && rwn::audio::desktop_pcm_io_timeout == 20s,
                       "a network that stands still for less than 20 s ends neither the picture nor the sound");
    rwn::test::require(rwn::preview::visual_message_deadline(14U * 1024U * 1024U, budget) == 448s,
                       "a large message gets its size at 32 KiB/s");
}

// A computer that is switched off, asleep or off the network sends nothing
// that would end the connection: Windows is told to ask, and to stop waiting
// for an answer, within 20 s.
// While the primary monitor is not the one in the picture, nothing lands
// where the user does not see it; keys and what was held before go through.
inline void input_waits_for_the_monitor_in_the_picture() {
    struct Record final : rwn::desktop::InputBackend {
        std::string seen;
        void raw_key(const std::uint32_t, const bool pressed) override { seen += pressed ? "K" : "k"; }
        void text_commit(const std::string_view) override { seen += "t"; }
        void pointer_move(const std::uint16_t, const std::uint16_t) override { seen += "m"; }
        void pointer_button(const std::uint8_t button, const bool pressed) override {
            seen += static_cast<char>((pressed ? 'A' : 'a') + button - 1);
        }
        void pointer_wheel(const std::int32_t, const bool) override { seen += "w"; }
    } backend;
    bool shown = true;
    rwn::preview::ShownMonitorInput input(backend, [&] { return shown; });
    const auto all = [&] {
        backend.seen.clear();
        input.raw_key(4, true);
        input.raw_key(4, false);
        input.text_commit("a");
        input.pointer_move(1, 1);
        input.pointer_wheel(120, false);
        input.pointer_button(2, true);
        input.pointer_button(2, false);
        return backend.seen;
    };
    RWN_CHECK(all() == "KktmwBb");
    input.pointer_button(1, true);
    shown = false;
    RWN_CHECK(all() == "Kkt");
    backend.seen.clear();
    input.pointer_button(1, false);  // pressed in the picture: let go
    RWN_CHECK(backend.seen == "a");
    input.pointer_button(3, true);
    shown = true;
    input.pointer_button(3, false);  // its press never arrived
    RWN_CHECK(backend.seen == "a");
    RWN_CHECK(all() == "KktmwBb");
}

// A lost duplication is tried at every capture for 10 s, then every 2 s.
inline void a_lost_duplication_is_tried_again() {
    using namespace std::chrono_literals;
    using rwn::platform::windows::DuplicationRetry;
    const auto start = DuplicationRetry::Clock::time_point{} + 1h;
    const auto tries = [&](DuplicationRetry& retry, const std::chrono::seconds from, const std::chrono::seconds to) {
        int count = 0;
        for (auto at = start + from; at < start + to; at += 100ms)
            if (retry.due(at)) {
                ++count;
                retry.failed(at);
            }
        return count;
    };
    DuplicationRetry retry;
    RWN_CHECK(retry.due(start));
    RWN_CHECK(tries(retry, 0s, 10s) == 100);
    RWN_CHECK(tries(retry, 10s, 30s) == 10);
    retry.recovered();
    RWN_CHECK(tries(retry, 30s, 40s) == 100);
}

inline void a_lost_peer_is_noticed() {
    struct Winsock {
        Winsock() {
            WSADATA data{};
            rwn::test::require(WSAStartup(MAKEWORD(2, 2), &data) == 0, "Winsock");
        }
        ~Winsock() { WSACleanup(); }
    } winsock;
    struct Socket {
        SOCKET value;
        ~Socket() { closesocket(value); }
    };
    const Socket listener{socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)};
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int size = sizeof(address);
    rwn::test::require(bind(listener.value, reinterpret_cast<const sockaddr*>(&address), size) == 0 &&
                           listen(listener.value, 1) == 0 &&
                           getsockname(listener.value, reinterpret_cast<sockaddr*>(&address), &size) == 0,
                       "a loopback listener");
    const Socket client{socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)};
    rwn::test::require(connect(client.value, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0,
                       "a loopback connection");
    const Socket server{accept(listener.value, nullptr, nullptr)};
    for (const auto& side : {client.value, server.value}) {
        const auto option = [&](const int level, const int name) {
            DWORD value{};
            int length = sizeof(value);
            rwn::test::require(getsockopt(side, level, name, reinterpret_cast<char*>(&value), &length) == 0,
                               "read a socket option");
            return value;
        };
        rwn::test::require(option(SOL_SOCKET, SO_KEEPALIVE) == 0U, "Windows does not ask by itself");
        rwn::test::require(rwn::platform::windows::detail::watch_connection(side), "the connection is watched");
        rwn::test::require(option(SOL_SOCKET, SO_KEEPALIVE) != 0U, "an idle connection is probed");
        rwn::test::require(option(IPPROTO_TCP, TCP_KEEPIDLE) == 10U && option(IPPROTO_TCP, TCP_KEEPINTVL) == 1U,
                           "after 10 s, then every second (Windows gives up after ten)");
        rwn::test::require(option(IPPROTO_TCP, TCP_MAXRT) == 20U, "unanswered data is given up after 20 s");
    }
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

// A thread nobody waits for: it runs its work away from the caller, keeps
// nothing afterwards, and each one that is started runs, also when the one
// before it is only just ending (as the update check's do).
inline void a_detached_thread_always_runs() {
    using namespace std::chrono_literals;
    struct Shared {
        std::mutex mutex;
        std::condition_variable changed;
        std::thread::id ran_on;
        bool ran{};
    };
    std::weak_ptr<Shared> last;
    for (int i = 0; i < 500; ++i) {
        const auto shared = std::make_shared<Shared>();
        last = shared;
        rwn::platform::windows::start_detached([shared] {
            const std::lock_guard lock(shared->mutex);
            shared->ran_on = std::this_thread::get_id();
            shared->ran = true;
            shared->changed.notify_all();
        });
        std::unique_lock lock(shared->mutex);
        rwn::test::require(shared->changed.wait_for(lock, 30s, [&] { return shared->ran; }), "a detached thread runs");
        rwn::test::require(shared->ran_on != std::this_thread::get_id(), "away from the caller");
    }
    for (int i = 0; i < 1000 && !last.expired(); ++i) std::this_thread::sleep_for(5ms);
    rwn::test::require(last.expired(), "an ended thread keeps nothing");
}

// A program that carries a session goes ahead of ordinary ones; one that was
// started higher is not brought down.
inline void a_session_goes_ahead_of_ordinary_programs() {
    const auto self = GetCurrentProcess();
    struct Restore {
        DWORD before = GetPriorityClass(GetCurrentProcess());
        ~Restore() { SetPriorityClass(GetCurrentProcess(), before); }
    } const restore;
    rwn::test::require(SetPriorityClass(self, NORMAL_PRIORITY_CLASS) != FALSE, "started as an ordinary program");
    rwn::platform::windows::put_session_first();
    rwn::test::require(GetPriorityClass(self) == ABOVE_NORMAL_PRIORITY_CLASS, "one step ahead of ordinary programs");
    rwn::test::require(SetPriorityClass(self, HIGH_PRIORITY_CLASS) != FALSE, "started higher");
    rwn::platform::windows::put_session_first();
    rwn::test::require(GetPriorityClass(self) == HIGH_PRIORITY_CLASS, "one started higher stays there");
}

}  // namespace windows_session_io_tests

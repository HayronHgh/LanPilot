#pragma once
// Admission for the stage of a public listener before a peer has shown
// anything (the host's 45444 request head, its 45443 pairing selector). The
// firewall opens both ports on every profile, so silent or flooding peers are
// expected: each connection in that stage holds a ticket, and a connection
// over a limit is closed at once, without a log line.
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <utility>

namespace rwn::core {

class AcceptGate {
public:
    using Clock = std::chrono::steady_clock;
    struct Limits {
        // Connections in the pre-read stage at once, and from one source.
        std::size_t in_flight = 8;
        std::size_t per_source_in_flight = 4;
        // Connections admitted from one source per `window`.
        std::size_t per_source = 10;
        Clock::duration window = std::chrono::seconds{10};
    };

private:
    struct State {
        explicit State(const Limits value) : limits(value) {}
        const Limits limits;
        std::mutex mutex;
        std::size_t in_flight{};
        struct Source {
            std::size_t in_flight{};
            std::deque<Clock::time_point> admitted;  // within the window, oldest first
        };
        std::map<std::uint32_t, Source> sources;
    };

public:
    // Held while its connection is in the pre-read stage; the slot is free
    // again when it is destroyed or released.
    class Ticket {
    public:
        Ticket(Ticket&& other) noexcept
            : state_(std::move(other.state_)), source_(other.source_) {}
        Ticket& operator=(Ticket&& other) noexcept {
            if (this != &other) {
                release();
                state_ = std::move(other.state_);
                source_ = other.source_;
            }
            return *this;
        }
        Ticket(const Ticket&) = delete;
        Ticket& operator=(const Ticket&) = delete;
        ~Ticket() { release(); }
        void release() noexcept {
            if (!state_) return;
            const std::scoped_lock lock(state_->mutex);
            --state_->in_flight;
            const auto found = state_->sources.find(source_);
            if (found != state_->sources.end()) --found->second.in_flight;
            state_.reset();
        }

    private:
        friend class AcceptGate;
        Ticket(std::shared_ptr<State> state, const std::uint32_t source) noexcept
            : state_(std::move(state)), source_(source) {}
        std::shared_ptr<State> state_;
        std::uint32_t source_{};
    };

    AcceptGate() : AcceptGate(Limits{}) {}
    explicit AcceptGate(const Limits limits) : state_(std::make_shared<State>(limits)) {}

    [[nodiscard]] const Limits& limits() const noexcept { return state_->limits; }

    // A ticket when a new connection from `source` may go on; nullopt when it
    // is over a limit (it is then closed at once and counts for nothing).
    [[nodiscard]] std::optional<Ticket> admit(const std::array<std::byte, 4>& source, const Clock::time_point now) {
        const auto key = (std::to_integer<std::uint32_t>(source[0]) << 24) |
                         (std::to_integer<std::uint32_t>(source[1]) << 16) |
                         (std::to_integer<std::uint32_t>(source[2]) << 8) | std::to_integer<std::uint32_t>(source[3]);
        const auto& limits = state_->limits;
        const std::scoped_lock lock(state_->mutex);
        forget_idle(now);
        auto& entry = state_->sources[key];
        expire(entry, now);
        if (state_->in_flight >= limits.in_flight || entry.in_flight >= limits.per_source_in_flight ||
            entry.admitted.size() >= limits.per_source)
            return std::nullopt;
        entry.admitted.push_back(now);
        ++entry.in_flight;
        ++state_->in_flight;
        return Ticket(state_, key);
    }

    [[nodiscard]] std::size_t in_flight() const {
        const std::scoped_lock lock(state_->mutex);
        return state_->in_flight;
    }

private:
    void expire(State::Source& entry, const Clock::time_point now) const {
        while (!entry.admitted.empty() && now - entry.admitted.front() >= state_->limits.window)
            entry.admitted.pop_front();
    }
    // Keeps the table small: sources with nothing in flight and nothing in
    // the window are dropped once it has grown.
    void forget_idle(const Clock::time_point now) {
        if (state_->sources.size() < 256) return;
        for (auto entry = state_->sources.begin(); entry != state_->sources.end();) {
            expire(entry->second, now);
            if (entry->second.in_flight == 0 && entry->second.admitted.empty())
                entry = state_->sources.erase(entry);
            else
                ++entry;
        }
    }

    std::shared_ptr<State> state_;
};

}  // namespace rwn::core

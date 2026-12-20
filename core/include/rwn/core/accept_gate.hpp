#pragma once
// Admission for the stage of a public listener before a peer has shown
// anything (the host's 45444 request head, its 45443 pairing selector). The
// firewall opens both ports on every profile, so silent or flooding peers are
// expected: each connection in that stage holds a ticket, and a connection
// over a per-source limit is closed at once, without a log line. When the
// whole gate is full, a newcomer evicts the oldest connection in it instead:
// its owner sees Ticket::evicted() and closes it. A real peer leaves the
// stage within milliseconds, so the oldest is almost always a silent one, and
// a few sources holding silent connections cannot refuse everyone else.
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <list>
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
    struct Holder {
        std::uint32_t source{};
        std::shared_ptr<std::atomic_bool> evicted;
    };
    struct Source {
        std::size_t in_flight{};
        std::deque<Clock::time_point> admitted;  // within the window, oldest first
    };
    struct State {
        explicit State(const Limits value) : limits(value) {}
        const Limits limits;
        std::mutex mutex;
        std::list<Holder> holders;  // in the stage, oldest first
        std::map<std::uint32_t, Source> sources;
        Clock::time_point forgotten{};

        // Leaves the stage (with the mutex held).
        void leave(const std::list<Holder>::iterator holder) {
            const auto found = sources.find(holder->source);
            if (found != sources.end()) --found->second.in_flight;
            holders.erase(holder);
        }
    };

public:
    // Held while its connection is in the pre-read stage; the slot is free
    // again when it is destroyed or released, or when it is evicted.
    class Ticket {
    public:
        Ticket(Ticket&& other) noexcept
            : state_(std::move(other.state_)), holder_(other.holder_), evicted_(std::move(other.evicted_)) {}
        Ticket& operator=(Ticket&& other) noexcept {
            if (this != &other) {
                release();
                state_ = std::move(other.state_);
                holder_ = other.holder_;
                evicted_ = std::move(other.evicted_);
            }
            return *this;
        }
        Ticket(const Ticket&) = delete;
        Ticket& operator=(const Ticket&) = delete;
        ~Ticket() { release(); }

        // True once a newcomer took this slot: close the connection.
        [[nodiscard]] bool evicted() const noexcept { return evicted_ && evicted_->load(); }

        void release() noexcept {
            if (!state_) return;
            {
                const std::scoped_lock lock(state_->mutex);
                if (!evicted_->load()) state_->leave(holder_);
            }
            state_.reset();
        }

    private:
        friend class AcceptGate;
        Ticket(std::shared_ptr<State> state, const std::list<Holder>::iterator holder)
            : state_(std::move(state)), holder_(holder), evicted_(holder->evicted) {}
        std::shared_ptr<State> state_;
        std::list<Holder>::iterator holder_{};
        std::shared_ptr<std::atomic_bool> evicted_;
    };

    AcceptGate() : AcceptGate(Limits{}) {}
    explicit AcceptGate(const Limits limits) : state_(std::make_shared<State>(limits)) {}

    [[nodiscard]] const Limits& limits() const noexcept { return state_->limits; }

    // A ticket when a new connection from `source` may go on (evicting the
    // oldest connection in the stage when the gate is full); nullopt when its
    // source is over a limit (it is then closed at once and counts for nothing).
    [[nodiscard]] std::optional<Ticket> admit(const std::array<std::byte, 4>& source, const Clock::time_point now) {
        const auto key = (std::to_integer<std::uint32_t>(source[0]) << 24) |
                         (std::to_integer<std::uint32_t>(source[1]) << 16) |
                         (std::to_integer<std::uint32_t>(source[2]) << 8) | std::to_integer<std::uint32_t>(source[3]);
        auto& state = *state_;
        const auto& limits = state.limits;
        const std::scoped_lock lock(state.mutex);
        forget_idle(now);
        auto& entry = state.sources[key];
        expire(entry, now);
        if (limits.in_flight == 0 || entry.in_flight >= limits.per_source_in_flight ||
            entry.admitted.size() >= limits.per_source)
            return std::nullopt;
        if (state.holders.size() >= limits.in_flight) {
            const auto oldest = state.holders.begin();
            oldest->evicted->store(true);
            state.leave(oldest);
        }
        entry.admitted.push_back(now);
        ++entry.in_flight;
        state.holders.push_back({key, std::make_shared<std::atomic_bool>(false)});
        return Ticket(state_, std::prev(state.holders.end()));
    }

    [[nodiscard]] std::size_t in_flight() const {
        const std::scoped_lock lock(state_->mutex);
        return state_->holders.size();
    }
    [[nodiscard]] std::size_t tracked_sources() const {
        const std::scoped_lock lock(state_->mutex);
        return state_->sources.size();
    }

private:
    void expire(Source& entry, const Clock::time_point now) const {
        while (!entry.admitted.empty() && now - entry.admitted.front() >= state_->limits.window)
            entry.admitted.pop_front();
    }
    // Keeps the table small and cheap: at most once a second, and only once
    // it has grown, sources with nothing in the stage and nothing in the
    // window are dropped.
    void forget_idle(const Clock::time_point now) {
        auto& state = *state_;
        if (state.sources.size() < 256 || now - state.forgotten < std::chrono::seconds{1}) return;
        state.forgotten = now;
        for (auto entry = state.sources.begin(); entry != state.sources.end();) {
            expire(entry->second, now);
            if (entry->second.in_flight == 0 && entry->second.admitted.empty())
                entry = state.sources.erase(entry);
            else
                ++entry;
        }
    }

    std::shared_ptr<State> state_;
};

}  // namespace rwn::core

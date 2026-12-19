#pragma once
#include "rwn/core/pairing_consent.hpp"
#include "test_support.hpp"

namespace pairing_consent_tests {
using Consent = rwn::core::PairingConsent;
using State = Consent::State;
using namespace std::chrono_literals;
inline Consent::Binding binding() { Consent::Binding value{}; value[0] = 1; return value; }

inline void workflow() {
    const auto now = Consent::Clock::time_point{};
    for (bool local_first : {false, true}) {
        Consent consent(binding(), now);
        RWN_CHECK(consent.state(now) == State::awaiting_both);
        if (local_first) {
            RWN_CHECK(consent.local_decision(binding(), true, now));
            RWN_CHECK(consent.state(now) == State::awaiting_peer);
            RWN_CHECK(consent.authenticated_peer_confirmed(binding(), now));
        } else {
            RWN_CHECK(consent.authenticated_peer_confirmed(binding(), now));
            RWN_CHECK(consent.state(now) == State::awaiting_local);
            RWN_CHECK(consent.local_decision(binding(), true, now));
        }
        RWN_CHECK(consent.state(now) == State::ready_to_persist);
        RWN_CHECK(!consent.persistence_finished(binding(), true, now));
        RWN_CHECK(consent.begin_persistence(binding(), now));
        RWN_CHECK(!consent.begin_persistence(binding(), now));
        RWN_CHECK(consent.state(now) == State::persisting);
        RWN_CHECK(consent.persistence_finished(binding(), true, now));
        RWN_CHECK(consent.state(now + 121s) == State::paired);
        RWN_CHECK(!consent.authenticated_peer_confirmed(binding(), now + 121s));
    }
}

// Final review C3: callers read the clock before they take the lock, so a
// UI thread's local_decision can arrive with a timestamp a little older than
// a worker's state() poll that won the lock. That is the same moment, not a
// clock that went backwards: it is applied at the latest time seen. Expiry
// is never extended by it, and a real step back still fails.
inline void interleaved_callers() {
    const auto start = Consent::Clock::time_point{} + 1h;
    {
        // UI reads t+10 ms, the worker reads t+12 ms and locks first.
        Consent consent(binding(), start);
        const auto ui_now = start + 10ms;
        const auto worker_now = start + 12ms;
        RWN_CHECK(consent.state(worker_now) == State::awaiting_both);
        RWN_CHECK(consent.local_decision(binding(), true, ui_now));
        RWN_CHECK(consent.state(worker_now) == State::awaiting_peer);
        // The peer's confirmation, read earlier still, also lands.
        RWN_CHECK(consent.authenticated_peer_confirmed(binding(), start + 5ms));
        RWN_CHECK(consent.begin_persistence(binding(), start + 11ms));
        RWN_CHECK(consent.persistence_finished(binding(), true, start + 13ms));
        RWN_CHECK(consent.state(start + 13ms) == State::paired);
    }
    {
        // A cancel read before a poll is still a cancel, not a failure.
        Consent consent(binding(), start);
        RWN_CHECK(consent.state(start + 20ms) == State::awaiting_both);
        consent.cancel(start + 19ms);
        RWN_CHECK(consent.state(start + 21ms) == State::cancelled);
    }
    {
        // Expiry is never extended: once a poll has seen the deadline, an
        // older timestamp does not reopen the window.
        Consent consent(binding(), start, 2s);
        RWN_CHECK(consent.state(start + 2s) == State::expired);
        RWN_CHECK(!consent.local_decision(binding(), true, start + 2s - 1ms));
        RWN_CHECK(consent.state(start + 2s - 1ms) == State::expired);
    }
    {
        // An older timestamp is judged at the latest time seen, so it
        // cannot slip in under the deadline the poll already passed.
        Consent consent(binding(), start, 2s);
        RWN_CHECK(consent.state(start + 2s - 1ms) == State::awaiting_both);
        RWN_CHECK(consent.local_decision(binding(), true, start + 2s - 2ms));
        RWN_CHECK(consent.state(start + 2s) == State::expired);
    }
    {
        // A real step back, beyond the tolerance, still fails closed.
        Consent consent(binding(), start);
        RWN_CHECK(consent.state(start + 5s) == State::awaiting_both);
        RWN_CHECK(!consent.local_decision(binding(), true, start + 5s - Consent::stale_timestamp_tolerance - 1ms));
        RWN_CHECK(consent.state(start + 5s) == State::failed);
    }
}

inline void security() {
    const auto now = Consent::Clock::time_point{};
    rwn::test::require_throws<std::invalid_argument>([&] { Consent invalid({}, now); }, "empty binding");
    rwn::test::require_throws<std::invalid_argument>([&] { Consent invalid(binding(), now, 121s); }, "unbounded window");
    for (int failure = 0; failure < 5; ++failure) {
        Consent consent(binding(), now);
        RWN_CHECK(!consent.begin_persistence(binding(), now));
        RWN_CHECK(consent.authenticated_peer_confirmed(binding(), now));
        RWN_CHECK(!consent.begin_persistence(binding(), now)); // peer alone never grants local consent
        if (failure == 0) {
            RWN_CHECK(consent.local_decision(binding(), false, now));
            RWN_CHECK(consent.state(now) == State::denied);
        } else if (failure == 1) {
            consent.cancel(now);
            RWN_CHECK(consent.state(now) == State::cancelled);
        } else if (failure == 2) {
            RWN_CHECK(consent.state(now + 120s) == State::expired);
        } else if (failure == 3) {
            auto other = binding(); other[1] = 1;
            RWN_CHECK(!consent.local_decision(other, true, now));
            RWN_CHECK(consent.state(now) == State::failed);
        } else {
            RWN_CHECK(consent.state(now - 1s) == State::failed);
        }
        RWN_CHECK(!consent.local_decision(binding(), true, now + 121s));
        RWN_CHECK(!consent.begin_persistence(binding(), now + 121s));
        RWN_CHECK(!consent.persistence_finished(binding(), true, now + 121s));
    }
    for (int failure = 0; failure < 3; ++failure) {
        Consent consent(binding(), now);
        RWN_CHECK(consent.local_decision(binding(), true, now));
        RWN_CHECK(consent.authenticated_peer_confirmed(binding(), now));
        RWN_CHECK(consent.begin_persistence(binding(), now));
        if (failure == 0) consent.cancel(now);
        if (failure == 1) RWN_CHECK(consent.state(now + 120s) == State::expired);
        if (failure == 2) RWN_CHECK(!consent.persistence_finished(binding(), false, now));
        RWN_CHECK(!consent.persistence_finished(binding(), true, now + 121s));
        RWN_CHECK(consent.state(now + 121s) != State::paired);
    }
}
} // namespace pairing_consent_tests

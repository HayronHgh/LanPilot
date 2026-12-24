#pragma once

// The window's sessions, one after another: which ends lead to another
// attempt, which are final, and how long it waits in between.

#include "../viewer/session_loop.hpp"
#include "rwn/desktop/desktop.hpp"
#include "rwn/transport/tls_byte_channel.hpp"
#include "test_support.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace session_loop_tests {

using namespace std::chrono_literals;
using rwn::viewer::reconnect_session_exit;
using rwn::viewer::ViewerPictureLost;
using rwn::viewer::ViewerSessionEnded;
using Interrupted = rwn::transport::TlsTransportInterrupted;
using Policy = rwn::desktop::SessionReconnectPolicy;
using TimePoint = Policy::Clock::time_point;
using Connected = std::optional<TimePoint>;

// Runs a script of sessions against a clock that only the script and the
// waits move.
struct Script {
    TimePoint now{};
    std::vector<std::function<int(Connected&)>> sessions;
    std::vector<bool> resumed;
    std::vector<std::chrono::milliseconds> waits;
    // Whether the window says that the other computer refuses, per wait.
    std::vector<bool> refusals;
    std::optional<std::size_t> closed_in_wait;

    int run(const bool retry = true) {
        return rwn::viewer::run_sessions(
            [&](const bool again, Connected& connected_at) {
                const auto index = resumed.size();
                resumed.push_back(again);
                if (index >= sessions.size()) throw std::logic_error("one session too many");
                return sessions[index](connected_at);
            },
            [&](const std::chrono::milliseconds delay, unsigned, const bool refused) {
                waits.push_back(delay);
                refusals.push_back(refused);
                now += delay;
                return closed_in_wait != waits.size();
            },
            retry, [&] { return now; });
    }
    // Admitted, ran for `length`, then the connection broke.
    [[nodiscard]] std::function<int(Connected&)> dropped(const std::chrono::seconds length) {
        return [this, length](Connected& connected_at) {
            connected_at = now;
            now += length;
            return reconnect_session_exit;
        };
    }
    // An attempt that did not reach the host.
    [[nodiscard]] std::function<int(Connected&)> unreachable(
        const Interrupted::Reason reason = Interrupted::Reason::unavailable) {
        return [this, reason](Connected&) -> int {
            now += 3s;
            throw Interrupted(reason, "fixture network");
        };
    }
    [[nodiscard]] std::function<int(Connected&)> ended(const std::uint8_t reason, const bool refused,
                                                       const std::chrono::seconds length = 0s) {
        return [this, reason, refused, length](Connected& connected_at) -> int {
            connected_at = now;
            now += length;
            throw ViewerSessionEnded(reason, refused);
        };
    }
    [[nodiscard]] static std::function<int(Connected&)> closed_by_user() {
        return [](Connected&) { return 0; };
    }
};

// What `script` ends with: the end code of a ViewerSessionEnded, or the text
// of any other error.
inline std::string final_error(Script& script, const bool retry = true) {
    try {
        return "exit " + std::to_string(script.run(retry));
    } catch (const ViewerSessionEnded& error) {
        return "ended " + std::to_string(error.reason());
    } catch (const std::exception& error) {
        return error.what();
    }
}

// The network is gone for a while: every failed attempt is followed by the
// next, until the host answers again. Before, the first failed attempt
// closed the window.
inline void a_failed_attempt_is_followed_by_the_next() {
    Script script;
    script.sessions.push_back(script.dropped(120s));
    for (int attempt = 0; attempt < 20; ++attempt)
        script.sessions.push_back(script.unreachable(
            attempt % 3 == 0 ? Interrupted::Reason::timeout
                             : attempt % 3 == 1 ? Interrupted::Reason::unavailable : Interrupted::Reason::closed));
    script.sessions.push_back(Script::closed_by_user());
    RWN_CHECK(script.run() == 0);
    RWN_CHECK(script.resumed.size() == 22U && !script.resumed.front() && script.resumed.back());
    RWN_CHECK(script.waits.size() == 21U);
    RWN_CHECK(script.waits[0] == 1s && script.waits[1] == 2s && script.waits[2] == 4s);
    for (std::size_t index = 3; index < script.waits.size(); ++index) RWN_CHECK(script.waits[index] == 5s);
}

// A Windows host up to 0.4.2 that has the first channel of an attempt waits
// 10 s for the second and does not notice that the first was closed. The next
// attempt's first channel is then taken for it, that attempt fails, and its
// second one starts such a wait anew: a window that tries every 5 s is one
// channel out of step with a healthy host for ever.
inline void an_older_host_is_not_kept_out_of_step() {
    Script script;
    std::optional<TimePoint> held_until;
    const auto attempt = [&](const bool second_arrives) {
        return [&, second_arrives](Connected& connected_at) -> int {
            const bool in_step = !held_until || script.now >= *held_until;
            held_until.reset();
            if (in_step && second_arrives) {
                connected_at = script.now;
                return 0;
            }
            held_until = script.now + 10s;
            script.now += 1s;
            throw Interrupted(Interrupted::Reason::unanswered, "fixture host");
        };
    };
    script.sessions = {script.dropped(120s), attempt(false)};
    for (int more = 0; more < 50; ++more) script.sessions.push_back(attempt(true));
    RWN_CHECK(script.run() == 0 && script.resumed.size() <= 4U);
    // An attempt that never reached the host waits no longer than before.
    Script network;
    network.sessions = {network.dropped(120s), network.unreachable(Interrupted::Reason::unanswered), network.unreachable(),
                        Script::closed_by_user()};
    RWN_CHECK(network.run() == 0 && network.waits.size() == 3U && network.waits[0] == 1s && network.waits[1] == 11s &&
              network.waits[2] == 4s);
}

// The pairing was removed on the other computer while this window tried to
// come back: it closes every connection before it is secure. It is still
// tried, but after a minute the window says what helps.
inline void a_computer_that_refuses_for_a_minute_is_told() {
    Script script;
    script.sessions.push_back(script.dropped(120s));
    for (int attempt = 0; attempt < 4; ++attempt) script.sessions.push_back(script.unreachable());
    for (int attempt = 0; attempt < 20; ++attempt)
        script.sessions.push_back(script.unreachable(Interrupted::Reason::not_secured));
    script.sessions.push_back(Script::closed_by_user());
    RWN_CHECK(script.run() == 0 && script.refusals.size() == 25U);
    // 3 s an attempt and 5 s between them: 60 s are over with the ninth.
    for (std::size_t index = 0; index < script.refusals.size(); ++index)
        RWN_CHECK(script.refusals[index] == (index >= 13U));
    // Anything else in between, and the minute starts again.
    Script mixed;
    mixed.sessions.push_back(mixed.dropped(120s));
    for (int attempt = 0; attempt < 30; ++attempt)
        mixed.sessions.push_back(mixed.unreachable(attempt % 6 == 5 ? Interrupted::Reason::timeout
                                                                    : Interrupted::Reason::not_secured));
    mixed.sessions.push_back(Script::closed_by_user());
    RWN_CHECK(mixed.run() == 0);
    for (const bool refused : mixed.refusals) RWN_CHECK(!refused);
}

// A first connection that fails is the caller's to explain, at once.
inline void a_first_connection_that_fails_is_final() {
    Script script;
    script.sessions.push_back(script.unreachable());
    RWN_CHECK(final_error(script) == "fixture network" && script.waits.empty());
    Script busy;
    busy.sessions.push_back(busy.ended(rwn::desktop::visual_session_end_busy, true));
    RWN_CHECK(final_error(busy) == "ended 3" && busy.waits.empty());
}

// Decisions and security errors never retry, also while reconnecting.
inline void final_ends_stay_final_while_reconnecting() {
    using namespace rwn::desktop;
    for (const auto reason : {visual_session_end_idle, visual_session_end_revoked, visual_session_end_rejected,
                              visual_session_end_host_disconnect}) {
        for (const bool refused : {false, true}) {
            Script script;
            script.sessions.push_back(script.dropped(60s));
            script.sessions.push_back(script.ended(reason, refused));
            RWN_CHECK(final_error(script) == "ended " + std::to_string(reason) && script.waits.size() == 1U);
        }
    }
    Script pins;
    pins.sessions.push_back(pins.dropped(60s));
    pins.sessions.push_back([](Connected&) -> int { throw rwn::transport::TlsPeerNotPinned("another identity"); });
    RWN_CHECK(final_error(pins) == "another identity" && pins.waits.size() == 1U);
    Script protocol;
    protocol.sessions.push_back(protocol.dropped(60s));
    protocol.sessions.push_back([](Connected&) -> int { throw std::runtime_error("malformed"); });
    RWN_CHECK(final_error(protocol) == "malformed" && protocol.waits.size() == 1U);
    Script cancelled;
    cancelled.sessions.push_back(cancelled.dropped(60s));
    cancelled.sessions.push_back(cancelled.unreachable(Interrupted::Reason::cancelled));
    RWN_CHECK(final_error(cancelled) == "fixture network" && cancelled.waits.size() == 1U);
}

// After a drop the host may still hold the session it has not yet seen end:
// its "busy" is retried for a minute, then it is another device's.
inline void busy_right_after_a_drop_is_the_own_old_session() {
    using rwn::desktop::visual_session_end_busy;
    Script script;
    script.sessions.push_back(script.dropped(120s));
    for (int attempt = 0; attempt < 4; ++attempt)
        script.sessions.push_back(script.ended(visual_session_end_busy, true));
    script.sessions.push_back(Script::closed_by_user());
    RWN_CHECK(script.run() == 0 && script.waits.size() == 5U);

    Script taken;
    taken.sessions.push_back(taken.dropped(120s));
    for (int attempt = 0; attempt < 40; ++attempt)
        taken.sessions.push_back(taken.ended(visual_session_end_busy, true));
    RWN_CHECK(final_error(taken) == "ended 3");
    std::chrono::milliseconds waited{};
    for (const auto wait : taken.waits) waited += wait;
    RWN_CHECK(waited >= 50s && waited <= 65s);

    // The session itself ending as busy (a newer connection took over) is
    // final, however recently this window reconnected.
    Script replaced;
    replaced.sessions.push_back(replaced.dropped(120s));
    replaced.sessions.push_back(replaced.ended(visual_session_end_busy, false, 5s));
    RWN_CHECK(final_error(replaced) == "ended 3" && replaced.waits.size() == 1U);
}

// The graphics driver restarted, or the computer slept: a new session gets a
// new device. One that fails every time is reported instead of retried for
// ever.
inline void a_lost_picture_gets_a_new_session_a_few_times() {
    const auto lost = [](Script& script, const std::chrono::seconds length) {
        return [&script, length](Connected& connected_at) -> int {
            connected_at = script.now;
            script.now += length;
            throw ViewerPictureLost("fixture device removed");
        };
    };
    Script once;
    once.sessions = {lost(once, 60s), Script::closed_by_user()};
    RWN_CHECK(once.run() == 0 && once.waits.size() == 1U);
    Script always;
    for (int session = 0; session < 10; ++session) always.sessions.push_back(lost(always, 2s));
    RWN_CHECK(final_error(always) == "fixture device removed" && always.waits.size() == 3U);
    // Now and then over a long day is not "every time".
    Script rarely;
    for (int session = 0; session < 10; ++session) rarely.sessions.push_back(lost(rarely, 40s));
    rarely.sessions.push_back(Script::closed_by_user());
    RWN_CHECK(rarely.run() == 0 && rarely.waits.size() == 10U);
    // The adapter is not back yet when the next session starts.
    Script waking;
    const auto unavailable = [](Connected&) -> int { throw ViewerPictureLost("fixture no adapter"); };
    waking.sessions = {lost(waking, 60s), unavailable, unavailable, Script::closed_by_user()};
    RWN_CHECK(waking.run() == 0 && waking.waits.size() == 3U);
    // Never had one: the first connection explains itself.
    Script first;
    first.sessions = {unavailable};
    RWN_CHECK(final_error(first) == "fixture no adapter" && first.waits.empty());
}

// Closing the window while it waits ends it quietly.
inline void closing_the_window_ends_the_waiting() {
    Script script;
    script.sessions.push_back(script.dropped(60s));
    script.sessions.push_back(script.unreachable());
    script.closed_in_wait = 2U;
    RWN_CHECK(script.run() == 0 && script.resumed.size() == 2U && script.waits.size() == 2U);
}

// Bounded probes and traces run one session only.
inline void one_session_only_without_retry() {
    Script script;
    script.sessions.push_back([&](Connected& connected_at) -> int {
        connected_at = script.now;
        throw Interrupted(Interrupted::Reason::closed, "fixture network");
    });
    RWN_CHECK(final_error(script, false) == "fixture network" && script.waits.empty());
}

// Sessions that keep dropping are not hammered; one that held starts over.
inline void a_flapping_connection_waits_longer() {
    Script script;
    for (int session = 0; session < 5; ++session) script.sessions.push_back(script.dropped(4s));
    script.sessions.push_back(script.dropped(31s));
    script.sessions.push_back(Script::closed_by_user());
    RWN_CHECK(script.run() == 0);
    RWN_CHECK((script.waits == std::vector<std::chrono::milliseconds>{1s, 2s, 4s, 5s, 5s, 1s}));
}

}  // namespace session_loop_tests

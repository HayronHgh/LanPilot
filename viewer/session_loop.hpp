#pragma once

// The sessions of one viewer window, one after another: what a lost
// connection, a refusal and a final end lead to. Apart from the window, so
// that it is tested without one (tests/session_loop_tests.hpp).

#include "rwn/desktop/desktop.hpp"
#include "rwn/desktop/session_reconnect.hpp"
#include "rwn/transport/tls_byte_channel.hpp"

#include <chrono>
#include <cstdint>
#include <exception>
#include <optional>
#include <stdexcept>

namespace rwn::viewer {

// What a session returns when its connection was lost and a new session
// should follow in the same window.
inline constexpr int reconnect_session_exit = 75;

// A Windows host ended the session with a reason that is not a dropped
// connection. `refused`: it never started, the reason was the host's answer
// to the connection.
class ViewerSessionEnded final : public std::runtime_error {
public:
    explicit ViewerSessionEnded(const std::uint8_t reason, const bool refused = false)
        : std::runtime_error("remote session ended"), reason_(reason), refused_(refused) {}
    [[nodiscard]] std::uint8_t reason() const noexcept { return reason_; }
    [[nodiscard]] bool refused() const noexcept { return refused_; }

private:
    std::uint8_t reason_;
    bool refused_;
};

// This computer cannot go on showing the picture: a graphics driver that
// restarted, an adapter that was gone during sleep. Nothing is wrong with
// the connection or the other computer; a new session gets a new device.
class ViewerPictureLost final : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// run(resumed, connected_at) runs one session and returns its exit code, or
// reconnect_session_exit; it sets connected_at once the host admitted it.
// wait(delay, attempt, refused) waits before the next one and returns false
// when the user closed the window, which ends the loop with 0; `refused`: the
// other computer is there, but has let no attempt in for a minute, so the
// user has to do something about it. Only a broken or
// unreachable connection, and a few times a lost picture, is followed by
// another attempt, and only once the window had a session
// (SessionReconnectPolicy); every other error is rethrown, as is every one
// without `retry`.
template <typename Run, typename Wait, typename Now>
int run_sessions(Run&& run, Wait&& wait, const bool retry, Now&& now) {
    using desktop::SessionEnd;
    using Clock = desktop::SessionReconnectPolicy::Clock;
    desktop::SessionReconnectPolicy policy;
    for (bool resumed = false;; resumed = true) {
        std::optional<Clock::time_point> connected_at;
        std::exception_ptr why;
        auto end = SessionEnd::final;
        try {
            const int result = run(resumed, connected_at);
            if (result != reconnect_session_exit) return result;
            end = SessionEnd::interrupted;
        } catch (const transport::TlsTransportInterrupted& error) {
            using Reason = transport::TlsTransportInterrupted::Reason;
            end = error.reason() == Reason::cancelled     ? SessionEnd::final
                  : error.reason() == Reason::unanswered  ? SessionEnd::unanswered
                  : error.reason() == Reason::not_secured ? SessionEnd::not_secured
                                                          : SessionEnd::interrupted;
            why = std::current_exception();
        } catch (const ViewerPictureLost&) {
            end = SessionEnd::picture;
            why = std::current_exception();
        } catch (const ViewerSessionEnded& ended) {
            if (ended.refused() && ended.reason() == desktop::visual_session_end_busy) end = SessionEnd::busy;
            why = std::current_exception();
        }
        if (connected_at) policy.connected(*connected_at);
        const auto delay = retry ? policy.after(end, now()) : std::nullopt;
        if (!delay) {
            if (why) std::rethrow_exception(why);
            throw std::runtime_error("The connection to the paired computer was lost.");
        }
        if (!wait(*delay, policy.attempts(), policy.refused(now()))) return 0;
    }
}

}  // namespace rwn::viewer

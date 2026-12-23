#pragma once
#include <algorithm>
#include <chrono>
#include <optional>
#include <utility>

namespace rwn::desktop {
// How a session, or an attempt to start one, ended.
enum class SessionEnd {
    // The network: the connection broke, or the attempt did not get through.
    interrupted,
    // The host refused the attempt because it still has a session.
    busy,
    // The viewing computer cannot show the picture any more: its graphics
    // driver restarted, or the adapter was gone during sleep.
    picture,
    // Everything else: either person's decision, trust, a protocol error.
    final,
};

// How long a window that had a session waits before it tries again, or not
// at all. It keeps trying until the user closes it: after 1, 2 and 4 s, then
// every 5 s. A session that held for 30 s starts again at 1 s; one that
// dropped sooner does not, so a flapping connection is not hammered. A new
// session always owns fresh decoder/framebuffer/control/clipboard state.
class SessionReconnectPolicy {
public:
    using Clock=std::chrono::steady_clock;
    static constexpr std::chrono::seconds stable_after{30};
    static constexpr std::chrono::seconds longest_wait{5};
    // How long after a drop "busy" is taken for the session that was lost,
    // which the host has not yet seen end; after that it is another device's.
    static constexpr std::chrono::seconds busy_window{60};
    // A graphics failure that comes back in every session is not cured by
    // the next one.
    static constexpr unsigned picture_attempts{3};

    // The attempt that just ended had been admitted at `now`.
    void connected(Clock::time_point now){connected_at_=now;}
    std::optional<std::chrono::milliseconds> after(SessionEnd end,Clock::time_point now){
        const auto connected=std::exchange(connected_at_,std::nullopt);
        if(connected && now>=*connected+stable_after)attempts_=pictures_=0;
        if(end==SessionEnd::final)return {};
        if(end==SessionEnd::busy){
            if(!lost_at_ || now>=*lost_at_+busy_window)return {};
        }else if(connected)lost_at_=now;
        else if(!lost_at_)return {}; // The first connection: its caller explains the failure.
        if(end==SessionEnd::picture && ++pictures_>picture_attempts)return {};
        const auto wait=std::min(std::chrono::seconds{1U<<std::min(attempts_,3U)},longest_wait);
        ++attempts_;
        return wait;
    }
    // The attempts since the connection last held.
    unsigned attempts()const noexcept{return attempts_;}
private:
    std::optional<Clock::time_point> connected_at_,lost_at_;
    unsigned attempts_{},pictures_{};
};
}

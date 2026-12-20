#pragma once
// The connect tab's reachability check for paired Windows hosts that
// DNS-SD did not see (mDNS never crosses Tailscale or another VPN).
//
// A check is a plain TCP connect to the host's stored route address on the
// pairing/status port (45444), closed at once: nothing is sent, so nothing
// identifies this controller. A connect that succeeds only says "something
// answers there"; the real connect still runs the full mTLS with the
// pairing's pinned certificates. On the host, a connection that closes
// before its first four bytes is dropped without a log line, a policy
// call, a cooldown or a prompt (windows_host_session.hpp accept_pairing_port).
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace rwn::app {

// True when a TCP connect to `ipv4` (strict dotted quad) on `port` completes
// within `timeout`; the socket is closed at once without sending a byte.
// False for anything else, including a stop request (checked every 50 ms).
[[nodiscard]] bool tcp_connects(std::string_view ipv4, std::uint16_t port, std::chrono::milliseconds timeout,
                                std::stop_token stop);

inline constexpr std::chrono::milliseconds reachability_timeout{2000};

// One reachability check (the app: tcp_connects to pairing_port; fakes in tests).
using ReachabilityProbe = std::function<bool(const std::string& address, std::stop_token stop)>;
// tcp_connects(address, 45444, reachability_timeout, stop).
[[nodiscard]] ReachabilityProbe tcp_reachability_probe();

// Probes the wanted addresses off the caller's thread, each at most once per
// `interval`, and reports the ones that answered. want() and reachable()
// never block on a probe; the destructor stops the running probes (a probe
// is told through its stop token) and joins them.
class ReachabilityMonitor {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr std::chrono::seconds interval{15};
    // A result older than this (the window was hidden, nothing was wanted)
    // is no longer trusted.
    static constexpr std::chrono::seconds stale_after{45};

    explicit ReachabilityMonitor(ReachabilityProbe probe = tcp_reachability_probe(),
                                 std::function<Clock::time_point()> now = [] { return Clock::now(); });
    ~ReachabilityMonitor();
    ReachabilityMonitor(const ReachabilityMonitor&) = delete;
    ReachabilityMonitor& operator=(const ReachabilityMonitor&) = delete;

    // The addresses to watch now (replacing the previous set); starts a
    // probe for each one not probed within `interval` and not running.
    void want(std::vector<std::string> addresses);
    // The wanted addresses whose last probe answered and is not stale.
    [[nodiscard]] std::set<std::string> reachable() const;
    // Probes finished so far (for tests).
    [[nodiscard]] std::size_t completed() const;

private:
    struct Result {
        Clock::time_point started{};
        bool probed{};
        bool running{};
        bool reachable{};
        bool known{};
    };
    void reap();

    ReachabilityProbe probe_;
    std::function<Clock::time_point()> now_;
    mutable std::mutex mutex_;
    std::set<std::string> wanted_;
    std::map<std::string, Result> results_;
    std::size_t completed_{};
    struct Worker {
        std::jthread thread;
        std::shared_ptr<std::atomic_bool> done;
    };
    std::list<Worker> workers_;  // touched only by the owner's thread
};

}  // namespace rwn::app

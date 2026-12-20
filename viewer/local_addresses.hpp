#pragma once
// This computer's IPv4 addresses, VPN adapters included (the adapter enumeration
// the Windows LAN panel had, shared with the app's 這台電腦 tab).
#include <array>
#include <atomic>
#include <chrono>
#include <functional>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace rwn::app {

struct LocalAddress {
    std::wstring ip;              // dotted quad
    std::wstring interface_name;  // the adapter's alias ("Wi-Fi", "Tailscale")

    friend bool operator==(const LocalAddress&, const LocalAddress&) = default;
};

// Preferred unicast IPv4 addresses of interfaces that are up, inside the
// unicast range (is_enrollment_ipv4: any prefix, VPN ones included), no loopback,
// each once. Throws std::system_error when the tables cannot be read.
std::vector<LocalAddress> local_ipv4_addresses();

// One row of the unicast address table: the address, and whether its
// duplicate address detection state is Preferred.
struct UnicastEntry {
    std::array<unsigned char, 4> ip{};
    bool preferred{};
};
// The Preferred entries, dotted, each once (a tentative, duplicate or
// deprecated address is not counted as this computer's).
[[nodiscard]] std::set<std::string> preferred_ipv4_text(std::span<const UnicastEntry> entries);

// Every Preferred IPv4 address of this computer's adapters, in any range
// (VPN adapters such as Tailscale, Radmin VPN or ZeroTier included), dotted,
// each once. The connect tab uses it to leave this computer's own host
// service out. Throws std::system_error when the table cannot be read.
std::set<std::string> this_computer_ipv4();

// A cached answer of `source`: read again once it is `refresh` old, or at the
// next get() after invalidate(). A read that throws is not cached: the
// exception reaches the caller and the next get() reads again.
class LocalAddressCache {
public:
    using Clock = std::chrono::steady_clock;
    using Source = std::function<std::set<std::string>()>;
    static constexpr std::chrono::seconds refresh{30};

    explicit LocalAddressCache(Source source);
    [[nodiscard]] std::set<std::string> get(Clock::time_point now);
    // Safe from any thread (the address change notification's).
    void invalidate() noexcept;

private:
    Source source_;
    std::mutex mutex_;
    std::optional<Clock::time_point> read_at_;
    std::set<std::string> addresses_;
    std::atomic_bool stale_{};
};

// this_computer_ipv4() through one process-wide LocalAddressCache that an
// address change (NotifyUnicastIpAddressChange) invalidates. The connect
// tab refreshes every 2 s; the adapter table is read at most every 30 s
// unless an address changed.
[[nodiscard]] std::set<std::string> cached_this_computer_ipv4();

// 100.64.0.0/10 (Tailscale's CGNAT range), from a dotted quad.
bool is_tailscale_address(std::wstring_view ip);

}  // namespace rwn::app

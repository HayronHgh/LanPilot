#pragma once
#include "rwn/core/enrollment_setup.hpp"

namespace rwn::platform::enrollment {
inline constexpr std::uint16_t pairing_port=45444;
// A strict dotted IPv4 (four decimal parts, no leading zeros) that is a
// route LanPilot pairs and connects to (core::enrollment::is_enrollment_ipv4:
// any unicast address and loopback). Throws for anything else.
std::array<std::byte,4> parse_route_ipv4(std::string_view);
// The same strict dotted form, limited to what a Mac host binds
// (core::enrollment::is_mac_host_ipv4). Throws for anything else.
std::array<std::byte,4> parse_mac_host_ipv4(std::string_view);
// Sources a LanPilot host listener talks to: the same unicast addresses
// (anything but 0.0.0.0/8, 224.0.0.0/4 and 240.0.0.0/4). Every other peer
// is closed before any byte is read. Who may connect is still decided only
// by pairing consent and mTLS with the pinned certificates.
constexpr bool admissible_source_ipv4(const std::array<std::byte,4> ip) noexcept {
    return core::enrollment::is_enrollment_ipv4(ip);
}
void secure_random(std::span<std::byte>);
class Listener {
public:
    virtual ~Listener()=default;
    virtual std::unique_ptr<core::enrollment::EnrollmentChannel> accept(std::chrono::milliseconds)=0;
    virtual std::uint16_t port()const=0;
};
// One explicit unicast address, never the wildcard; no default listener. Native UI explicitly opens
// one bounded pairing window; caller closes Listener on timeout/cancellation.
std::unique_ptr<Listener> listen(std::array<std::byte,4>,std::uint16_t port);
std::unique_ptr<core::enrollment::EnrollmentChannel> connect(std::array<std::byte,4>,std::uint16_t,
    std::chrono::milliseconds,const std::atomic_bool& cancelled);
}

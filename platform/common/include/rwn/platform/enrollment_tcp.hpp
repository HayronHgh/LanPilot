#pragma once
#include "rwn/core/enrollment_setup.hpp"

namespace rwn::platform::enrollment {
inline constexpr std::uint16_t pairing_port=45444;
std::array<std::byte,4> parse_private_ipv4(std::string_view);
// Sources a LanPilot host listener talks to: 10/8, 172.16/12, 192.168/16,
// 169.254/16, 100.64/10 (Tailscale) and 127/8. Every other peer is closed
// before any byte is read.
constexpr bool admissible_source_ipv4(const std::array<std::byte,4> ip) noexcept {
    const auto first=std::to_integer<unsigned>(ip[0]),second=std::to_integer<unsigned>(ip[1]);
    return first==10 || (first==172 && second>=16 && second<=31) || (first==192 && second==168) ||
        (first==169 && second==254) || (first==100 && second>=64 && second<=127) || first==127;
}
void secure_random(std::span<std::byte>);
class Listener {
public:
    virtual ~Listener()=default;
    virtual std::unique_ptr<core::enrollment::EnrollmentChannel> accept(std::chrono::milliseconds)=0;
    virtual std::uint16_t port()const=0;
};
// No wildcard/public address; no default listener. Native UI explicitly opens
// one bounded pairing window; caller closes Listener on timeout/cancellation.
std::unique_ptr<Listener> listen(std::array<std::byte,4>,std::uint16_t port);
std::unique_ptr<core::enrollment::EnrollmentChannel> connect(std::array<std::byte,4>,std::uint16_t,
    std::chrono::milliseconds,const std::atomic_bool& cancelled);
}

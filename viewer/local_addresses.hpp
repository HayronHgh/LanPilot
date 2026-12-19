#pragma once
// This computer's LAN and Tailscale IPv4 addresses (the adapter enumeration
// the Windows LAN panel had, shared with the app's 這台電腦 tab).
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
// enrollment ranges (RFC 1918 and Tailscale's 100.64.0.0/10), no loopback,
// each once. Throws std::system_error when the tables cannot be read.
std::vector<LocalAddress> local_lan_addresses();

// 100.64.0.0/10 (Tailscale's CGNAT range), from a dotted quad.
bool is_tailscale_address(std::wstring_view ip);

}  // namespace rwn::app

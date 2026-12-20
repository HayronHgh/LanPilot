#pragma once
// This computer's IPv4 addresses, VPN adapters included (the adapter enumeration
// the Windows LAN panel had, shared with the app's 這台電腦 tab).
#include <set>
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

// Every IPv4 address of this computer's adapters, in any state and range
// (VPN adapters such as Tailscale, Radmin VPN or ZeroTier included), dotted,
// each once. The connect tab uses it to leave this computer's own host
// service out. Throws std::system_error when the table cannot be read.
std::set<std::string> this_computer_ipv4();

// 100.64.0.0/10 (Tailscale's CGNAT range), from a dotted quad.
bool is_tailscale_address(std::wstring_view ip);

}  // namespace rwn::app

#pragma once
// The "連到其他電腦" tab's model: which devices it lists, under which section,
// and which address a pairing may go to. Pure: no window, no file and no
// network (the name resolver is injected), so it is unit-tested headless.
//
// Trust stays where Plan 1 put it. A paired Windows device is a hosts.json
// record (its pairing id, name and label never change here); the Mac is the
// existing profile; discovery only says that a device is online now and
// where. A discovered name is a hint shown in the list, never used to pair.
#include "host_directory.hpp"

#include <array>
#include <cstddef>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace rwn::app {

struct DeviceEntry {
    enum class Kind { windows, mac } kind{Kind::windows};
    // A paired Windows device: its pairing id. A nearby one: its DNS-SD
    // device id. The Mac: mac_device_key.
    std::string key;
    // A paired Windows device: the record's name. A nearby one: the
    // discovered instance label (a hint only). The Mac: empty (the UI names it).
    std::wstring name;
    bool paired{};
    bool online{};
    // Where it is: the discovered IPv4 while online, else the paired
    // device's most recent stored address. None for the Mac.
    std::optional<std::string> address;
    // The host device id it is known by: a paired Windows device's record
    // (host_device_id, "" while unknown), a nearby device's DNS-SD id (also
    // its key). None for the Mac. 重新配對 replaces a record only with a new
    // pairing of the same id.
    std::string device_id{};

    friend bool operator==(const DeviceEntry&, const DeviceEntry&) = default;
};

inline constexpr std::string_view mac_device_key = "mac";

// This computer, so that its own host service is never listed or offered as
// a target. Both parts are read-only facts the app already has.
struct LocalIdentity {
    // Every IPv4 address of this computer's adapters, VPN adapters included
    // (cached_this_computer_ipv4()), dotted.
    std::set<std::string> ipv4;
    // The first 8 lowercase hex digits of this computer's host device id (the
    // DNS-SD TXT id), from the 這台電腦 tab's management client; "" unknown.
    std::string device_code;
};
// "XXXX-XXXX" (HostState::device_code) -> "xxxxxxxx"; "" for anything else.
[[nodiscard]] std::string device_code_prefix(std::string_view code);

// 我的裝置 = the paired Windows devices (hosts.json order), then the Mac when
// its profile exists. 附近的裝置 = the discovered hosts that match no paired
// device, one per device id, sorted by name. A discovered host matches a
// paired record by device id, or (for a record whose device id is unknown)
// by one of the record's stored addresses; a match marks the record online
// and is never listed again under 附近的裝置.
// mDNS never crosses Tailscale or another VPN: a paired Windows device that
// no discovered host matches is also online when any of its stored routes
// (its addresses, then the address it was paired with) is in `reachable`
// (ReachabilityMonitor's answer for reachability_targets()), and is then shown
// at the first route that answered. Nothing else is ever marked online by it.
// `self` is this computer: a discovered host at one of its addresses, on
// loopback or with its device id is dropped first (never listed, never
// marks a record online), and a paired record with its device id is not
// listed at all.
[[nodiscard]] std::vector<DeviceEntry> merge_device_lists(const std::vector<rwn::viewer::PairedHost>& paired,
                                                          bool mac_profile_present,
                                                          const std::vector<rwn::viewer::DiscoveredHost>& discovered,
                                                          const std::set<std::string>& reachable = {},
                                                          const LocalIdentity& self = {});

// The addresses to check for reachability: every stored route of each paired
// Windows device that no discovered host matches (its addresses, then the
// address it was paired with; valid_route_ipv4 ones only); each once, in
// hosts.json order. The Mac is never one,
// nor a record that is this computer, nor an address of this computer or
// loopback (the probe would reach this computer's own host service).
[[nodiscard]] std::vector<std::string> reachability_targets(const std::vector<rwn::viewer::PairedHost>& paired,
                                                            const std::vector<rwn::viewer::DiscoveredHost>& discovered,
                                                            const LocalIdentity& self = {});

// ---- "＋ 用位址新增" ----

using Ipv4 = std::array<std::byte, 4>;
// A name's IPv4 addresses (GetAddrInfoW, AF_INET in the app; a fake in tests).
using NameResolver = std::function<std::vector<Ipv4>(std::wstring_view name)>;

struct PairAddress {
    enum class Outcome {
        accepted,        // `ipv4` is the address to pair with
        malformed,       // neither a dotted IPv4 nor a DNS name
        not_found,       // a name that resolves to no IPv4
        not_admissible,  // only addresses that are not unicast (0.x, 224.x and above)
    } outcome{Outcome::malformed};
    Ipv4 ipv4{};
};

// True when `text` is written as a dotted IPv4 (digits and dots only): it is
// then checked as an address and never handed to a resolver.
[[nodiscard]] bool looks_like_ipv4(std::wstring_view text) noexcept;

// What the user typed (surrounding blanks ignored): a strict dotted IPv4, or
// a DNS / MagicDNS name resolved through `resolve`. The result is accepted
// only for an address that is both a route (any unicast IPv4, VPN ranges
// included, or loopback) and admissible_source_ipv4; for a name, the first such address
// it resolves to. Nothing else is ever connected to.
[[nodiscard]] PairAddress choose_pairing_address(std::wstring_view text, const NameResolver& resolve);

}  // namespace rwn::app

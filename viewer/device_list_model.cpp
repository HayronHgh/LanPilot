#include "device_list_model.hpp"

#include "rwn/platform/enrollment_tcp.hpp"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <algorithm>
#include <cwctype>
#include <iterator>
#include <set>
#include <tuple>

namespace rwn::app {

namespace {

using rwn::viewer::DiscoveredHost;
using rwn::viewer::PairedHost;

// Names were validated as UTF-8 when stored or discovered; a broken one is
// left empty rather than guessed at (the list names it 未命名的裝置).
[[nodiscard]] std::wstring wide(const std::string_view text) {
    if (text.empty()) return {};
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
                                         nullptr, 0);
    if (size <= 0) return {};
    std::wstring out(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), out.data(), size);
    return out;
}

[[nodiscard]] bool matches(const PairedHost& host, const DiscoveredHost& found) {
    if (!host.host_device_id.empty()) return found.device_id == host.host_device_id;
    // Device id unknown (the record imported from the old slot): a stored
    // address, as HostDirectory::candidates matches it.
    const auto text = rwn::viewer::ipv4_text(found.ipv4);
    return std::ranges::find(host.addresses, text) != host.addresses.end();
}

// A strict dotted IPv4: four decimal parts 0..255, no leading zeros.
[[nodiscard]] std::optional<Ipv4> parse_dotted(const std::wstring_view text) {
    Ipv4 out{};
    std::size_t at = 0;
    for (std::size_t part = 0; part < 4; ++part) {
        if (part > 0) {
            if (at >= text.size() || text[at] != L'.') return std::nullopt;
            ++at;
        }
        const auto start = at;
        unsigned value = 0;
        while (at < text.size() && text[at] >= L'0' && text[at] <= L'9' && at - start < 3) {
            value = value * 10U + static_cast<unsigned>(text[at] - L'0');
            ++at;
        }
        const auto digits = at - start;
        if (digits == 0 || value > 255U || (digits > 1 && text[start] == L'0')) return std::nullopt;
        out[part] = static_cast<std::byte>(value);
    }
    if (at != text.size()) return std::nullopt;
    return out;
}

// A route the desktop connect accepts (any unicast IPv4, loopback)
// that a host listener also admits.
[[nodiscard]] bool pairable(const Ipv4& address) {
    return rwn::core::enrollment::is_enrollment_ipv4(address) &&
           rwn::platform::enrollment::admissible_source_ipv4(address);
}

// RFC 1123 host name: dot-separated labels of 1..63 ASCII letters, digits
// and hyphens, not starting or ending with a hyphen; at most 253 in all.
[[nodiscard]] bool host_name(const std::wstring_view text) {
    if (text.empty() || text.size() > 253) return false;
    std::size_t label = 0;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const wchar_t c = text[i];
        if (c == L'.') {
            if (label == 0 || text[i - 1] == L'-') return false;
            label = 0;
            continue;
        }
        const bool letter = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z');
        const bool digit = c >= L'0' && c <= L'9';
        if (!letter && !digit && c != L'-') return false;
        if (c == L'-' && label == 0) return false;
        if (++label > 63) return false;
    }
    return label > 0 && text.back() != L'-';
}

}  // namespace

namespace {

// Where a paired record is shown while it is not discovered.
[[nodiscard]] std::string stored_address(const PairedHost& host) {
    return host.addresses.empty() ? host.label_ipv4 : host.addresses.front();
}

// Every route a record stored: its addresses (most recent first), then the
// address it was paired with; each once, routes only.
[[nodiscard]] std::vector<std::string> stored_routes(const PairedHost& host) {
    std::vector<std::string> routes;
    const auto add = [&](const std::string& address) {
        if (rwn::viewer::valid_route_ipv4(address) && std::ranges::find(routes, address) == routes.end())
            routes.push_back(address);
    };
    for (const auto& address : host.addresses) add(address);
    add(host.label_ipv4);
    return routes;
}

[[nodiscard]] bool discovered_any(const PairedHost& host, const std::vector<DiscoveredHost>& discovered) {
    return std::ranges::any_of(discovered, [&](const DiscoveredHost& found) { return matches(host, found); });
}

// An address of this computer, or loopback.
[[nodiscard]] bool local_address(const std::string& address, const LocalIdentity& self) {
    return address.starts_with("127.") || self.ipv4.contains(address);
}

[[nodiscard]] bool own_device_id(const std::string_view device_id, const LocalIdentity& self) {
    return !self.device_code.empty() && !device_id.empty() && device_id.starts_with(self.device_code);
}

// A paired record that is this computer (by its device id): never offered.
[[nodiscard]] bool own_record(const PairedHost& host, const LocalIdentity& self) {
    return own_device_id(host.host_device_id, self);
}

// The discovered hosts that are not this computer.
[[nodiscard]] std::vector<DiscoveredHost> others(const std::vector<DiscoveredHost>& discovered,
                                                 const LocalIdentity& self) {
    std::vector<DiscoveredHost> out;
    for (const auto& found : discovered)
        if (!local_address(rwn::viewer::ipv4_text(found.ipv4), self) && !own_device_id(found.device_id, self))
            out.push_back(found);
    return out;
}

[[nodiscard]] bool lower_hex(const std::string_view text) {
    return std::ranges::all_of(text, [](const char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

}  // namespace

std::string device_code_prefix(const std::string_view code) {
    if (code.size() != 9 || code[4] != '-') return {};
    std::string out;
    for (const char c : code) {
        if (c == '-') continue;
        out += (c >= 'A' && c <= 'F') ? static_cast<char>(c - 'A' + 'a') : c;
    }
    return out.size() == 8 && lower_hex(out) ? out : std::string{};
}

std::vector<std::string> reachability_targets(const std::vector<PairedHost>& paired,
                                              const std::vector<DiscoveredHost>& discovered,
                                              const LocalIdentity& self) {
    const auto seen = others(discovered, self);
    std::vector<std::string> targets;
    for (const auto& host : paired) {
        if (own_record(host, self) || discovered_any(host, seen)) continue;
        for (auto& address : stored_routes(host)) {
            if (local_address(address, self) || std::ranges::find(targets, address) != targets.end()) continue;
            targets.push_back(std::move(address));
        }
    }
    return targets;
}

std::vector<DeviceEntry> merge_device_lists(const std::vector<PairedHost>& paired, const bool mac_profile_present,
                                            const std::vector<DiscoveredHost>& all_discovered,
                                            const std::set<std::string>& reachable, const LocalIdentity& self) {
    // This computer's own host service is never listed, nor a target.
    const auto discovered = others(all_discovered, self);
    std::vector<DeviceEntry> mine;
    std::set<std::string> claimed;  // device ids shown under 我的裝置 (or already listed)
    for (const auto& host : paired) {
        if (own_record(host, self)) continue;
        DeviceEntry entry{.kind = DeviceEntry::Kind::windows,
                          .key = host.pairing_id,
                          .name = wide(host.name),
                          .paired = true,
                          .online = false,
                          .address = stored_address(host),
                          .device_id = host.host_device_id};
        for (const auto& found : discovered) {
            if (!matches(host, found)) continue;
            claimed.insert(found.device_id);
            // The first discovered route is where it is now (a link-local
            // one is shown as online but never as its route).
            if (!entry.online && rwn::viewer::valid_route_ipv4(rwn::viewer::ipv4_text(found.ipv4)))
                entry.address = rwn::viewer::ipv4_text(found.ipv4);
            entry.online = true;
        }
        // Not discovered (mDNS stops at a VPN): online when any of its stored
        // routes answered the reachability check (reachability_targets), and
        // then shown at the first route that answered.
        if (!entry.online)
            for (const auto& route : stored_routes(host)) {
                if (local_address(route, self) || !reachable.contains(route)) continue;
                entry.online = true;
                entry.address = route;
                break;
            }
        mine.push_back(std::move(entry));
    }
    if (mac_profile_present)
        mine.push_back({.kind = DeviceEntry::Kind::mac,
                        .key = std::string(mac_device_key),
                        .name = {},
                        .paired = true,
                        .online = false,
                        .address = std::nullopt,
                        .device_id = {}});
    std::vector<DeviceEntry> nearby;
    for (const auto& found : discovered) {
        if (!claimed.insert(found.device_id).second) continue;
        nearby.push_back({.kind = DeviceEntry::Kind::windows,
                          .key = found.device_id,
                          .name = wide(found.instance),
                          .paired = false,
                          .online = true,
                          .address = rwn::viewer::ipv4_text(found.ipv4),
                          .device_id = found.device_id});
    }
    std::ranges::sort(nearby, [](const DeviceEntry& a, const DeviceEntry& b) {
        return std::tie(a.name, a.key) < std::tie(b.name, b.key);
    });
    mine.insert(mine.end(), std::make_move_iterator(nearby.begin()), std::make_move_iterator(nearby.end()));
    return mine;
}

bool looks_like_ipv4(const std::wstring_view text) noexcept {
    return !text.empty() &&
           std::ranges::all_of(text, [](const wchar_t c) { return (c >= L'0' && c <= L'9') || c == L'.'; });
}

PairAddress choose_pairing_address(std::wstring_view text, const NameResolver& resolve) {
    while (!text.empty() && std::iswspace(text.front())) text.remove_prefix(1);
    while (!text.empty() && std::iswspace(text.back())) text.remove_suffix(1);
    using Outcome = PairAddress::Outcome;
    if (looks_like_ipv4(text)) {
        const auto address = parse_dotted(text);
        if (!address) return {Outcome::malformed, {}};
        if (!pairable(*address)) return {Outcome::not_admissible, {}};
        return {Outcome::accepted, *address};
    }
    if (!host_name(text) || !resolve) return {Outcome::malformed, {}};
    const auto addresses = resolve(text);
    if (addresses.empty()) return {Outcome::not_found, {}};
    for (const auto& address : addresses)
        if (pairable(address)) return {Outcome::accepted, address};
    return {Outcome::not_admissible, {}};
}

}  // namespace rwn::app

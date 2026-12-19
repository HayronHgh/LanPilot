#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <windns.h>

namespace rwn::platform::windows {

// One LanPilot host seen on the LAN: a hint of where it is, never a reason
// to trust it. ipv4 is admissible_source_ipv4 and device_id is 32 lowercase
// hex; anything else is not reported.
struct DiscoveredHost {
    std::string instance;   // the instance label (the host's computer name), UTF-8
    std::string device_id;  // TXT id
    std::array<std::byte, 4> ipv4{};
    std::uint16_t port{};

    friend bool operator==(const DiscoveredHost&, const DiscoveredHost&) = default;
};

// Fixed cap on the instances kept (and awaiting a resolve).
inline constexpr std::size_t maximum_discovered_hosts = 64;

class DnsSdDiscovery {
public:
    explicit DnsSdDiscovery(std::wstring service_type = L"_lanpilot._tcp.local");
    ~DnsSdDiscovery();

    DnsSdDiscovery(const DnsSdDiscovery&) = delete;
    DnsSdDiscovery& operator=(const DnsSdDiscovery&) = delete;

    void start();
    void stop() noexcept;
    [[nodiscard]] bool running() const;
    // Full instance names seen ("<instance>.<service type>").
    [[nodiscard]] std::vector<std::string> instance_names() const;
    // Instances resolved to an admissible IPv4 and the host TXT shape
    // (v=2, id=<32 hex>, os=windows); anything else is ignored.
    [[nodiscard]] std::vector<DiscoveredHost> hosts() const;

    struct State;

private:
    std::wstring service_type_;
    std::shared_ptr<State> state_;
};

namespace detail {
// Validates one resolved instance: `full_name` must be "<label>.<service
// type>" with a 1..63 character label without control characters, `ipv4`
// present and admissible, `port` non-zero, and the TXT exactly the three
// pairs v=2, id=<32 lowercase hex>, os=windows. nullopt otherwise.
[[nodiscard]] std::optional<DiscoveredHost> discovered_host(
    std::wstring_view full_name, std::wstring_view service_type, const IP4_ADDRESS* ipv4, std::uint16_t port,
    const std::vector<std::pair<std::wstring, std::wstring>>& txt);
}  // namespace detail

}  // namespace rwn::platform::windows

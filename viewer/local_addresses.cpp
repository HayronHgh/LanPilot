// Moved from windows_lan_ui.cpp (it was local_lan_addresses there).
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

#include "local_addresses.hpp"

#include "rwn/core/enrollment_pairing.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <memory>
#include <system_error>

namespace rwn::app {

std::vector<LocalAddress> local_ipv4_addresses() {
    PMIB_UNICASTIPADDRESS_TABLE raw{};
    const auto result = GetUnicastIpAddressTable(AF_INET, &raw);
    if (result == ERROR_NOT_FOUND) return {};
    if (result != NO_ERROR) throw std::system_error(static_cast<int>(result), std::system_category());
    const std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> table(raw, FreeMibTable);
    std::vector<LocalAddress> addresses;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto& entry = table->Table[i];
        if (entry.DadState != IpDadStatePreferred) continue;
        std::array<std::byte,4> ip{};
        std::memcpy(ip.data(), &entry.Address.Ipv4.sin_addr, ip.size());
        if (ip[0] == std::byte{127} || !rwn::core::enrollment::is_enrollment_ipv4(ip)) continue;
        MIB_IF_ROW2 interface_row{};
        interface_row.InterfaceLuid = entry.InterfaceLuid;
        const auto status = GetIfEntry2(&interface_row);
        if (status == ERROR_FILE_NOT_FOUND || status == ERROR_NOT_FOUND) continue;
        if (status != NO_ERROR) throw std::system_error(static_cast<int>(status), std::system_category());
        if (interface_row.OperStatus != IfOperStatusUp) continue;
        std::wstring text;
        for (const auto byte : ip) {
            if (!text.empty()) text += L'.';
            text += std::to_wstring(std::to_integer<unsigned>(byte));
        }
        if (std::ranges::find(addresses, text, &LocalAddress::ip) == addresses.end())
            addresses.push_back({std::move(text), interface_row.Alias});
    }
    return addresses;
}

std::set<std::string> this_computer_ipv4() {
    PMIB_UNICASTIPADDRESS_TABLE raw{};
    const auto result = GetUnicastIpAddressTable(AF_INET, &raw);
    if (result == ERROR_NOT_FOUND) return {};
    if (result != NO_ERROR) throw std::system_error(static_cast<int>(result), std::system_category());
    const std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> table(raw, FreeMibTable);
    std::set<std::string> addresses;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        std::array<unsigned char, 4> ip{};
        std::memcpy(ip.data(), &table->Table[i].Address.Ipv4.sin_addr, ip.size());
        addresses.insert(std::to_string(ip[0]) + '.' + std::to_string(ip[1]) + '.' + std::to_string(ip[2]) + '.' +
                         std::to_string(ip[3]));
    }
    return addresses;
}

bool is_tailscale_address(const std::wstring_view ip) {
    if (!ip.starts_with(L"100.")) return false;
    unsigned second = 0;
    std::size_t at = 4;
    for (; at < ip.size() && at < 7 && ip[at] >= L'0' && ip[at] <= L'9'; ++at)
        second = second * 10U + static_cast<unsigned>(ip[at] - L'0');
    return at > 4 && at < ip.size() && ip[at] == L'.' && second >= 64U && second <= 127U;
}

}  // namespace rwn::app

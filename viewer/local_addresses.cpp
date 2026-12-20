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
#include <utility>
#include <vector>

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

std::set<std::string> preferred_ipv4_text(const std::span<const UnicastEntry> entries) {
    std::set<std::string> addresses;
    for (const auto& entry : entries)
        if (entry.preferred)
            addresses.insert(std::to_string(entry.ip[0]) + '.' + std::to_string(entry.ip[1]) + '.' +
                             std::to_string(entry.ip[2]) + '.' + std::to_string(entry.ip[3]));
    return addresses;
}

std::set<std::string> this_computer_ipv4() {
    PMIB_UNICASTIPADDRESS_TABLE raw{};
    const auto result = GetUnicastIpAddressTable(AF_INET, &raw);
    if (result == ERROR_NOT_FOUND) return {};
    if (result != NO_ERROR) throw std::system_error(static_cast<int>(result), std::system_category());
    const std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> table(raw, FreeMibTable);
    std::vector<UnicastEntry> entries(table->NumEntries);
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        std::memcpy(entries[i].ip.data(), &table->Table[i].Address.Ipv4.sin_addr, entries[i].ip.size());
        entries[i].preferred = table->Table[i].DadState == IpDadStatePreferred;
    }
    return preferred_ipv4_text(entries);
}

LocalAddressCache::LocalAddressCache(Source source) : source_(std::move(source)) {}

std::set<std::string> LocalAddressCache::get(const Clock::time_point now) {
    const std::scoped_lock lock(mutex_);
    const bool stale = stale_.exchange(false);
    if (!stale && read_at_ && now - *read_at_ < refresh) return addresses_;
    read_at_.reset();
    addresses_ = source_();
    read_at_ = now;
    return addresses_;
}

void LocalAddressCache::invalidate() noexcept { stale_ = true; }

namespace {

// The process-wide cache and its change notification; the notification is
// cancelled (CancelMibChangeNotify2 waits for a running callback) before the
// cache goes away.
struct ProcessAddressCache {
    LocalAddressCache cache{this_computer_ipv4};
    HANDLE notification{};

    ProcessAddressCache() {
        // Without it the cache still refreshes every 30 s.
        if (NotifyUnicastIpAddressChange(AF_INET, &changed, this, FALSE, &notification) != NO_ERROR)
            notification = nullptr;
    }
    ~ProcessAddressCache() {
        if (notification) CancelMibChangeNotify2(notification);
    }
    ProcessAddressCache(const ProcessAddressCache&) = delete;
    ProcessAddressCache& operator=(const ProcessAddressCache&) = delete;

    static void NETIOAPI_API_ changed(const PVOID context, PMIB_UNICASTIPADDRESS_ROW, MIB_NOTIFICATION_TYPE) {
        static_cast<ProcessAddressCache*>(context)->cache.invalidate();
    }
};

}  // namespace

std::set<std::string> cached_this_computer_ipv4() {
    static ProcessAddressCache process;
    return process.cache.get(LocalAddressCache::Clock::now());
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

// DNS-SD advertising of the LanPilotHost service (_lanpilot._tcp.local) on
// the Private interfaces, and the interface lookups it and the firewall use.
#include "rwn/platform/windows/host_service.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <netlistmgr.h>
#include <windns.h>
#include <wrl/client.h>

#include <algorithm>
#include <cwctype>
#include <stdexcept>
#include <string>

namespace rwn::platform::windows {
namespace {

using Microsoft::WRL::ComPtr;

// CLSID_NetworkListManager, spelled out so no uuid library is needed.
constexpr CLSID network_list_manager_clsid{
    0xdcb00c01, 0x570f, 0x4a9b, {0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b}};
constexpr DWORD registration_wait_milliseconds = 5000;
constexpr std::size_t maximum_advertised_interfaces = 16;

class ComScope {
public:
    ComScope() : result_(CoInitializeEx(nullptr, COINIT_MULTITHREADED)) {
        if (FAILED(result_) && result_ != RPC_E_CHANGED_MODE) throw std::runtime_error("COM unavailable");
    }
    ~ComScope() {
        if (SUCCEEDED(result_)) CoUninitialize();
    }
    ComScope(const ComScope&) = delete;
    ComScope& operator=(const ComScope&) = delete;

private:
    HRESULT result_;
};

// IfIndex -> the first IPv4 unicast address.
std::optional<IP4_ADDRESS> interface_ipv4(const std::uint32_t index) {
    ULONG size = 16U * 1024U;
    for (int attempt = 0; attempt < 3; ++attempt) {
        std::vector<std::byte> buffer(size);
        auto* adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
        const auto status = GetAdaptersAddresses(
            AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, adapters,
            &size);
        if (status == ERROR_BUFFER_OVERFLOW) continue;
        if (status != NO_ERROR) return std::nullopt;
        for (auto* adapter = adapters; adapter; adapter = adapter->Next) {
            if (adapter->IfIndex != index) continue;
            for (auto* address = adapter->FirstUnicastAddress; address; address = address->Next) {
                const auto* socket = address->Address.lpSockaddr;
                if (socket && socket->sa_family == AF_INET)
                    return reinterpret_cast<const sockaddr_in*>(socket)->sin_addr.S_un.S_addr;
            }
        }
        return std::nullopt;
    }
    return std::nullopt;
}

std::wstring computer_dns_name() {
    wchar_t name[256]{};
    DWORD size = static_cast<DWORD>(std::size(name));
    if (!GetComputerNameExW(ComputerNameDnsHostname, name, &size) || size == 0)
        throw std::runtime_error("computer name unavailable");
    return {name, size};
}

}  // namespace

struct DnsSdAdvertiser::Registration {
    DNS_SERVICE_REGISTER_REQUEST request{};
    PDNS_SERVICE_INSTANCE instance{};
    HANDLE done{};
    DWORD status{ERROR_IO_PENDING};

    static void WINAPI completed(const DWORD status, PVOID context, PDNS_SERVICE_INSTANCE instance) {
        auto* self = static_cast<Registration*>(context);
        if (instance) DnsServiceFreeInstance(instance);
        self->status = status;
        SetEvent(self->done);
    }
};

DnsSdAdvertiser::DnsSdAdvertiser(std::wstring instance, const std::uint16_t port,
                                 std::vector<std::pair<std::wstring, std::wstring>> txt)
    : DnsSdAdvertiser(std::move(instance), port, std::move(txt), private_interface_indices()) {}

DnsSdAdvertiser::DnsSdAdvertiser(std::wstring instance, const std::uint16_t port,
                                 std::vector<std::pair<std::wstring, std::wstring>> txt,
                                 std::vector<std::uint32_t> interfaces) {
    if (interfaces.size() > maximum_advertised_interfaces) interfaces.resize(maximum_advertised_interfaces);
    const auto service = detail::dns_sd_instance_name(instance);
    const auto host = computer_dns_name() + L".local";
    std::vector<PCWSTR> keys;
    std::vector<PCWSTR> values;
    for (const auto& [key, value] : txt) {
        keys.push_back(key.c_str());
        values.push_back(value.c_str());
    }
    for (const auto index : interfaces) {
        auto address = interface_ipv4(index);
        if (!address) continue;
        auto registration = std::make_unique<Registration>();
        registration->done = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!registration->done) throw std::runtime_error("DNS-SD event unavailable");
        registration->instance = DnsServiceConstructInstance(
            service.c_str(), host.c_str(), &*address, nullptr, port, 0, 0, static_cast<DWORD>(keys.size()),
            keys.data(), values.data());
        if (!registration->instance) {
            CloseHandle(registration->done);
            throw std::runtime_error("DNS-SD instance could not be built");
        }
        registration->request.Version = DNS_QUERY_REQUEST_VERSION1;
        registration->request.InterfaceIndex = index;
        registration->request.pServiceInstance = registration->instance;
        registration->request.pRegisterCompletionCallback = &Registration::completed;
        registration->request.pQueryContext = registration.get();
        const auto status = DnsServiceRegister(&registration->request, nullptr);
        bool registered = false;
        if (status == DNS_REQUEST_PENDING &&
            WaitForSingleObject(registration->done, registration_wait_milliseconds) == WAIT_OBJECT_0)
            registered = registration->status == ERROR_SUCCESS;
        if (!registered) {
            if (status == DNS_REQUEST_PENDING && registration->status == ERROR_IO_PENDING) {
                // The callback may still run: keep its context alive.
                static_cast<void>(registration.release());
                continue;
            }
            DnsServiceFreeInstance(registration->instance);
            CloseHandle(registration->done);
            continue;
        }
        interfaces_.push_back(index);
        registrations_.push_back(std::move(registration));
    }
}

DnsSdAdvertiser::~DnsSdAdvertiser() {
    for (auto& registration : registrations_) {
        ResetEvent(registration->done);
        registration->status = ERROR_IO_PENDING;
        const auto status = DnsServiceDeRegister(&registration->request, nullptr);
        if (status == DNS_REQUEST_PENDING &&
            WaitForSingleObject(registration->done, registration_wait_milliseconds) != WAIT_OBJECT_0) {
            // Still pending: the callback owns the context now.
            static_cast<void>(registration.release());
            continue;
        }
        DnsServiceFreeInstance(registration->instance);
        CloseHandle(registration->done);
    }
}

std::vector<std::uint32_t> private_interface_indices() {
    ComScope com;
    ComPtr<INetworkListManager> manager;
    if (FAILED(CoCreateInstance(network_list_manager_clsid, nullptr, CLSCTX_ALL, __uuidof(INetworkListManager),
                                reinterpret_cast<void**>(manager.GetAddressOf()))))
        throw std::runtime_error("network list unavailable");
    ComPtr<IEnumNetworkConnections> connections;
    if (FAILED(manager->GetNetworkConnections(&connections)) || !connections)
        throw std::runtime_error("network connections unavailable");
    std::vector<std::uint32_t> indices;
    for (std::size_t count = 0; count < 64; ++count) {
        ComPtr<INetworkConnection> connection;
        ULONG fetched{};
        if (connections->Next(1, &connection, &fetched) != S_OK || fetched != 1) break;
        VARIANT_BOOL connected{};
        if (FAILED(connection->get_IsConnected(&connected)) || connected != VARIANT_TRUE) continue;
        ComPtr<INetwork> network;
        NLM_NETWORK_CATEGORY category{};
        if (FAILED(connection->GetNetwork(&network)) || !network || FAILED(network->GetCategory(&category)) ||
            category != NLM_NETWORK_CATEGORY_PRIVATE)
            continue;
        GUID adapter{};
        NET_LUID luid{};
        NET_IFINDEX index{};
        if (FAILED(connection->GetAdapterId(&adapter)) || ConvertInterfaceGuidToLuid(&adapter, &luid) != NO_ERROR ||
            ConvertInterfaceLuidToIndex(&luid, &index) != NO_ERROR)
            continue;
        if (std::find(indices.begin(), indices.end(), index) == indices.end()) indices.push_back(index);
    }
    std::sort(indices.begin(), indices.end());
    return indices;
}

namespace detail {

std::vector<std::pair<std::wstring, std::wstring>> host_dns_sd_txt(const std::string_view device_id) {
    // The id is host_device_id(): 32 lowercase hex characters, nothing else.
    if (device_id.size() != 32 ||
        !std::all_of(device_id.begin(), device_id.end(),
                     [](const char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }))
        throw std::invalid_argument("host device id");
    return {{L"v", L"2"}, {L"id", std::wstring(device_id.begin(), device_id.end())}, {L"os", L"windows"}};
}

std::wstring dns_sd_instance_name(const std::wstring_view instance) {
    if (instance.empty() || instance.size() > 63 || instance.find(L'.') != std::wstring_view::npos ||
        std::any_of(instance.begin(), instance.end(), [](const wchar_t c) { return c < 0x20 || c == 0x7f; }))
        throw std::invalid_argument("DNS-SD instance name");
    return std::wstring(instance) + L"." + std::wstring(host_dns_sd_service);
}

std::optional<std::wstring> tailscale_interface(const std::vector<std::pair<std::wstring, std::wstring>>& adapters) {
    constexpr std::wstring_view needle = L"tailscale";
    for (const auto& [description, friendly] : adapters) {
        std::wstring lower(description);
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](const wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
        if (lower.find(needle) != std::wstring::npos && !friendly.empty()) return friendly;
    }
    return std::nullopt;
}

}  // namespace detail
}  // namespace rwn::platform::windows

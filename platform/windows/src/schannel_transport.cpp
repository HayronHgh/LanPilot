#include "rwn/platform/windows/schannel_transport.hpp"
#include "rwn/platform/windows/debug_log.hpp"
#include "rwn/platform/windows/socket_io_retry.hpp"
#include "rwn/platform/enrollment_tcp.hpp"
#include "rwn/core/accept_gate.hpp"
#include "rwn/core/enrollment_pairing.hpp"

#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#ifndef SCHANNEL_USE_BLACKLISTS
#define SCHANNEL_USE_BLACKLISTS
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <winternl.h>
#include <security.h>
#include <schannel.h>
#include <bcrypt.h>

#include <algorithm>
#include <atomic>
#include <array>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace rwn::platform::windows {
namespace {

using rwn::transport::AcceptedStream;
using rwn::transport::DatagramChannel;
using rwn::transport::EncryptedPlaneEvidence;
using rwn::transport::EncryptedPlaneProtocol;
using rwn::transport::FallbackDatagramPlane;
using rwn::transport::FallbackReliablePlane;
using rwn::transport::QuicTransportSettings;
using rwn::transport::ReceivedDatagram;
using rwn::transport::ReliableStream;
using rwn::transport::StreamPurpose;
using rwn::transport::TransportEndpoint;

constexpr std::size_t maximum_stream_message_bytes = 16U * 1024U * 1024U;
constexpr std::size_t maximum_handshake_bytes = 1024U * 1024U;
constexpr std::size_t maximum_handshake_legs = 32U;
constexpr std::size_t dtls_protocol_overhead_budget = 100U;
constexpr std::size_t frame_header_bytes = 14U;
constexpr std::array<std::uint8_t, 4> frame_magic{'R', 'W', 'F', 1};
constexpr std::array<std::uint8_t, 5> binding_magic{'R', 'W', 'N', 'B', 1};
constexpr std::string_view exporter_label =
    "EXPORTER-RemoteWorkspaceNode-Fallback-v1";
static_assert(detail::socket_would_block == WSAEWOULDBLOCK);
static_assert(detail::socket_interrupted == WSAEINTR);
constexpr std::array<std::uint8_t, 15> exporter_context{
    'r', 'w', 'n', '-', 'f', 'a', 'l', 'l', 'b', 'a', 'c', 'k', '-', 'v', '1'};

[[nodiscard]] bool all_zero(const auto& value) {
    return std::ranges::all_of(
        value, [](const auto byte) { return byte == 0; });
}

[[nodiscard]] bool valid_channel(const DatagramChannel channel) {
    return static_cast<std::uint8_t>(channel) <=
           static_cast<std::uint8_t>(DatagramChannel::pointer);
}

[[nodiscard]] bool valid_purpose(const StreamPurpose purpose) {
    return static_cast<std::uint8_t>(purpose) <=
           static_cast<std::uint8_t>(StreamPurpose::build);
}

[[noreturn]] void fail_status(
    const std::string_view operation, const SECURITY_STATUS status) {
    throw std::runtime_error(
        std::string(operation) + " failed; status=" +
        std::to_string(static_cast<std::int32_t>(status)));
}

[[noreturn]] void fail_winsock(const std::string_view operation) {
    detail::throw_socket_error(operation,WSAGetLastError());
}

[[nodiscard]] std::wstring utf8_to_wide(const std::string_view value) {
    if (value.empty() ||
        value.size() > static_cast<std::size_t>(
                           std::numeric_limits<int>::max())) {
        throw std::invalid_argument("Schannel target name is invalid");
    }
    const auto needed = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), nullptr, 0);
    if (needed <= 0) {
        throw std::invalid_argument("Schannel target name is not UTF-8");
    }
    std::wstring result(static_cast<std::size_t>(needed), L'\0');
    if (MultiByteToWideChar(
            CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
            static_cast<int>(value.size()), result.data(), needed) != needed) {
        throw std::runtime_error("Schannel target name conversion failed");
    }
    return result;
}

class WinsockRuntime {
public:
    WinsockRuntime() {
        WSADATA data{};
        const auto status = WSAStartup(MAKEWORD(2, 2), &data);
        if (status != 0 || LOBYTE(data.wVersion) != 2 ||
            HIBYTE(data.wVersion) != 2) {
            if (status == 0) WSACleanup();
            throw std::runtime_error(
                "Winsock 2.2 initialization failed; status=" +
                std::to_string(status));
        }
    }
    ~WinsockRuntime() { WSACleanup(); }
    WinsockRuntime(const WinsockRuntime&) = delete;
    WinsockRuntime& operator=(const WinsockRuntime&) = delete;
};

void require_winsock() {
    static const WinsockRuntime runtime;
    static_cast<void>(runtime);
}

class SocketHandle {
public:
    SocketHandle() = default;
    explicit SocketHandle(const SOCKET value) : value_(value) {}
    ~SocketHandle() { reset(); }
    SocketHandle(SocketHandle&& other) noexcept
        : value_(std::exchange(other.value_, INVALID_SOCKET)) {}
    SocketHandle& operator=(SocketHandle&& other) noexcept {
        if (this != &other) {
            reset();
            value_ = std::exchange(other.value_, INVALID_SOCKET);
        }
        return *this;
    }
    SocketHandle(const SocketHandle&) = delete;
    SocketHandle& operator=(const SocketHandle&) = delete;

    [[nodiscard]] SOCKET get() const noexcept { return value_; }

private:
    void reset() noexcept {
        if (value_ != INVALID_SOCKET) closesocket(value_);
        value_ = INVALID_SOCKET;
    }
    SOCKET value_{INVALID_SOCKET};
};

class StoreHandle {
public:
    ~StoreHandle() {
        if (value_ != nullptr) CertCloseStore(value_, 0);
    }
    HCERTSTORE value_{};
};

class CertificateHandle {
public:
    ~CertificateHandle() {
        if (value_ != nullptr) CertFreeCertificateContext(value_);
    }
    PCCERT_CONTEXT value_{};
};

class CredentialHandle {
public:
    CredentialHandle() { SecInvalidateHandle(&value_); }
    ~CredentialHandle() {
        if (active_) FreeCredentialsHandle(&value_);
    }
    CredHandle* output() noexcept { return &value_; }
    CredHandle* get() noexcept { return &value_; }
    void activate() noexcept { active_ = true; }

private:
    CredHandle value_{};
    bool active_{};
};

class ContextHandle {
public:
    ContextHandle() { SecInvalidateHandle(&value_); }
    ~ContextHandle() {
        if (active_) DeleteSecurityContext(&value_);
    }
    CtxtHandle* output() noexcept { return &value_; }
    CtxtHandle* get() noexcept { return &value_; }
    [[nodiscard]] bool active() const noexcept { return active_; }
    void activate() noexcept { active_ = true; }

private:
    CtxtHandle value_{};
    bool active_{};
};

[[nodiscard]] std::chrono::steady_clock::time_point deadline_after(
    const std::chrono::milliseconds timeout) {
    if (timeout < std::chrono::milliseconds{1} ||
        timeout > std::chrono::minutes{5}) {
        throw std::invalid_argument("Schannel I/O timeout is invalid");
    }
    return std::chrono::steady_clock::now() + timeout;
}

void wait_socket(
    const SOCKET socket_value, const bool write,
    const std::chrono::steady_clock::time_point deadline,
    const bool connecting = false,core::CancellationToken stop = {}) {
    for (;;) {
    if(stop.stop_requested())throw rwn::transport::TlsTransportInterrupted(rwn::transport::TlsTransportInterrupted::Reason::cancelled,"TCP connection cancelled");
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) throw rwn::transport::TlsTransportInterrupted(rwn::transport::TlsTransportInterrupted::Reason::timeout,"Schannel socket timed out");
    auto remaining = std::chrono::duration_cast<std::chrono::microseconds>(deadline-now);
    if(connecting || stop.stop_possible())remaining=std::min(remaining,std::chrono::microseconds{50'000});
    timeval timeout{
        .tv_sec = static_cast<long>(remaining.count() / 1'000'000),
        .tv_usec = static_cast<long>(remaining.count() % 1'000'000),
    };
    fd_set selected;
    FD_ZERO(&selected);
    FD_SET(socket_value, &selected);
    auto exceptions = selected;
    const auto status = select(
        0, write ? nullptr : &selected, write ? &selected : nullptr,
        connecting ? &exceptions : nullptr, &timeout);
    if (status == 0) continue; // Preserve the original deadline while observing cancellation.
    if (status == SOCKET_ERROR) {
        if (WSAGetLastError() == WSAEINTR) continue;
        fail_winsock("Schannel socket wait");
    }
    return;
    }
}

void send_all(
    const SOCKET socket_value, const std::span<const std::uint8_t> data,
    const std::chrono::steady_clock::time_point deadline,core::CancellationToken stop = {}) {
    std::size_t sent{};
    while (sent < data.size()) {
        const auto amount = detail::retry_nonblocking_socket_io("Schannel TCP send",
            [&] { wait_socket(socket_value, true, deadline,false,stop); }, [&] { return send(
            socket_value,
            reinterpret_cast<const char*>(data.data() + sent),
            static_cast<int>(std::min<std::size_t>(
                data.size() - sent,
                static_cast<std::size_t>(std::numeric_limits<int>::max()))),
            0); }, [] { return WSAGetLastError(); });
        if (amount == 0) throw rwn::transport::TlsTransportInterrupted(rwn::transport::TlsTransportInterrupted::Reason::closed,"Schannel TCP send closed");
        sent += static_cast<std::size_t>(amount);
    }
}

[[nodiscard]] std::vector<std::uint8_t> receive_tcp(
    const SOCKET socket_value,
    const std::chrono::steady_clock::time_point deadline,core::CancellationToken stop = {}) {
    std::array<std::uint8_t, 64U * 1024U> buffer{};
    const auto amount = detail::retry_nonblocking_socket_io("Schannel TCP receive",
        [&] { wait_socket(socket_value, false, deadline,false,stop); }, [&] { return recv(
        socket_value, reinterpret_cast<char*>(buffer.data()),
        static_cast<int>(buffer.size()), 0); }, [] { return WSAGetLastError(); });
    if (amount == 0) throw rwn::transport::TlsTransportInterrupted(rwn::transport::TlsTransportInterrupted::Reason::closed,"Schannel TCP peer closed");
    return {buffer.begin(), buffer.begin() + amount};
}

void send_udp(
    const SOCKET socket_value, const std::span<const std::uint8_t> data,
    const std::chrono::steady_clock::time_point deadline) {
    if (data.empty() ||
        data.size() > static_cast<std::size_t>(
                          std::numeric_limits<int>::max())) {
        throw std::length_error("Schannel UDP packet is outside bounds");
    }
    wait_socket(socket_value, true, deadline);
    const auto amount = send(
        socket_value, reinterpret_cast<const char*>(data.data()),
        static_cast<int>(data.size()), 0);
    if (amount == SOCKET_ERROR) fail_winsock("Schannel UDP send");
    if (static_cast<std::size_t>(amount) != data.size()) {
        throw std::runtime_error("Schannel UDP send was partial");
    }
}

[[nodiscard]] std::vector<std::uint8_t> receive_udp(
    const SOCKET socket_value,
    const std::chrono::steady_clock::time_point deadline) {
    wait_socket(socket_value, false, deadline);
    std::vector<std::uint8_t> buffer(65'535);
    const auto amount = recv(
        socket_value, reinterpret_cast<char*>(buffer.data()),
        static_cast<int>(buffer.size()), 0);
    if (amount == SOCKET_ERROR) fail_winsock("Schannel UDP receive");
    if (amount == 0) throw std::runtime_error("Schannel UDP peer closed");
    buffer.resize(static_cast<std::size_t>(amount));
    return buffer;
}

[[nodiscard]] SocketHandle connect_socket(
    const TransportEndpoint& endpoint, const int socket_type,
    const int protocol, const std::chrono::milliseconds timeout,core::CancellationToken stop = {}) {
    require_winsock();
    const auto deadline=deadline_after(timeout);
    using CancelLookup=INT(WSAAPI*)(LPHANDLE);
    using LookupResult=INT(WSAAPI*)(LPOVERLAPPED);
    // MinGW lacks declarations for these Win8+ entry points. Resolve the
    // documented functions from the already-loaded system Winsock module.
    const auto module=GetModuleHandleW(L"ws2_32.dll");
    const auto cancel_lookup=std::bit_cast<CancelLookup>(GetProcAddress(module,"GetAddrInfoExCancel"));
    const auto lookup_result=std::bit_cast<LookupResult>(GetProcAddress(module,"GetAddrInfoExOverlappedResult"));
    struct Lookup {
        HANDLE event{CreateEventW(nullptr,TRUE,FALSE,nullptr)},cancel_handle{};
        OVERLAPPED overlapped{};PADDRINFOEXW results{};bool pending{};CancelLookup cancel;
        explicit Lookup(CancelLookup c):cancel(c){overlapped.hEvent=event;}
        ~Lookup(){if(pending){cancel(&cancel_handle);WaitForSingleObject(event,INFINITE);}
            if(results)FreeAddrInfoExW(results);
            if(event)CloseHandle(event);}
    } lookup(cancel_lookup);
    if(!module || !cancel_lookup || !lookup_result || !lookup.event)throw std::runtime_error("cancellable name lookup unavailable");
    if(stop.stop_requested())throw rwn::transport::TlsTransportInterrupted(rwn::transport::TlsTransportInterrupted::Reason::cancelled,"name lookup cancelled");
    ADDRINFOEXW hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = socket_type;
    hints.ai_protocol = protocol;
    const auto host=utf8_to_wide(endpoint.host),service=std::to_wstring(endpoint.port);
    timeval lookup_timeout{static_cast<long>(timeout.count()/1000),static_cast<long>((timeout.count()%1000)*1000)};
    auto resolve_status=GetAddrInfoExW(host.c_str(),service.c_str(),NS_DNS,nullptr,&hints,&lookup.results,
        &lookup_timeout,&lookup.overlapped,nullptr,&lookup.cancel_handle);
    if(resolve_status==WSA_IO_PENDING){
        lookup.pending=true;
        for(;;){
            const auto wait=WaitForSingleObject(lookup.event,50);
            if(wait==WAIT_OBJECT_0){lookup.pending=false;resolve_status=lookup_result(&lookup.overlapped);break;}
            if(wait==WAIT_FAILED)throw std::runtime_error("name lookup wait failed");
            if(stop.stop_requested() || std::chrono::steady_clock::now()>=deadline){
                cancel_lookup(&lookup.cancel_handle);WaitForSingleObject(lookup.event,INFINITE);lookup.pending=false;
                throw rwn::transport::TlsTransportInterrupted(stop.stop_requested()?rwn::transport::TlsTransportInterrupted::Reason::cancelled:rwn::transport::TlsTransportInterrupted::Reason::timeout,"name lookup stopped");
            }
        }
    }
    if(stop.stop_requested())throw rwn::transport::TlsTransportInterrupted(rwn::transport::TlsTransportInterrupted::Reason::cancelled,"name lookup cancelled");
    if (resolve_status != 0 || lookup.results == nullptr) {
        throw std::runtime_error(
            "Schannel endpoint resolution failed; status=" +
            std::to_string(resolve_status));
    }
    const auto addresses=lookup.results;
    int last_error{};
    for (;;) {
    if(stop.stop_requested())throw rwn::transport::TlsTransportInterrupted(rwn::transport::TlsTransportInterrupted::Reason::cancelled,"TCP connection cancelled");
    for (auto* address = addresses; address != nullptr;
         address = address->ai_next) {
        SocketHandle candidate(socket(
            address->ai_family, address->ai_socktype,
            address->ai_protocol));
        if (candidate.get() == INVALID_SOCKET) {
            last_error = WSAGetLastError();
            continue;
        }
        u_long nonblocking = 1;
        if (ioctlsocket(candidate.get(), FIONBIO, &nonblocking) != 0) {
            last_error = WSAGetLastError();
            continue;
        }
        auto status = connect(
            candidate.get(), address->ai_addr,
            static_cast<int>(address->ai_addrlen));
        if (status == SOCKET_ERROR) {
            last_error = WSAGetLastError();
            if (last_error != WSAEWOULDBLOCK &&
                last_error != WSAEINPROGRESS) {
                continue;
            }
            // Failed connects signal exceptfds on Winsock. Always inspect
            // SO_ERROR; never report the initial WSAEWOULDBLOCK as the result.
            wait_socket(candidate.get(), true, deadline, true,stop);
            int socket_error{};
            int length = sizeof(socket_error);
            if (getsockopt(
                    candidate.get(), SOL_SOCKET, SO_ERROR,
                    reinterpret_cast<char*>(&socket_error), &length) != 0 ||
                socket_error != 0) {
                last_error = socket_error != 0
                    ? socket_error : WSAGetLastError();
                continue;
            }
        }
        nonblocking = 0;
        if (ioctlsocket(candidate.get(), FIONBIO, &nonblocking) != 0) {
            last_error = WSAGetLastError();
            continue;
        }
        return candidate;
    }
    // A user agent can briefly stop listening between sessions. Retry TCP
    // refusal only, within this invocation's original connection deadline.
    if (protocol != IPPROTO_TCP || last_error != WSAECONNREFUSED ||
        std::chrono::steady_clock::now() >= deadline) break;
    std::this_thread::sleep_until(std::min(deadline,
        std::chrono::steady_clock::now() + std::chrono::milliseconds{50}));
    }
    detail::throw_socket_error("Schannel endpoint connect",last_error);
}

[[nodiscard]] std::uint8_t hex_nibble(const char character) {
    if (character >= '0' && character <= '9') {
        return static_cast<std::uint8_t>(character - '0');
    }
    if (character >= 'a' && character <= 'f') {
        return static_cast<std::uint8_t>(character - 'a' + 10);
    }
    if (character >= 'A' && character <= 'F') {
        return static_cast<std::uint8_t>(character - 'A' + 10);
    }
    throw std::invalid_argument("certificate fingerprint is not hexadecimal");
}

template <std::size_t Size>
[[nodiscard]] std::array<std::uint8_t, Size> parse_hex(
    const std::string_view value) {
    if (value.size() != Size * 2U) {
        throw std::invalid_argument("certificate fingerprint length is invalid");
    }
    std::array<std::uint8_t, Size> result{};
    for (std::size_t index = 0; index < result.size(); ++index) {
        result[index] = static_cast<std::uint8_t>(
            (hex_nibble(value[index * 2U]) << 4U) |
            hex_nibble(value[index * 2U + 1U]));
    }
    if (all_zero(result)) {
        throw std::invalid_argument("certificate fingerprint is zero");
    }
    return result;
}

[[nodiscard]] std::array<std::uint8_t, 32> certificate_sha256(
    const PCCERT_CONTEXT certificate) {
    std::array<std::uint8_t, 32> result{};
    DWORD length = static_cast<DWORD>(result.size());
    if (!CryptHashCertificate2(
            BCRYPT_SHA256_ALGORITHM, 0, nullptr,
            certificate->pbCertEncoded, certificate->cbCertEncoded,
            result.data(), &length) || length != result.size()) {
        throw std::runtime_error("certificate SHA-256 failed");
    }
    return result;
}

[[nodiscard]] std::array<std::uint8_t, 20> certificate_sha1(
    const PCCERT_CONTEXT certificate) {
    std::array<std::uint8_t, 20> result{};
    DWORD length = static_cast<DWORD>(result.size());
    if (!CertGetCertificateContextProperty(
            certificate, CERT_SHA1_HASH_PROP_ID,
            result.data(), &length) || length != result.size()) {
        throw std::runtime_error("certificate SHA-1 property failed");
    }
    return result;
}

[[nodiscard]] std::vector<std::uint8_t> make_alpn(
    const std::string_view alpn) {
    if (alpn.empty() || alpn.size() > 255U) {
        throw std::invalid_argument("Schannel ALPN is invalid");
    }
    constexpr auto protocols_offset =
        offsetof(SEC_APPLICATION_PROTOCOLS, ProtocolLists);
    constexpr auto protocol_offset =
        offsetof(SEC_APPLICATION_PROTOCOL_LIST, ProtocolList);
    const auto list_bytes = protocol_offset + 1U + alpn.size();
    std::vector<std::uint8_t> result(protocols_offset + list_bytes);
    auto* protocols = reinterpret_cast<SEC_APPLICATION_PROTOCOLS*>(
        result.data());
    protocols->ProtocolListsSize = static_cast<unsigned long>(list_bytes);
    auto& list = protocols->ProtocolLists[0];
    list.ProtoNegoExt = SecApplicationProtocolNegotiationExt_ALPN;
    list.ProtocolListSize = static_cast<unsigned short>(1U + alpn.size());
    list.ProtocolList[0] = static_cast<unsigned char>(alpn.size());
    std::memcpy(list.ProtocolList + 1U, alpn.data(), alpn.size());
    return result;
}

class NativeSchannelChannel {
public:
    NativeSchannelChannel(
        const SchannelFallbackClientOptions& options,
        const TransportEndpoint& endpoint,
        const QuicTransportSettings& settings,
        const bool datagram, const bool dedicated_tcp = false)
        : options_(options), endpoint_(endpoint), settings_(settings),
          datagram_(datagram),
          // The paired label names the certificate; endpoint.host is only
          // where the socket connects. Pin and root checks are unchanged.
          target_name_(options.expected_server_name.empty()
              ? utf8_to_wide(endpoint.host) : options.expected_server_name) {
        if(options_.establishment_stop.stop_requested())throw rwn::transport::TlsTransportInterrupted(rwn::transport::TlsTransportInterrupted::Reason::cancelled,"TLS establishment cancelled");
        open_certificate();
        acquire_credentials();
        socket_ = connect_socket(
            endpoint_, datagram_ ? SOCK_DGRAM : SOCK_STREAM,
            datagram_ ? IPPROTO_UDP : IPPROTO_TCP,
            options_.connect_timeout,options_.establishment_stop);
        core::CancellationCallback cancellation(options_.establishment_stop,[this]()noexcept{cancel_io();});
        if(options_.establishment_stop.stop_requested())throw rwn::transport::TlsTransportInterrupted(rwn::transport::TlsTransportInterrupted::Reason::cancelled,"TLS handshake cancelled");
        try {
            if (dedicated_tcp) configure_dedicated_tcp();
            if (options_.pairing_tag) send_pairing_selector(dedicated_tcp);
            handshake();
        } catch (const rwn::transport::TlsTransportInterrupted& error) {
            using Reason = rwn::transport::TlsTransportInterrupted::Reason;
            if (error.reason() != Reason::closed && error.reason() != Reason::unavailable) throw;
            throw rwn::transport::TlsTransportInterrupted(Reason::not_secured, error.what());
        }
        validate_context();
        query_sizes();
        if(options_.establishment_stop.stop_requested())throw rwn::transport::TlsTransportInterrupted(rwn::transport::TlsTransportInterrupted::Reason::cancelled,"TLS handshake cancelled");
    }

    NativeSchannelChannel(const SchannelFallbackClientOptions& credentials,
                          SocketHandle socket)
        : options_(credentials), inbound_(true), socket_(std::move(socket)) {
        settings_.alpn = std::string(transport::desktop_tcp_alpn);
        core::CancellationCallback cancellation(options_.establishment_stop,
            [this]() noexcept { cancel_io(); });
        configure_dedicated_tcp();
        open_certificate();
        acquire_credentials();
        handshake();
        validate_context();
        query_sizes();
    }

    // All that a server's channel needs before anyone connects.
    struct CredentialsOnly {
        explicit CredentialsOnly() = default;
    };
    NativeSchannelChannel(CredentialsOnly, const SchannelFallbackClientOptions& credentials)
        : options_(credentials), inbound_(true) {
        open_certificate();
        acquire_credentials();
    }

    [[nodiscard]] const EncryptedPlaneEvidence& evidence() const noexcept {
        return evidence_;
    }

    [[nodiscard]] std::array<std::uint8_t, 32> export_binding() {
        if (datagram_) {
            throw std::logic_error("DTLS context cannot define TLS binding");
        }
        auto label = std::string(exporter_label);
        SecPkgContext_KeyingMaterialInfo information{
            .cbLabel = static_cast<WORD>(label.size()),
            .pszLabel = label.data(),
            .cbContextValue = static_cast<WORD>(exporter_context.size()),
            .pbContextValue = const_cast<PBYTE>(exporter_context.data()),
            .cbKeyingMaterial = 32,
        };
        const auto set_status = SetContextAttributesW(
            context_.get(), SECPKG_ATTR_KEYING_MATERIAL_INFO,
            &information, sizeof(information));
        if (set_status != SEC_E_OK) {
            fail_status("Schannel exporter configuration", set_status);
        }
        SecPkgContext_KeyingMaterial material{};
        const auto query_status = QueryContextAttributesW(
            context_.get(), SECPKG_ATTR_KEYING_MATERIAL, &material);
        if (query_status != SEC_E_OK) {
            fail_status("Schannel exporter query", query_status);
        }
        const auto release = std::unique_ptr<void, decltype(&FreeContextBuffer)>(
            material.pbKeyingMaterial, &FreeContextBuffer);
        static_cast<void>(release);
        if (material.cbKeyingMaterial != 32 ||
            material.pbKeyingMaterial == nullptr) {
            throw std::runtime_error("Schannel exporter length is invalid");
        }
        std::array<std::uint8_t, 32> result{};
        std::memcpy(
            result.data(), material.pbKeyingMaterial, result.size());
        if (all_zero(result)) {
            throw std::runtime_error("Schannel exporter is zero");
        }
        return result;
    }

    void set_binding(const std::array<std::uint8_t, 32>& binding) {
        if (all_zero(binding)) {
            throw std::invalid_argument("Schannel binding is zero");
        }
        evidence_.channel_binding = binding;
    }

    void send_plain(
        const std::span<const std::uint8_t> plaintext,
        const std::chrono::milliseconds timeout) {
        if (plaintext.empty() ||
            plaintext.size() > sizes_.cbMaximumMessage) {
            throw std::length_error(
                "Schannel plaintext is outside negotiated bounds");
        }
        std::vector<std::uint8_t> storage(
            static_cast<std::size_t>(sizes_.cbHeader) + plaintext.size() +
            sizes_.cbTrailer);
        SecBuffer buffers[4]{
            {sizes_.cbHeader, SECBUFFER_STREAM_HEADER, storage.data()},
            {static_cast<unsigned long>(plaintext.size()), SECBUFFER_DATA,
             storage.data() + sizes_.cbHeader},
            {sizes_.cbTrailer, SECBUFFER_STREAM_TRAILER,
             storage.data() + sizes_.cbHeader + plaintext.size()},
            {0, SECBUFFER_EMPTY, nullptr},
        };
        std::memcpy(buffers[1].pvBuffer, plaintext.data(), plaintext.size());
        SecBufferDesc descriptor{
            SECBUFFER_VERSION, static_cast<unsigned long>(std::size(buffers)),
            buffers};
        const auto status = EncryptMessage(
            context_.get(), 0, &descriptor, 0);
        if (status != SEC_E_OK) fail_status("Schannel encrypt", status);
        std::vector<std::uint8_t> encrypted;
        encrypted.reserve(storage.size());
        for (const auto& buffer : buffers) {
            if (buffer.cbBuffer == 0 || buffer.pvBuffer == nullptr) continue;
            const auto* begin = static_cast<const std::uint8_t*>(
                buffer.pvBuffer);
            encrypted.insert(
                encrypted.end(), begin, begin + buffer.cbBuffer);
        }
        const auto deadline = deadline_after(timeout);
        if (datagram_) {
            send_udp(socket_.get(), encrypted, deadline);
        } else {
            send_all(socket_.get(), encrypted, deadline,io_stop_.token());
        }
    }

    [[nodiscard]] std::vector<std::uint8_t> receive_plain(
        const std::chrono::milliseconds timeout) {
        const auto deadline = deadline_after(timeout);
        if (datagram_) {
            auto packet = receive_udp(socket_.get(), deadline);
            return decrypt_packet(packet, false);
        }
        while (true) {
            if (encrypted_pending_.empty()) {
                encrypted_pending_ = receive_tcp(socket_.get(), deadline,io_stop_.token());
            }
            auto result = decrypt_packet(encrypted_pending_, true);
            if (!result.empty()) return result;
            const auto more = receive_tcp(socket_.get(), deadline,io_stop_.token());
            if (encrypted_pending_.size() + more.size() >
                maximum_stream_message_bytes + 256U * 1024U) {
                throw std::length_error(
                    "Schannel encrypted receive buffer exceeded bounds");
            }
            encrypted_pending_.insert(
                encrypted_pending_.end(), more.begin(), more.end());
        }
    }

    [[nodiscard]] std::optional<rwn::transport::ConnectionHealth> health() const noexcept {
        DWORD version{};
        TCP_INFO_v0 info{};
        DWORD returned{};
        if (WSAIoctl(socket_.get(), SIO_TCP_INFO, &version, sizeof(version), &info, sizeof(info), &returned, nullptr,
                     nullptr) != 0 ||
            returned < sizeof(info))
            return std::nullopt;
        return rwn::transport::ConnectionHealth{
            .round_trip_us = info.RttUs,
            .unanswered_bytes = info.BytesInFlight,
            .resent_bytes = info.BytesRetrans,
            .resend_timeouts = info.TimeoutEpisodes,
            .sent_bytes = info.BytesOut,
            .received_bytes = info.BytesIn,
        };
    }

    [[nodiscard]] std::size_t maximum_plaintext() const noexcept {
        return sizes_.cbMaximumMessage;
    }

    bool wait_readable(const std::chrono::milliseconds timeout) {
        if (datagram_) throw std::logic_error("idle readiness requires TCP");
        static_cast<void>(deadline_after(timeout));
        if (!encrypted_pending_.empty()) return true;
        const auto us = std::chrono::duration_cast<std::chrono::microseconds>(timeout);
        timeval interval{static_cast<long>(us.count()/1'000'000),
                         static_cast<long>(us.count()%1'000'000)};
        fd_set reads;
        FD_ZERO(&reads);
        FD_SET(socket_.get(), &reads);
        const auto status = select(0, &reads, nullptr, nullptr, &interval);
        if (status == SOCKET_ERROR) fail_winsock("Schannel idle readiness");
        return status != 0;
    }

    void configure_dedicated_tcp() {
        if (datagram_) throw std::logic_error("dedicated channel requires TCP");
        const BOOL enabled = TRUE;
        if (setsockopt(socket_.get(), IPPROTO_TCP, TCP_NODELAY,
                       reinterpret_cast<const char*>(&enabled), sizeof(enabled)) != 0)
            fail_winsock("dedicated TCP_NODELAY");
        if (!detail::watch_connection(socket_.get()))
            debug_log("this connection has no keepalive: a lost peer is noticed late");
        // Keep I/O nonblocking and retry readiness races within the original
        // deadline; WSAEWOULDBLOCK does not imply a failed TLS session.
        u_long nonblocking = 1;
        if (ioctlsocket(socket_.get(), FIONBIO, &nonblocking) != 0)
            fail_winsock("dedicated TCP nonblocking");
    }

    void cancel_io() noexcept { io_stop_.request_stop();static_cast<void>(shutdown(socket_.get(), SD_BOTH)); }

private:
    // Exactly the 16 selector bytes, ahead of the ClientHello on the same
    // socket. Only multi-pairing Windows hosts read it.
    void send_pairing_selector(const bool dedicated_tcp) {
        if (datagram_ || inbound_ || !dedicated_tcp)
            throw std::logic_error("pairing selector requires a dedicated desktop TLS channel");
        const auto selector = transport::encode_pairing_selector(*options_.pairing_tag);
        send_all(socket_.get(),
            {reinterpret_cast<const std::uint8_t*>(selector.data()), selector.size()},
            deadline_after(options_.connect_timeout), io_stop_.token());
    }

    void open_certificate() {
        if (options_.certificate_store_name != L"MY") {
            throw std::invalid_argument(
                "Schannel certificate store must be MY");
        }
        const auto location = options_.certificate_in_machine_store
            ? CERT_SYSTEM_STORE_LOCAL_MACHINE
            : CERT_SYSTEM_STORE_CURRENT_USER;
        store_.value_ = CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W, 0, 0,
            location | CERT_STORE_READONLY_FLAG,
            options_.certificate_store_name.c_str());
        if (store_.value_ == nullptr) {
            throw std::runtime_error(
                "Schannel certificate store open failed; win32=" +
                std::to_string(GetLastError()));
        }
        CRYPT_HASH_BLOB hash{
            static_cast<DWORD>(options_.client_certificate_sha1.size()),
            const_cast<BYTE*>(options_.client_certificate_sha1.data())};
        certificate_.value_ = CertFindCertificateInStore(
            store_.value_, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0, CERT_FIND_SHA1_HASH, &hash, nullptr);
        if (certificate_.value_ == nullptr) {
            throw std::runtime_error(
                "Schannel local certificate was not found; win32=" +
                std::to_string(GetLastError()));
        }
    }

    void acquire_credentials() {
        TLS_PARAMETERS parameters{};
        const DWORD protocol = inbound_ ? SP_PROT_TLS1_3_SERVER : datagram_
            ? SP_PROT_DTLS1_2_CLIENT : SP_PROT_TLS1_3_CLIENT;
        parameters.grbitDisabledProtocols = (inbound_ ? SP_PROT_X_SERVERS : SP_PROT_X_CLIENTS) & ~protocol;
        auto* certificate = certificate_.value_;
        SCH_CREDENTIALS credentials{};
        credentials.dwVersion = SCH_CREDENTIALS_VERSION;
        credentials.cCreds = 1;
        credentials.paCred = &certificate;
        credentials.dwFlags =
            (options_.exclusive_root_der.empty() ? SCH_CRED_AUTO_CRED_VALIDATION
                                                 : SCH_CRED_MANUAL_CRED_VALIDATION) |
            SCH_CRED_NO_DEFAULT_CREDS |
            SCH_CRED_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT |
            // This computer's own certificate, whose root Windows does not
            // know. It would look for one on the network, and a network that
            // does not answer held up the connection by 15 s.
            SCH_CRED_CACHE_ONLY_URL_RETRIEVAL_ON_CREATE |
            SCH_USE_STRONG_CRYPTO;
        if (inbound_) credentials.dwFlags |= SCH_CRED_NO_SYSTEM_MAPPER | SCH_CRED_DISABLE_RECONNECTS;
        if (datagram_) credentials.dwFlags |= SCH_USE_DTLS_ONLY;
        credentials.cTlsParameters = 1;
        credentials.pTlsParameters = &parameters;
        TimeStamp expiry{};
        const auto status = AcquireCredentialsHandleW(
            nullptr, const_cast<wchar_t*>(SCHANNEL_NAME_W),
            inbound_ ? SECPKG_CRED_INBOUND : SECPKG_CRED_OUTBOUND, nullptr, &credentials,
            nullptr, nullptr, credential_.output(), &expiry);
        if (status != SEC_E_OK) {
            throw std::runtime_error("Schannel credential acquisition failed; status=" +
                std::to_string(static_cast<std::int32_t>(status)) + "; key in " + key_provider());
        }
        credential_.activate();
    }

    // Where the certificate says its key is, for the log: Windows refuses a
    // server's key in some places (the TPM) with a status that names none.
    [[nodiscard]] std::string key_provider() const {
        DWORD size{};
        if (!CertGetCertificateContextProperty(certificate_.value_, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &size))
            return "no known place";
        std::vector<std::byte> storage(size);
        if (!CertGetCertificateContextProperty(certificate_.value_, CERT_KEY_PROV_INFO_PROP_ID, storage.data(), &size))
            return "no known place";
        const auto* const place = reinterpret_cast<const CRYPT_KEY_PROV_INFO*>(storage.data());
        std::string name;
        for (const auto* letter = place->pwszProvName; letter != nullptr && *letter != L'\0'; ++letter)
            name += *letter >= L' ' && *letter <= L'~' ? static_cast<char>(*letter) : '?';
        return name.empty() ? "the default provider" : name;
    }

    void handshake() {
        auto alpn = make_alpn(settings_.alpn);
        SecBuffer first_input{
            static_cast<unsigned long>(alpn.size()),
            SECBUFFER_APPLICATION_PROTOCOLS, alpn.data()};
        SecBufferDesc first_descriptor{
            SECBUFFER_VERSION, 1, &first_input};
        std::vector<std::uint8_t> incoming;
        bool first = true;
        const ULONG required =
            ISC_REQ_SEQUENCE_DETECT |
            ISC_REQ_REPLAY_DETECT |
            ISC_REQ_CONFIDENTIALITY |
            ISC_REQ_INTEGRITY |
            (options_.exclusive_root_der.empty() ? ISC_REQ_MUTUAL_AUTH
                                                 : ISC_REQ_MANUAL_CRED_VALIDATION) |
            ISC_REQ_EXTENDED_ERROR |
            ISC_REQ_ALLOCATE_MEMORY |
            ISC_REQ_USE_SUPPLIED_CREDS |
            (datagram_ ? ISC_REQ_DATAGRAM : ISC_REQ_STREAM);
        const auto deadline = deadline_after(options_.connect_timeout);
        if (inbound_) incoming = receive_tcp(socket_.get(), deadline, io_stop_.token());
        for (std::size_t leg = 0; leg < maximum_handshake_legs; ++leg) {
            SecBuffer input_buffers[3]{};
            SecBufferDesc input_descriptor{};
            SecBufferDesc* input{};
            if (first && !inbound_) {
                input = &first_descriptor;
            } else {
                input_buffers[0] = {
                    static_cast<unsigned long>(incoming.size()),
                    SECBUFFER_TOKEN, incoming.data()};
                input_buffers[1] = {0, SECBUFFER_EMPTY, nullptr};
                if (first && inbound_) input_buffers[2] = first_input;
                input_descriptor = {
                    SECBUFFER_VERSION,
                    first && inbound_ ? 3UL : 2UL,
                    input_buffers};
                input = &input_descriptor;
            }
            SecBuffer output_buffer{0, SECBUFFER_TOKEN, nullptr};
            SecBufferDesc output_descriptor{
                SECBUFFER_VERSION, 1, &output_buffer};
            ULONG attributes{};
            TimeStamp expiry{};
            constexpr ULONG server_required = ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT |
                ASC_REQ_CONFIDENTIALITY | ASC_REQ_STREAM | ASC_REQ_MUTUAL_AUTH |
                ASC_REQ_EXTENDED_ERROR | ASC_REQ_ALLOCATE_MEMORY;
            auto status = inbound_ ? AcceptSecurityContext(
                credential_.get(), context_.active() ? context_.get() : nullptr,
                input, server_required, SECURITY_NETWORK_DREP, context_.output(),
                &output_descriptor, &attributes, &expiry) : InitializeSecurityContextW(
                credential_.get(),
                context_.active() ? context_.get() : nullptr,
                target_name_.data(), required, 0, SECURITY_NETWORK_DREP,
                input, 0, context_.output(), &output_descriptor,
                &attributes, &expiry);
            if (!context_.active() && SecIsValidHandle(context_.get())) {
                context_.activate();
            }
            configure_dtls_mtu();
            const auto release_output =
                std::unique_ptr<void, decltype(&FreeContextBuffer)>(
                    output_buffer.pvBuffer, &FreeContextBuffer);
            static_cast<void>(release_output);
            if (status == SEC_I_COMPLETE_NEEDED ||
                status == SEC_I_COMPLETE_AND_CONTINUE) {
                const auto complete_status = CompleteAuthToken(
                    context_.get(), &output_descriptor);
                if (complete_status != SEC_E_OK) {
                    fail_status("Schannel complete auth token", complete_status);
                }
            }
            if (output_buffer.cbBuffer != 0 &&
                output_buffer.pvBuffer != nullptr) {
                const auto token = std::span<const std::uint8_t>(
                    static_cast<const std::uint8_t*>(
                        output_buffer.pvBuffer),
                    output_buffer.cbBuffer);
                if (datagram_) {
                    send_udp(socket_.get(), token, deadline);
                } else {
                    send_all(socket_.get(), token, deadline,io_stop_.token());
                }
            }
            if (status == SEC_E_OK || status == SEC_I_COMPLETE_NEEDED) {
                returned_attributes_ = attributes;
                preserve_handshake_extra(incoming, input_buffers, first && !inbound_);
                return;
            }
            if (status == SEC_E_INCOMPLETE_MESSAGE && !datagram_) {
                const auto more = receive_tcp(socket_.get(), deadline,io_stop_.token());
                if (incoming.size() + more.size() > maximum_handshake_bytes) {
                    throw std::length_error(
                        "Schannel handshake exceeded bounds");
                }
                incoming.insert(incoming.end(), more.begin(), more.end());
                if (!inbound_) first = false;
                continue;
            }
            if (status != SEC_I_CONTINUE_NEEDED &&
                status != SEC_I_COMPLETE_AND_CONTINUE) {
                throw std::runtime_error("Schannel handshake failed; leg=" +
                    std::to_string(leg) + "; input_bytes=" +
                    std::to_string(incoming.size()) + "; status=" +
                    std::to_string(status));
            }
            preserve_handshake_extra(incoming, input_buffers, first && !inbound_);
            // Only SECBUFFER_EXTRA belongs to the next handshake leg. Replaying
            // consumed records feeds Schannel the previous flight twice.
            incoming = std::move(encrypted_pending_);
            first = false;
            if (datagram_) {
                incoming = receive_udp(socket_.get(), deadline);
            } else if (incoming.empty()) {
                incoming = receive_tcp(socket_.get(), deadline,io_stop_.token());
            }
            if (incoming.size() > maximum_handshake_bytes) {
                throw std::length_error("Schannel handshake exceeded bounds");
            }
        }
        throw std::runtime_error("Schannel handshake leg limit exceeded");
    }

    void preserve_handshake_extra(
        const std::vector<std::uint8_t>& incoming,
        std::span<const SecBuffer> buffers, const bool first) {
        if (first || datagram_) {
            encrypted_pending_.clear();
            return;
        }
        std::size_t extra{};
        for (const auto& buffer : buffers) {
            if (buffer.BufferType == SECBUFFER_EXTRA) {
                extra = buffer.cbBuffer;
            }
        }
        if (extra > incoming.size()) {
            throw std::runtime_error(
                "Schannel handshake extra bytes are invalid");
        }
        encrypted_pending_.assign(
            incoming.end() - static_cast<std::ptrdiff_t>(extra),
            incoming.end());
    }

    void configure_dtls_mtu() {
        if (!datagram_ || dtls_mtu_configured_ || !context_.active()) return;
        constexpr auto maximum_mtu =
            static_cast<std::size_t>(std::numeric_limits<unsigned short>::max());
        const auto requested = std::min(
            maximum_mtu,
            settings_.maximum_datagram_bytes + 1U +
                dtls_protocol_overhead_budget);
        SEC_DTLS_MTU mtu{
            .PathMTU = static_cast<unsigned short>(requested),
        };
        const auto status = SetContextAttributesW(
            context_.get(), SECPKG_ATTR_DTLS_MTU, &mtu, sizeof(mtu));
        if (status != SEC_E_OK) {
            fail_status("Schannel DTLS MTU configuration", status);
        }
        dtls_mtu_configured_ = true;
        requested_dtls_mtu_ = mtu.PathMTU;
    }

    void validate_context() {
        const ULONG required = inbound_ ? ASC_RET_CONFIDENTIALITY | ASC_RET_STREAM :
            ISC_RET_CONFIDENTIALITY |
            (datagram_ ? ISC_RET_INTEGRITY : 0UL) |
            // With application-owned roots Schannel cannot assert its automatic
            // trust policy. Below we require the actual local certificate and
            // validate the remote chain, name, revocation and paired fingerprint.
            (options_.exclusive_root_der.empty() ? ISC_RET_MUTUAL_AUTH : 0UL) |
            (datagram_ ? ISC_RET_DATAGRAM : ISC_RET_STREAM);
        if ((returned_attributes_ & required) != required) {
            throw std::runtime_error(
                "Schannel context is missing required attributes; got=" +
                std::to_string(returned_attributes_) + "; required=" +
                std::to_string(required));
        }
        SecPkgContext_ConnectionInfo connection{};
        auto status = QueryContextAttributesW(
            context_.get(), SECPKG_ATTR_CONNECTION_INFO, &connection);
        if (status != SEC_E_OK) {
            fail_status("Schannel connection info", status);
        }
        const DWORD expected_protocol = inbound_ ? SP_PROT_TLS1_3_SERVER : datagram_
            ? SP_PROT_DTLS1_2_CLIENT : SP_PROT_TLS1_3_CLIENT;
        if (connection.dwProtocol != expected_protocol ||
            connection.dwCipherStrength < 128) {
            throw std::runtime_error(
                "Schannel negotiated protocol or cipher is invalid");
        }
        SecPkgContext_ApplicationProtocol application{};
        if (!datagram_) {
            // TLS 1.3 stream integrity is supplied by AEAD; Schannel does not
            // return the standalone SSPI signing attribute on this path.
            SecPkgContext_CipherInfo cipher{};
            status = QueryContextAttributesW(context_.get(), SECPKG_ATTR_CIPHER_INFO, &cipher);
            if (status != SEC_E_OK) fail_status("Schannel cipher query", status);
            if (cipher.dwCipherSuite != 0x1301 && cipher.dwCipherSuite != 0x1302 &&
                cipher.dwCipherSuite != 0x1303)
                throw std::runtime_error("Schannel TLS 1.3 AEAD suite required");
        }
        status = QueryContextAttributesW(
            context_.get(), SECPKG_ATTR_APPLICATION_PROTOCOL, &application);
        if (status != SEC_E_OK) {
            fail_status("Schannel ALPN query", status);
        }
        if (application.ProtoNegoStatus !=
                SecApplicationProtocolNegotiationStatus_Success ||
            application.ProtoNegoExt !=
                SecApplicationProtocolNegotiationExt_ALPN ||
            application.ProtocolIdSize != settings_.alpn.size() ||
            !std::equal(
                settings_.alpn.begin(), settings_.alpn.end(),
                application.ProtocolId)) {
            throw std::runtime_error("Schannel ALPN mismatch");
        }
        if (datagram_) {
            SEC_DTLS_MTU mtu{};
            status = QueryContextAttributesW(
                context_.get(), SECPKG_ATTR_DTLS_MTU, &mtu);
            if (status != SEC_E_OK) {
                fail_status("Schannel DTLS MTU query", status);
            }
            if (!dtls_mtu_configured_ || mtu.PathMTU < requested_dtls_mtu_) {
                throw std::runtime_error(
                    "Schannel DTLS MTU is below the configured bound");
            }
        }

        PCCERT_CONTEXT local{};
        status = QueryContextAttributesW(
            context_.get(), SECPKG_ATTR_LOCAL_CERT_CONTEXT, &local);
        if (status != SEC_E_OK || local == nullptr) {
            if (local != nullptr) CertFreeCertificateContext(local);
            fail_status("Schannel local certificate query", status);
        }
        const CertificateHandle local_guard{local};
        if (certificate_sha1(local) != options_.client_certificate_sha1) {
            throw std::runtime_error(
                "Schannel substituted the local certificate");
        }

        PCCERT_CONTEXT remote{};
        status = QueryContextAttributesW(
            context_.get(), SECPKG_ATTR_REMOTE_CERT_CONTEXT, &remote);
        if (status != SEC_E_OK || remote == nullptr) {
            if (remote != nullptr) CertFreeCertificateContext(remote);
            fail_status("Schannel remote certificate query", status);
        }
        const CertificateHandle remote_guard{remote};
        const auto fingerprint = certificate_sha256(remote);
        if (std::ranges::find(
                options_.allowed_server_certificate_sha256,
                fingerprint) ==
            options_.allowed_server_certificate_sha256.end()) {
            throw transport::TlsPeerNotPinned(
                "Schannel peer certificate is not paired");
        }
        validate_chain(remote);
        evidence_ = {
            .protocol = datagram_
                ? EncryptedPlaneProtocol::dtls12
                : EncryptedPlaneProtocol::tls13,
            .peer_certificate_sha256 = fingerprint,
            .channel_binding = {},
            .chain_validated = true,
            .revocation_checked = true,
        };
    }

    void validate_chain(const PCCERT_CONTEXT remote) {
        // Application-only trust engine. Manual Schannel validation is used
        // only because the platform default engine cannot see this root.
        // Full SSL hostname/policy/revocation checks below remain mandatory.
        StoreHandle roots;
        struct EngineOwner {
            HCERTCHAINENGINE value{};
            ~EngineOwner() { if (value) CertFreeCertificateChainEngine(value); }
        } engine;
        if (!options_.exclusive_root_der.empty()) {
            roots.value_ = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0,
                CERT_STORE_CREATE_NEW_FLAG, nullptr);
            if (!roots.value_ || !CertAddEncodedCertificateToStore(roots.value_,
                    X509_ASN_ENCODING, reinterpret_cast<const BYTE*>(options_.exclusive_root_der.data()),
                    static_cast<DWORD>(options_.exclusive_root_der.size()),
                    CERT_STORE_ADD_NEW, nullptr))
                throw std::runtime_error("application TLS trust root rejected");
            CERT_CHAIN_ENGINE_CONFIG config{};
            if (!options_.exclusive_crl_der.empty() && !CertAddEncodedCRLToStore(
                    roots.value_, X509_ASN_ENCODING,
                    reinterpret_cast<const BYTE*>(options_.exclusive_crl_der.data()),
                    static_cast<DWORD>(options_.exclusive_crl_der.size()), CERT_STORE_ADD_NEW, nullptr))
                throw std::runtime_error("application TLS revocation list rejected");
            config.cbSize = sizeof(config);
            config.hExclusiveRoot = roots.value_;
            if (!CertCreateCertificateChainEngine(&config, &engine.value))
                throw std::runtime_error("application TLS chain engine failed");
        }
        CERT_CHAIN_PARA chain_parameters{};
        chain_parameters.cbSize = sizeof(chain_parameters);
        auto* client_auth = const_cast<char*>(szOID_PKIX_KP_CLIENT_AUTH);
        if (inbound_) {
            chain_parameters.RequestedUsage.Usage.cUsageIdentifier = 1;
            chain_parameters.RequestedUsage.Usage.rgpszUsageIdentifier = &client_auth;
        }
        // With LanPilot's own root everything that counts is here, and a
        // revocation list that is missing or too old refuses the peer. Nothing
        // on the network could change that, only hold up the connection.
        const DWORD offline = options_.exclusive_root_der.empty() ? 0UL
            : CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL | CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY |
              CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE;
        PCCERT_CHAIN_CONTEXT chain{};
        if (!CertGetCertificateChain(
                engine.value, remote, nullptr, remote->hCertStore,
                &chain_parameters,
                CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | offline,
                nullptr, &chain) || chain == nullptr) {
            throw std::runtime_error(
                "Schannel certificate chain failed; win32=" +
                std::to_string(GetLastError()));
        }
        const auto release_chain =
            std::unique_ptr<const CERT_CHAIN_CONTEXT,
                            decltype(&CertFreeCertificateChain)>(
                chain, &CertFreeCertificateChain);
        static_cast<void>(release_chain);
        SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl{};
        ssl.cbSize = sizeof(ssl);
        ssl.dwAuthType = inbound_ ? AUTHTYPE_CLIENT : AUTHTYPE_SERVER;
        ssl.pwszServerName = inbound_ ? nullptr : target_name_.data();
        CERT_CHAIN_POLICY_PARA policy{};
        policy.cbSize = sizeof(policy);
        policy.pvExtraPolicyPara = &ssl;
        CERT_CHAIN_POLICY_STATUS policy_status{};
        policy_status.cbSize = sizeof(policy_status);
        if (!CertVerifyCertificateChainPolicy(
                CERT_CHAIN_POLICY_SSL, chain, &policy, &policy_status) ||
            policy_status.dwError != 0) {
            throw std::runtime_error(
                "Schannel certificate policy failed; status=" +
                std::to_string(policy_status.dwError));
        }
    }

    void query_sizes() {
        const auto status = QueryContextAttributesW(
            context_.get(), SECPKG_ATTR_STREAM_SIZES, &sizes_);
        if (status != SEC_E_OK) {
            fail_status("Schannel message sizes", status);
        }
        if (sizes_.cbMaximumMessage == 0 ||
            sizes_.cbMaximumMessage > 64U * 1024U * 1024U ||
            sizes_.cbHeader > 64U * 1024U ||
            sizes_.cbTrailer > 64U * 1024U) {
            throw std::runtime_error("Schannel message sizes are invalid");
        }
    }

    [[nodiscard]] std::vector<std::uint8_t> decrypt_packet(
        std::vector<std::uint8_t>& encrypted, const bool stream) {
        if (encrypted.empty()) return {};
        SecBuffer buffers[4]{
            {static_cast<unsigned long>(encrypted.size()), SECBUFFER_DATA,
             encrypted.data()},
            {0, SECBUFFER_EMPTY, nullptr},
            {0, SECBUFFER_EMPTY, nullptr},
            {0, SECBUFFER_EMPTY, nullptr},
        };
        SecBufferDesc descriptor{
            SECBUFFER_VERSION, static_cast<unsigned long>(std::size(buffers)),
            buffers};
        const auto status = DecryptMessage(
            context_.get(), &descriptor, 0, nullptr);
        if (status == SEC_E_INCOMPLETE_MESSAGE && stream) return {};
        if (status == SEC_I_CONTEXT_EXPIRED) {
            throw rwn::transport::TlsTransportInterrupted(rwn::transport::TlsTransportInterrupted::Reason::closed,"Schannel peer closed securely");
        }
        if (status == SEC_I_RENEGOTIATE) {
            throw std::runtime_error("Schannel renegotiation is not allowed");
        }
        if (status != SEC_E_OK) fail_status("Schannel decrypt", status);
        std::vector<std::uint8_t> plaintext;
        std::size_t extra{};
        for (const auto& buffer : buffers) {
            if (buffer.BufferType == SECBUFFER_DATA &&
                buffer.cbBuffer != 0 && buffer.pvBuffer != nullptr) {
                const auto* begin = static_cast<const std::uint8_t*>(
                    buffer.pvBuffer);
                plaintext.assign(begin, begin + buffer.cbBuffer);
            } else if (buffer.BufferType == SECBUFFER_EXTRA) {
                extra = buffer.cbBuffer;
            }
        }
        if (extra > encrypted.size() || (!stream && extra != 0)) {
            throw std::runtime_error("Schannel encrypted extra is invalid");
        }
        if (stream) {
            std::vector<std::uint8_t> remaining(
                encrypted.end() - static_cast<std::ptrdiff_t>(extra),
                encrypted.end());
            encrypted = std::move(remaining);
        } else {
            encrypted.clear();
        }
        if (plaintext.empty()) {
            throw std::runtime_error("Schannel decrypted empty record");
        }
        return plaintext;
    }

    core::CancellationSource io_stop_;
    SchannelFallbackClientOptions options_;
    TransportEndpoint endpoint_;
    QuicTransportSettings settings_;
    bool datagram_{};
    bool inbound_{};
    bool dtls_mtu_configured_{};
    unsigned short requested_dtls_mtu_{};
    std::wstring target_name_;
    SocketHandle socket_;
    StoreHandle store_;
    CertificateHandle certificate_;
    CredentialHandle credential_;
    ContextHandle context_;
    ULONG returned_attributes_{};
    SecPkgContext_StreamSizes sizes_{};
    EncryptedPlaneEvidence evidence_{};
    std::vector<std::uint8_t> encrypted_pending_;
};

struct StreamState {
    std::uint32_t id{};
    StreamPurpose purpose{StreamPurpose::control};
    bool incoming{};
    std::deque<std::vector<std::byte>> messages;
    std::size_t queued_bytes{};
};

class TlsConnection;

class SchannelReliableStream final : public ReliableStream {
public:
    SchannelReliableStream(
        std::weak_ptr<TlsConnection> connection,
        std::shared_ptr<StreamState> state)
        : connection_(std::move(connection)), state_(std::move(state)) {}
    void write(std::span<const std::byte> data) override;
    [[nodiscard]] std::vector<std::byte> read() override;

private:
    std::weak_ptr<TlsConnection> connection_;
    std::shared_ptr<StreamState> state_;
};

class TlsConnection final
    : public std::enable_shared_from_this<TlsConnection> {
public:
    TlsConnection(
        std::unique_ptr<NativeSchannelChannel> native,
        const SchannelFallbackClientOptions& options)
        : native_(std::move(native)), options_(options) {}

    [[nodiscard]] std::unique_ptr<ReliableStream> open(
        const StreamPurpose purpose) {
        if (!valid_purpose(purpose)) {
            throw std::invalid_argument("Schannel stream purpose is invalid");
        }
        std::shared_ptr<StreamState> state;
        {
            std::scoped_lock lock(state_mutex_);
            if (streams_.size() >= options_.maximum_streams ||
                next_stream_id_ > std::numeric_limits<std::uint32_t>::max() - 2U) {
                throw std::length_error("Schannel stream limit exceeded");
            }
            state = std::make_shared<StreamState>(StreamState{
                .id = next_stream_id_, .purpose = purpose,
                .incoming = false, .messages = {}, .queued_bytes = 0});
            next_stream_id_ += 2U;
            streams_.emplace(state->id, state);
        }
        try {
            send_frame(1, state->id, purpose, {});
        } catch (...) {
            std::scoped_lock lock(state_mutex_);
            streams_.erase(state->id);
            throw;
        }
        return std::make_unique<SchannelReliableStream>(
            weak_from_this(), std::move(state));
    }

    [[nodiscard]] AcceptedStream accept(
        const std::chrono::milliseconds timeout) {
        const auto deadline = deadline_after(timeout);
        pump_until(deadline, [this] {
            std::scoped_lock lock(state_mutex_);
            return !accepted_.empty();
        });
        std::shared_ptr<StreamState> state;
        {
            std::scoped_lock lock(state_mutex_);
            if (accepted_.empty()) {
                throw std::runtime_error("Schannel stream accept timed out");
            }
            state = std::move(accepted_.front());
            accepted_.pop_front();
        }
        return {
            .purpose = state->purpose,
            .stream = std::make_unique<SchannelReliableStream>(
                weak_from_this(), std::move(state)),
        };
    }

    void write(
        const std::shared_ptr<StreamState>& state,
        const std::span<const std::byte> data) {
        if (data.empty() || data.size() > maximum_stream_message_bytes) {
            throw std::length_error(
                "Schannel stream message is outside bounds");
        }
        {
            std::scoped_lock lock(state_mutex_);
            if (!streams_.contains(state->id)) {
                throw std::runtime_error("Schannel stream is closed");
            }
        }
        send_frame(2, state->id, state->purpose, data);
    }

    [[nodiscard]] std::vector<std::byte> read(
        const std::shared_ptr<StreamState>& state) {
        const auto deadline = deadline_after(options_.io_timeout);
        pump_until(deadline, [this, &state] {
            std::scoped_lock lock(state_mutex_);
            return !state->messages.empty();
        });
        std::scoped_lock lock(state_mutex_);
        if (state->messages.empty()) {
            throw std::runtime_error("Schannel stream read timed out");
        }
        auto result = std::move(state->messages.front());
        state->messages.pop_front();
        state->queued_bytes -= result.size();
        --queued_messages_;
        queued_bytes_ -= result.size();
        return result;
    }

private:
    template <typename Predicate>
    void pump_until(
        const std::chrono::steady_clock::time_point deadline,
        Predicate&& predicate) {
        if (predicate()) return;
        std::unique_lock receive_lock(receive_mutex_, std::defer_lock);
        if (!receive_lock.try_lock_until(deadline)) {
            throw std::runtime_error("Schannel receive serialization timed out");
        }
        while (!predicate()) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                throw std::runtime_error("Schannel receive timed out");
            }
            const auto remaining =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    deadline - now);
            const auto plaintext = native_->receive_plain(
                std::max(remaining, std::chrono::milliseconds{1}));
            if (frame_buffer_.size() + plaintext.size() >
                maximum_stream_message_bytes + frame_header_bytes) {
                throw std::length_error("Schannel frame buffer exceeded bounds");
            }
            frame_buffer_.insert(
                frame_buffer_.end(), plaintext.begin(), plaintext.end());
            parse_frames();
        }
    }

    void send_frame(
        const std::uint8_t type, const std::uint32_t stream_id,
        const StreamPurpose purpose, const std::span<const std::byte> data) {
        const auto length = static_cast<std::uint32_t>(data.size());
        std::vector<std::uint8_t> frame(frame_header_bytes + data.size());
        std::copy(frame_magic.begin(), frame_magic.end(), frame.begin());
        frame[4] = type;
        frame[5] = static_cast<std::uint8_t>((stream_id >> 24U) & 0xffU);
        frame[6] = static_cast<std::uint8_t>((stream_id >> 16U) & 0xffU);
        frame[7] = static_cast<std::uint8_t>((stream_id >> 8U) & 0xffU);
        frame[8] = static_cast<std::uint8_t>(stream_id & 0xffU);
        frame[9] = static_cast<std::uint8_t>(purpose);
        frame[10] = static_cast<std::uint8_t>((length >> 24U) & 0xffU);
        frame[11] = static_cast<std::uint8_t>((length >> 16U) & 0xffU);
        frame[12] = static_cast<std::uint8_t>((length >> 8U) & 0xffU);
        frame[13] = static_cast<std::uint8_t>(length & 0xffU);
        if (!data.empty()) {
            std::memcpy(frame.data() + frame_header_bytes,
                        data.data(), data.size());
        }
        std::scoped_lock send_lock(send_mutex_);
        std::size_t offset{};
        while (offset < frame.size()) {
            const auto amount = std::min<std::size_t>(
                native_->maximum_plaintext(), frame.size() - offset);
            native_->send_plain(
                std::span<const std::uint8_t>(frame).subspan(offset, amount),
                options_.io_timeout);
            offset += amount;
        }
    }

    void parse_frames() {
        while (frame_buffer_.size() >= frame_header_bytes) {
            if (!std::equal(
                    frame_magic.begin(), frame_magic.end(),
                    frame_buffer_.begin())) {
                throw std::runtime_error("Schannel frame magic is invalid");
            }
            const auto type = frame_buffer_[4];
            const auto stream_id =
                (static_cast<std::uint32_t>(frame_buffer_[5]) << 24U) |
                (static_cast<std::uint32_t>(frame_buffer_[6]) << 16U) |
                (static_cast<std::uint32_t>(frame_buffer_[7]) << 8U) |
                static_cast<std::uint32_t>(frame_buffer_[8]);
            const auto purpose = static_cast<StreamPurpose>(frame_buffer_[9]);
            const auto length =
                (static_cast<std::uint32_t>(frame_buffer_[10]) << 24U) |
                (static_cast<std::uint32_t>(frame_buffer_[11]) << 16U) |
                (static_cast<std::uint32_t>(frame_buffer_[12]) << 8U) |
                static_cast<std::uint32_t>(frame_buffer_[13]);
            if (stream_id == 0 || length > maximum_stream_message_bytes ||
                (type == 1 && (length != 0 || !valid_purpose(purpose))) ||
                (type == 2 && length == 0) || (type != 1 && type != 2)) {
                throw std::runtime_error("Schannel frame header is invalid");
            }
            const auto frame_size = frame_header_bytes + length;
            if (frame_buffer_.size() < frame_size) return;
            if (type == 1) {
                receive_open(stream_id, purpose);
            } else {
                receive_data(stream_id, std::span<const std::uint8_t>(
                    frame_buffer_).subspan(frame_header_bytes, length));
            }
            frame_buffer_.erase(
                frame_buffer_.begin(),
                frame_buffer_.begin() +
                    static_cast<std::ptrdiff_t>(frame_size));
        }
    }

    void receive_open(
        const std::uint32_t stream_id, const StreamPurpose purpose) {
        std::scoped_lock lock(state_mutex_);
        if ((stream_id & 1U) != 0U || streams_.contains(stream_id) ||
            streams_.size() >= options_.maximum_streams ||
            accepted_.size() >= options_.maximum_streams) {
            throw std::runtime_error("Schannel peer stream is invalid");
        }
        auto state = std::make_shared<StreamState>(StreamState{
            .id = stream_id, .purpose = purpose, .incoming = true,
            .messages = {}, .queued_bytes = 0});
        streams_.emplace(stream_id, state);
        accepted_.push_back(std::move(state));
    }

    void receive_data(
        const std::uint32_t stream_id,
        const std::span<const std::uint8_t> data) {
        std::scoped_lock lock(state_mutex_);
        const auto found = streams_.find(stream_id);
        if (found == streams_.end() ||
            queued_messages_ >= options_.maximum_queued_stream_messages ||
            queued_bytes_ + data.size() >
                options_.maximum_queued_stream_bytes) {
            throw std::runtime_error("Schannel stream queue exceeded bounds");
        }
        auto message = std::vector<std::byte>(data.size());
        std::memcpy(message.data(), data.data(), data.size());
        found->second->queued_bytes += message.size();
        ++queued_messages_;
        queued_bytes_ += message.size();
        found->second->messages.push_back(std::move(message));
    }

    std::unique_ptr<NativeSchannelChannel> native_;
    SchannelFallbackClientOptions options_;
    std::mutex state_mutex_;
    std::mutex send_mutex_;
    std::timed_mutex receive_mutex_;
    std::unordered_map<std::uint32_t, std::shared_ptr<StreamState>> streams_;
    std::deque<std::shared_ptr<StreamState>> accepted_;
    std::vector<std::uint8_t> frame_buffer_;
    std::uint32_t next_stream_id_{1};
    std::size_t queued_messages_{};
    std::size_t queued_bytes_{};
};

void SchannelReliableStream::write(const std::span<const std::byte> data) {
    const auto connection = connection_.lock();
    if (!connection) throw std::runtime_error("Schannel stream is closed");
    connection->write(state_, data);
}

std::vector<std::byte> SchannelReliableStream::read() {
    const auto connection = connection_.lock();
    if (!connection) throw std::runtime_error("Schannel stream is closed");
    return connection->read(state_);
}

class SchannelTlsPlane final : public FallbackReliablePlane {
public:
    SchannelTlsPlane(
        std::shared_ptr<TlsConnection> connection,
        EncryptedPlaneEvidence evidence)
        : connection_(std::move(connection)), evidence_(std::move(evidence)) {}
    const EncryptedPlaneEvidence& evidence() const override {
        return evidence_;
    }
    std::unique_ptr<ReliableStream> open_stream(
        const StreamPurpose purpose) override {
        return connection_->open(purpose);
    }
    AcceptedStream accept_stream(
        const std::chrono::milliseconds timeout) override {
        return connection_->accept(timeout);
    }

private:
    std::shared_ptr<TlsConnection> connection_;
    EncryptedPlaneEvidence evidence_;
};

class SchannelDtlsPlane final : public FallbackDatagramPlane {
public:
    SchannelDtlsPlane(
        std::unique_ptr<NativeSchannelChannel> native,
        EncryptedPlaneEvidence evidence,
        const std::size_t maximum_datagram_bytes,
        const std::chrono::milliseconds io_timeout)
        : native_(std::move(native)), evidence_(std::move(evidence)),
          maximum_datagram_bytes_(maximum_datagram_bytes),
          io_timeout_(io_timeout) {}

    const EncryptedPlaneEvidence& evidence() const override {
        return evidence_;
    }
    void send_datagram(
        const DatagramChannel channel,
        const std::span<const std::byte> data) override {
        if (!valid_channel(channel) || data.empty() ||
            data.size() > maximum_datagram_bytes_) {
            throw std::length_error("Schannel datagram is outside bounds");
        }
        std::vector<std::uint8_t> plaintext(1U + data.size());
        plaintext[0] = static_cast<std::uint8_t>(channel);
        std::memcpy(plaintext.data() + 1U, data.data(), data.size());
        std::scoped_lock lock(io_mutex_);
        native_->send_plain(plaintext, io_timeout_);
    }
    ReceivedDatagram receive_datagram(
        const std::chrono::milliseconds timeout) override {
        std::scoped_lock lock(io_mutex_);
        const auto plaintext = native_->receive_plain(timeout);
        if (plaintext.size() < 2U ||
            plaintext.size() > maximum_datagram_bytes_ + 1U) {
            throw std::runtime_error(
                "Schannel received datagram is outside bounds");
        }
        const auto channel = static_cast<DatagramChannel>(plaintext[0]);
        if (!valid_channel(channel)) {
            throw std::runtime_error(
                "Schannel received datagram channel is invalid");
        }
        std::vector<std::byte> payload(plaintext.size() - 1U);
        std::memcpy(
            payload.data(), plaintext.data() + 1U, payload.size());
        return {.channel = channel, .payload = std::move(payload)};
    }

private:
    std::unique_ptr<NativeSchannelChannel> native_;
    EncryptedPlaneEvidence evidence_;
    std::size_t maximum_datagram_bytes_{};
    std::chrono::milliseconds io_timeout_{};
    std::mutex io_mutex_;
};

[[nodiscard]] std::vector<std::uint8_t> binding_proof(
    const std::array<std::uint8_t, 32>& binding) {
    std::vector<std::uint8_t> result(
        binding_magic.size() + binding.size());
    std::copy(binding_magic.begin(), binding_magic.end(), result.begin());
    std::copy(binding.begin(), binding.end(),
              result.begin() + static_cast<std::ptrdiff_t>(binding_magic.size()));
    return result;
}

}  // namespace

void validate_schannel_fallback_client_options(
    const SchannelFallbackClientOptions& options) {
    if (!options.exclusive_crl_der.empty() &&
        (options.exclusive_root_der.empty() || options.exclusive_crl_der.size() > 64U*1024U))
        throw std::invalid_argument("application TLS CRL requires bounded data and root");
    if (!options.exclusive_root_der.empty()) {
        if (options.exclusive_root_der.size() > 64U * 1024U)
            throw std::invalid_argument("application TLS trust root exceeds bounds");
        const CertificateHandle parsed{CertCreateCertificateContext(X509_ASN_ENCODING,
            reinterpret_cast<const BYTE*>(options.exclusive_root_der.data()),
            static_cast<DWORD>(options.exclusive_root_der.size()))};
        if (!parsed.value_) throw std::invalid_argument("invalid application TLS trust root DER");
    }
    if (options.expected_server_name.size() > 253U ||
        options.expected_server_name.find(L'\0') != std::wstring::npos)
        throw std::invalid_argument("Schannel expected server name is invalid");
    if (all_zero(options.client_certificate_sha1) ||
        options.allowed_server_certificate_sha256.empty() ||
        options.allowed_server_certificate_sha256.size() > 64U ||
        options.certificate_store_name != L"MY" ||
        options.connect_timeout < std::chrono::milliseconds{100} ||
        options.connect_timeout > std::chrono::minutes{2} ||
        options.io_timeout < std::chrono::milliseconds{100} ||
        options.io_timeout > std::chrono::minutes{5} ||
        options.maximum_streams == 0 || options.maximum_streams > 256U ||
        options.maximum_queued_stream_messages == 0 ||
        options.maximum_queued_stream_messages > 4096U ||
        options.maximum_queued_stream_bytes < maximum_stream_message_bytes ||
        options.maximum_queued_stream_bytes > 256U * 1024U * 1024U) {
        throw std::invalid_argument(
            "Schannel fallback client options are invalid");
    }
    for (const auto& fingerprint :
         options.allowed_server_certificate_sha256) {
        if (all_zero(fingerprint)) {
            throw std::invalid_argument(
                "Schannel server certificate fingerprint is zero");
        }
    }
    auto sorted = options.allowed_server_certificate_sha256;
    std::ranges::sort(sorted);
    if (std::ranges::adjacent_find(sorted) != sorted.end()) {
        throw std::invalid_argument(
            "Schannel server certificate fingerprint is duplicated");
    }
}

std::array<std::uint8_t, 20> parse_schannel_sha1_thumbprint(
    const std::string_view value) {
    return parse_hex<20>(value);
}

std::array<std::uint8_t, 32> parse_schannel_sha256_fingerprint(
    const std::string_view value) {
    return parse_hex<32>(value);
}

class SchannelFallbackClientProvider::Impl {
public:
    explicit Impl(SchannelFallbackClientOptions options)
        : options_(std::move(options)) {
        validate_schannel_fallback_client_options(options_);
        if (options_.pairing_tag)
            throw std::invalid_argument(
                "pairing selector is limited to dedicated desktop TLS");
    }

    std::unique_ptr<FallbackReliablePlane> connect_tls13(
        const TransportEndpoint& endpoint,
        const QuicTransportSettings& settings) {
        rwn::transport::validate_transport_endpoint(endpoint);
        rwn::transport::validate_quic_transport_settings(settings);
        if (!settings.require_tls13 || !settings.enable_fallback) {
            throw std::invalid_argument(
                "Schannel TLS fallback settings are invalid");
        }
        {
            std::scoped_lock lock(binding_mutex_);
            if (pending_binding_) {
                throw std::logic_error(
                    "Schannel fallback already has a pending TLS plane");
            }
        }
        auto native = std::make_unique<NativeSchannelChannel>(
            options_, endpoint, settings, false);
        auto evidence = native->evidence();
        evidence.channel_binding = native->export_binding();
        {
            std::scoped_lock lock(binding_mutex_);
            pending_binding_ = evidence.channel_binding;
            pending_peer_ = evidence.peer_certificate_sha256;
        }
        auto connection = std::make_shared<TlsConnection>(
            std::move(native), options_);
        return std::make_unique<SchannelTlsPlane>(
            std::move(connection), std::move(evidence));
    }

    std::unique_ptr<FallbackDatagramPlane> connect_dtls12(
        const TransportEndpoint& endpoint,
        const QuicTransportSettings& settings) {
        rwn::transport::validate_transport_endpoint(endpoint);
        rwn::transport::validate_quic_transport_settings(settings);
        std::array<std::uint8_t, 32> binding{};
        std::array<std::uint8_t, 32> peer{};
        {
            std::scoped_lock lock(binding_mutex_);
            if (!pending_binding_ || !pending_peer_) {
                throw std::logic_error(
                    "Schannel DTLS requires a new TLS binding");
            }
            binding = *pending_binding_;
            peer = *pending_peer_;
            pending_binding_.reset();
            pending_peer_.reset();
        }
        auto native = std::make_unique<NativeSchannelChannel>(
            options_, endpoint, settings, true);
        if (native->evidence().peer_certificate_sha256 != peer) {
            throw std::runtime_error(
                "Schannel TLS and DTLS peers do not match");
        }
        const auto proof = binding_proof(binding);
        if (proof.size() > native->maximum_plaintext()) {
            throw std::runtime_error(
                "Schannel DTLS binding proof exceeds negotiated bounds");
        }
        native->send_plain(proof, options_.io_timeout);
        if (native->receive_plain(options_.io_timeout) != proof) {
            throw std::runtime_error(
                "Schannel DTLS binding proof was not confirmed");
        }
        if (settings.maximum_datagram_bytes + 1U >
            native->maximum_plaintext()) {
            throw std::runtime_error(
                "Schannel DTLS negotiated datagram bound is too small");
        }
        native->set_binding(binding);
        auto evidence = native->evidence();
        return std::make_unique<SchannelDtlsPlane>(
            std::move(native), std::move(evidence),
            settings.maximum_datagram_bytes, options_.io_timeout);
    }

private:
    SchannelFallbackClientOptions options_;
    std::mutex binding_mutex_;
    std::optional<std::array<std::uint8_t, 32>> pending_binding_;
    std::optional<std::array<std::uint8_t, 32>> pending_peer_;
};

SchannelFallbackClientProvider::SchannelFallbackClientProvider(
    SchannelFallbackClientOptions options)
    : impl_(std::make_unique<Impl>(std::move(options))) {}

SchannelFallbackClientProvider::~SchannelFallbackClientProvider() = default;
SchannelFallbackClientProvider::SchannelFallbackClientProvider(
    SchannelFallbackClientProvider&&) noexcept = default;
SchannelFallbackClientProvider& SchannelFallbackClientProvider::operator=(
    SchannelFallbackClientProvider&&) noexcept = default;

std::unique_ptr<FallbackReliablePlane>
SchannelFallbackClientProvider::connect_tls13(
    const TransportEndpoint& endpoint,
    const QuicTransportSettings& settings) {
    return impl_->connect_tls13(endpoint, settings);
}

std::unique_ptr<FallbackDatagramPlane>
SchannelFallbackClientProvider::connect_dtls12(
    const TransportEndpoint& endpoint,
    const QuicTransportSettings& settings) {
    return impl_->connect_dtls12(endpoint, settings);
}

namespace {
class DedicatedSchannelChannel final : public rwn::transport::TlsByteChannel {
public:
    DedicatedSchannelChannel(const SchannelFallbackClientOptions& options,
                             const TransportEndpoint& endpoint)
        : DedicatedSchannelChannel(std::make_unique<NativeSchannelChannel>(
              options, endpoint, settings(), false, true)) {}

    explicit DedicatedSchannelChannel(std::unique_ptr<NativeSchannelChannel> native)
        : native_(std::move(native)) {
        const auto& verified = native_->evidence();
        peer_ = {verified.peer_certificate_sha256,
                 verified.protocol == EncryptedPlaneProtocol::tls13,
                 verified.chain_validated, verified.revocation_checked};
        rwn::transport::validate_authenticated_peer_evidence(peer_);
    }
    ~DedicatedSchannelChannel() override { cancel(); }
    const rwn::transport::AuthenticatedPeerEvidence& peer() const noexcept override { return peer_; }
    void write(std::span<const std::byte> bytes, std::chrono::milliseconds timeout) override {
        if (bytes.empty() || bytes.size() > rwn::transport::tls_channel_write_limit)
            throw std::length_error("dedicated TLS write exceeds bounds");
        validate_timeout(timeout);
        // Distinct locks: a blocked receive must never hold up outbound input.
        std::scoped_lock lock(write_mutex_);
        require_open();
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        try {
            while (!bytes.empty()) {
                const auto size = std::min(bytes.size(), native_->maximum_plaintext());
                const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
                    deadline - std::chrono::steady_clock::now());
                if (remaining.count() <= 0)
                    throw rwn::transport::TlsTransportInterrupted(
                        rwn::transport::TlsTransportInterrupted::Reason::timeout, "dedicated TLS write timeout");
                native_->send_plain({reinterpret_cast<const std::uint8_t*>(bytes.data()), size}, remaining);
                bytes = bytes.subspan(size);
            }
        } catch (...) { rethrow_io_failure(); }
    }
    std::vector<std::byte> read_some(std::chrono::milliseconds timeout) override {
        validate_timeout(timeout);
        std::scoped_lock lock(read_mutex_);
        require_open();
        try {
            const auto bytes = native_->receive_plain(timeout);
            if (bytes.empty() || bytes.size() > rwn::transport::tls_channel_write_limit)
                throw std::length_error("dedicated TLS read exceeds bounds");
            std::vector<std::byte> result(bytes.size());
            std::memcpy(result.data(), bytes.data(), bytes.size());
            return result;
        } catch (...) { rethrow_io_failure(); }
    }
    bool wait_readable(std::chrono::milliseconds timeout) override {
        validate_timeout(timeout);
        std::scoped_lock lock(read_mutex_);
        require_open();
        try { return native_->wait_readable(timeout); }
        catch (...) { rethrow_io_failure(); }
    }
    void cancel() noexcept override {
        if (!cancelled_.exchange(true) && native_) native_->cancel_io();
    }
    std::optional<rwn::transport::ConnectionHealth> health() const noexcept override { return native_->health(); }
private:
    static QuicTransportSettings settings() {
        QuicTransportSettings result;
        result.alpn = std::string(transport::desktop_tcp_alpn);
        return result;
    }

    [[noreturn]] void rethrow_io_failure(){
        const auto cause=std::current_exception();const auto sibling_cancelled=cancelled_.load();cancel();
        if(sibling_cancelled)throw rwn::transport::TlsTransportInterrupted(rwn::transport::TlsTransportInterrupted::Reason::cancelled,"dedicated TLS channel cancelled");
        std::rethrow_exception(cause);
    }
    static void validate_timeout(std::chrono::milliseconds timeout) {
        if (timeout.count() <= 0 || timeout > std::chrono::seconds(30))
            throw std::invalid_argument("dedicated TLS IO timeout outside bounds");
    }
    void require_open() const {
        if (cancelled_.load()) throw rwn::transport::TlsTransportInterrupted(rwn::transport::TlsTransportInterrupted::Reason::cancelled,"dedicated TLS channel cancelled");
    }
    std::unique_ptr<NativeSchannelChannel> native_;
    rwn::transport::AuthenticatedPeerEvidence peer_{};
    std::mutex read_mutex_, write_mutex_;
    std::atomic<bool> cancelled_{};
};

class AcceptedDesktopChannel final : public SchannelDesktopChannel {
public:
    AcceptedDesktopChannel(std::unique_ptr<NativeSchannelChannel> native,
                           const transport::PairingTag& tag)
        : channel_(std::move(native)), tag_(tag) {}
    const rwn::transport::AuthenticatedPeerEvidence& peer() const noexcept override {
        return channel_.peer();
    }
    void write(std::span<const std::byte> bytes, std::chrono::milliseconds timeout) override {
        channel_.write(bytes, timeout);
    }
    std::vector<std::byte> read_some(std::chrono::milliseconds timeout) override {
        return channel_.read_some(timeout);
    }
    bool wait_readable(std::chrono::milliseconds timeout) override {
        return channel_.wait_readable(timeout);
    }
    void cancel() noexcept override { channel_.cancel(); }
    std::optional<rwn::transport::ConnectionHealth> health() const noexcept override { return channel_.health(); }
    transport::PairingTag pairing_tag() const noexcept override { return tag_; }

private:
    DedicatedSchannelChannel channel_;
    transport::PairingTag tag_;
};

// A real selector arrives right after the connect.
constexpr std::chrono::seconds pairing_selector_timeout{2};
constexpr std::size_t maximum_desktop_credential_sets = 64U;

using PairingSelector = std::array<std::byte, transport::pairing_selector_bytes>;

// The single close used for every selector failure: an abortive reset that
// looks the same whichever check failed and reveals nothing about tags.
void reset_connection(SocketHandle socket) noexcept {
    const linger abortive{1, 0};
    static_cast<void>(setsockopt(socket.get(), SOL_SOCKET, SO_LINGER,
        reinterpret_cast<const char*>(&abortive), sizeof(abortive)));
}
}

std::unique_ptr<rwn::transport::TlsByteChannel> connect_dedicated_tls_channel(
    const SchannelFallbackClientOptions& options, const TransportEndpoint& endpoint) {
    validate_schannel_fallback_client_options(options);
    rwn::transport::validate_transport_endpoint(endpoint);
    return std::make_unique<DedicatedSchannelChannel>(options, endpoint);
}

class SchannelDesktopListener::Impl {
public:
    Impl(std::vector<SchannelDesktopServerOptions> options, const bool host_listener,
         std::string_view bind_ipv4, const std::uint16_t port) {
        // The mode is fixed here; update_credentials cannot switch it.
        host_listener_ = host_listener;
        legacy_ = std::ranges::any_of(
            options, [](const auto& entry) { return entry.legacy_no_selector; });
        if (legacy_ && host_listener_) throw std::invalid_argument("the host listener uses selectors only");
        update_credentials(std::move(options));
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
        const auto host = std::string(bind_ipv4);
        require_winsock();
        if (bind_ipv4.find('\0') != std::string_view::npos ||
            InetPtonA(AF_INET, host.c_str(), &address.sin_addr) != 1)
            throw std::invalid_argument("desktop TLS listener requires an explicit IPv4 address");
        const auto ip = std::bit_cast<std::array<std::byte, 4>>(address.sin_addr);
        // The unattended host's listener alone may bind every interface (with
        // a fixed port): source admission in accept() still closes every peer
        // that is not a unicast IPv4 before reading a byte.
        const bool wildcard = host_listener_ && ip == std::array<std::byte, 4>{} && port != 0;
        if (!wildcard && !core::enrollment::is_enrollment_ipv4(ip))
            throw std::invalid_argument("desktop TLS listener requires a unicast or loopback IPv4 address");
        if (port == 0 && ip[0] != std::byte{127})
            throw std::invalid_argument("automatic desktop TLS port is limited to loopback");
        listener_ = SocketHandle(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        if (listener_.get() == INVALID_SOCKET) fail_winsock("desktop TLS listener socket");
        const BOOL exclusive = TRUE;
        if (setsockopt(listener_.get(), SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                       reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)) != 0)
            fail_winsock("desktop TLS exclusive address");
        u_long nonblocking = 1;
        if (ioctlsocket(listener_.get(), FIONBIO, &nonblocking) != 0 ||
            bind(listener_.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0 ||
            listen(listener_.get(), 16) != 0)
            fail_winsock("desktop TLS bind/listen");
        int length = sizeof(address);
        if (getsockname(listener_.get(), reinterpret_cast<sockaddr*>(&address), &length) != 0)
            fail_winsock("desktop TLS listener endpoint");
        port_ = ntohs(address.sin_port);
    }

    [[nodiscard]] std::unique_ptr<SchannelDesktopChannel> accept(
        const std::chrono::milliseconds timeout, const core::CancellationToken stop) {
        const auto deadline = deadline_after(timeout);
        const std::scoped_lock lock(accept_mutex_);
        if (legacy_) return accept_legacy(deadline, stop);
        // Selector mode: the listener and every connection still sending its
        // 16-byte selector are waited on together, so a silent or slow peer
        // holds only its own gate slot (2 s at most), never this loop or
        // another peer's selector. When the gate is full a newcomer evicts
        // the oldest of them; connections over a per-source limit are
        // reset at once, unread and unlogged. Exactly the 16 selector bytes
        // are read, never more, so the ClientHello that follows stays in the
        // socket for the handshake. A connection whose selector is
        // still arriving when this call ends is kept for the next call.
        for (;;) {
            if (stop.stop_requested())
                throw transport::TlsTransportInterrupted(
                    transport::TlsTransportInterrupted::Reason::cancelled, "desktop TLS accept cancelled");
            auto now = std::chrono::steady_clock::now();
            // Evicted (a newcomer took the slot) or past the deadline: reset.
            // A selector whose bytes are already buffered (they arrived while
            // a handshake held this loop) is read instead.
            std::erase_if(pending_, [&](PendingSelector& entry) {
                if (!entry.ticket.evicted()) {
                    if (now < entry.deadline) return false;
                    u_long buffered{};
                    if (ioctlsocket(entry.socket.get(), FIONREAD, &buffered) == 0 &&
                        buffered >= entry.selector.size() - entry.received)
                        return false;
                }
                reset_connection(std::move(entry.socket));
                return true;
            });
            if (now >= deadline)
                throw transport::TlsTransportInterrupted(
                    transport::TlsTransportInterrupted::Reason::timeout, "Schannel socket timed out");
            auto slice = std::min(std::chrono::duration_cast<std::chrono::microseconds>(deadline - now),
                                  std::chrono::microseconds{50'000});
            fd_set readable;
            FD_ZERO(&readable);
            FD_SET(listener_.get(), &readable);
            for (const auto& entry : pending_) {
                FD_SET(entry.socket.get(), &readable);
                slice = std::min(slice, std::max(std::chrono::duration_cast<std::chrono::microseconds>(
                                                     entry.deadline - now),
                                                 std::chrono::microseconds::zero()));
            }
            timeval wait{
                .tv_sec = static_cast<long>(slice.count() / 1'000'000),
                .tv_usec = static_cast<long>(slice.count() % 1'000'000),
            };
            const auto status = select(0, &readable, nullptr, nullptr, &wait);
            if (status == SOCKET_ERROR) {
                if (WSAGetLastError() == WSAEINTR) continue;
                fail_winsock("desktop TLS accept wait");
            }
            if (status == 0) continue;
            for (auto entry = pending_.begin(); entry != pending_.end();) {
                if (!FD_ISSET(entry->socket.get(), &readable)) {
                    ++entry;
                    continue;
                }
                const auto amount = recv(entry->socket.get(),
                    reinterpret_cast<char*>(entry->selector.data() + entry->received),
                    static_cast<int>(entry->selector.size() - entry->received), 0);
                if (amount == SOCKET_ERROR) {
                    const auto error = WSAGetLastError();
                    if (error == WSAEWOULDBLOCK || error == WSAEINTR) {
                        ++entry;
                        continue;
                    }
                }
                if (amount <= 0) {
                    reset_connection(std::move(entry->socket));
                    entry = pending_.erase(entry);
                    continue;
                }
                entry->received += static_cast<std::size_t>(amount);
                if (entry->received < entry->selector.size()) {
                    ++entry;
                    continue;
                }
                auto socket = std::move(entry->socket);
                const auto selector = entry->selector;
                const auto from = entry->source;
                entry = pending_.erase(entry);  // its gate slot ends here
                const auto selected = transport::decode_pairing_selector(selector);
                if (!selected) {
                    log_refused(from, "no LanPilot connection");
                    reset_connection(std::move(socket));
                    continue;
                }
                if (auto channel = logged_handshake(std::move(socket), from, *selected, deadline, stop)) return channel;
            }
            if (!FD_ISSET(listener_.get(), &readable)) continue;
            sockaddr_in peer{};
            int peer_length = sizeof(peer);
            SocketHandle accepted(::accept(listener_.get(), reinterpret_cast<sockaddr*>(&peer), &peer_length));
            if (accepted.get() == INVALID_SOCKET) {
                const auto error = WSAGetLastError();
                if (error == WSAEWOULDBLOCK || error == WSAEINTR || error == WSAECONNRESET) continue;
                fail_winsock("desktop TLS accept");
            }
            // Source admission comes first: nothing is read from a peer that
            // is not a unicast IPv4 (admissible_source_ipv4), and it gets the
            // same reset as a bad selector; then the gate.
            const auto source = std::bit_cast<std::array<std::byte, 4>>(peer.sin_addr);
            if (peer_length != static_cast<int>(sizeof(peer)) || peer.sin_family != AF_INET ||
                !platform::enrollment::admissible_source_ipv4(source)) {
                reset_connection(std::move(accepted));
                continue;
            }
            now = std::chrono::steady_clock::now();
            auto ticket = gate_.admit(source, now);
            u_long nonblocking = 1;
            if (!ticket || ioctlsocket(accepted.get(), FIONBIO, &nonblocking) != 0) {
                log_refused(source, "too many connections at once");
                reset_connection(std::move(accepted));
                continue;
            }
            pending_.push_back({std::move(accepted), std::move(*ticket), {}, 0, now + pairing_selector_timeout, source});
        }
    }

    [[nodiscard]] std::uint16_t listen_port() const noexcept { return port_; }

    void update_credentials(std::vector<SchannelDesktopServerOptions> options) {
        // Only the unattended host's listener may hold no set (no trusted
        // device yet): every selector is then unknown and reset.
        if ((options.empty() && !host_listener_) || options.size() > maximum_desktop_credential_sets)
            throw std::invalid_argument("desktop TLS listener requires 1 to 64 credential sets");
        const auto legacy = std::ranges::count_if(
            options, [](const auto& entry) { return entry.legacy_no_selector; });
        if (legacy != 0 && options.size() != 1)
            throw std::invalid_argument("desktop TLS legacy mode requires exactly one credential set");
        if ((legacy != 0) != legacy_)
            throw std::invalid_argument("desktop TLS listener mode cannot change");
        auto next = std::make_shared<std::vector<DesktopCredential>>();
        next->reserve(options.size());
        for (const auto& entry : options) {
            if (entry.root_der.empty() || entry.crl_der.empty())
                throw std::invalid_argument("desktop TLS listener requires a root and CRL");
            SchannelFallbackClientOptions credential;
            credential.client_certificate_sha1 = entry.server_certificate_sha1;
            credential.allowed_server_certificate_sha256 = {entry.paired_client_sha256};
            credential.certificate_in_machine_store = entry.certificate_in_machine_store;
            credential.exclusive_root_der = entry.root_der;
            credential.exclusive_crl_der = entry.crl_der;
            validate_schannel_fallback_client_options(credential);
            const auto tag = transport::pairing_tag(entry.root_der);
            if (std::ranges::find(*next, tag, &DesktopCredential::tag) != next->end())
                throw std::invalid_argument("desktop TLS credential sets share a pairing tag");
            next->push_back({tag, std::move(credential)});
        }
        std::scoped_lock lock(credentials_mutex_);
        credentials_ = std::move(next);
    }

private:
    struct DesktopCredential {
        transport::PairingTag tag{};
        SchannelFallbackClientOptions options;
    };
    using CredentialSet = std::vector<DesktopCredential>;
    // A selector-mode connection whose 16-byte selector is still arriving.
    struct PendingSelector {
        SocketHandle socket;
        core::AcceptGate::Ticket ticket;
        PairingSelector selector{};
        std::size_t received{};
        std::chrono::steady_clock::time_point deadline;
        std::array<std::byte, 4> source{};
    };

    [[nodiscard]] static std::string source_text(const std::array<std::byte, 4>& source) {
        std::string text;
        for (const auto part : source) {
            if (!text.empty()) text += '.';
            text += std::to_string(std::to_integer<unsigned>(part));
        }
        return text;
    }
    // A connection that chose no known pairing. At most one line every 5 s
    // with how many there were: a scanner cannot push the rest of the log out.
    void log_refused(const std::array<std::byte, 4>& source, const std::string_view reason) {
        const auto now = std::chrono::steady_clock::now();
        ++refused_;
        if (refused_logged_ && now < *refused_logged_ + std::chrono::seconds{5}) return;
        refused_logged_ = now;
        debug_log("desktop connection from " + source_text(source) + " refused: " + std::string(reason) + " (" +
                  std::to_string(refused_) + " refused so far)");
    }
    // handshake(), with who asked for what, how long it took and how it ended.
    [[nodiscard]] std::unique_ptr<SchannelDesktopChannel> logged_handshake(
        SocketHandle socket, const std::array<std::byte, 4>& source, const transport::PairingTag& selected,
        const std::chrono::steady_clock::time_point deadline, const core::CancellationToken& stop) {
        const auto who = "desktop connection from " + source_text(source) + ", pairing " + transport::pairing_id(selected);
        const auto began = std::chrono::steady_clock::now();
        const auto took = [&] {
            return std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(
                                      std::chrono::steady_clock::now() - began).count()) + " ms";
        };
        try {
            auto channel = handshake(std::move(socket), selected, deadline, stop);
            if (channel) debug_log(who + ": secure channel ready in " + took());
            else log_refused(source, "unknown pairing " + transport::pairing_id(selected));
            return channel;
        } catch (const std::exception& error) {
            debug_log(who + " failed after " + took() + ": " + error.what());
            throw;
        }
    }


    // Today's single-pairing listener: no selector precedes the handshake.
    [[nodiscard]] std::unique_ptr<SchannelDesktopChannel> accept_legacy(
        const std::chrono::steady_clock::time_point deadline, const core::CancellationToken& stop) {
        for (;;) {
            wait_socket(listener_.get(), false, deadline, false, stop);
            sockaddr_in peer{};
            int peer_length = sizeof(peer);
            SocketHandle accepted(::accept(listener_.get(), reinterpret_cast<sockaddr*>(&peer), &peer_length));
            if (accepted.get() == INVALID_SOCKET) {
                const auto error = WSAGetLastError();
                if (error == WSAEWOULDBLOCK || error == WSAEINTR) continue;
                fail_winsock("desktop TLS accept");
            }
            if (peer_length != static_cast<int>(sizeof(peer)) || peer.sin_family != AF_INET ||
                !platform::enrollment::admissible_source_ipv4(
                    std::bit_cast<std::array<std::byte, 4>>(peer.sin_addr))) {
                reset_connection(std::move(accepted));
                continue;
            }
            if (auto channel = handshake(std::move(accepted), std::nullopt, deadline, stop)) return channel;
        }
    }

    // The TLS handshake with the credential set `selected` chose (the only
    // set in legacy mode); nullptr, after a reset, for a tag with no set.
    [[nodiscard]] std::unique_ptr<SchannelDesktopChannel> handshake(
        SocketHandle accepted, const std::optional<transport::PairingTag>& selected,
        const std::chrono::steady_clock::time_point deadline, const core::CancellationToken& stop) {
        // Snapshot after selection: a set replaced from here on does not
        // affect this handshake, and a removed tag is never selected again.
        const auto set = snapshot();
        const auto chosen = legacy_ ? set->begin() : std::ranges::find(*set, *selected, &DesktopCredential::tag);
        if (chosen == set->end()) {
            reset_connection(std::move(accepted));
            return nullptr;
        }
        auto credentials = chosen->options;
        credentials.establishment_stop = stop;
        // The host listener is polled in short accept windows: `timeout`
        // bounds only the wait for a connection there, and every accepted
        // one gets the whole selector and handshake time, however late
        // in the window it arrived. Elsewhere it bounds the whole accept.
        if (!host_listener_) {
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now());
            if (remaining <= std::chrono::milliseconds::zero())
                throw transport::TlsTransportInterrupted(
                    transport::TlsTransportInterrupted::Reason::timeout, "desktop TLS accept timed out");
            credentials.connect_timeout = std::min(credentials.connect_timeout, remaining);
        }
        return std::make_unique<AcceptedDesktopChannel>(
            std::make_unique<NativeSchannelChannel>(credentials, std::move(accepted)), chosen->tag);
    }

    [[nodiscard]] std::shared_ptr<const CredentialSet> snapshot() const {
        std::scoped_lock lock(credentials_mutex_);
        return credentials_;
    }

    bool legacy_{};
    bool host_listener_{};
    mutable std::mutex credentials_mutex_;
    std::shared_ptr<const CredentialSet> credentials_;
    // The selector stage (accept): at most 32 connections at once (the oldest
    // is evicted for a newcomer), 4 from one source, and 30 per 10 s from one
    // source (a session opens three channels, and a Viewer reconnects). All
    // of them and the listener fit one select() set.
    static constexpr std::size_t selector_stage = 32;
    static_assert(selector_stage < FD_SETSIZE);
    core::AcceptGate gate_{{.in_flight = selector_stage, .per_source_in_flight = 4, .per_source = 30,
                            .window = std::chrono::seconds{10}}};
    std::mutex accept_mutex_;
    std::vector<PendingSelector> pending_;
    std::uint64_t refused_{};
    std::optional<std::chrono::steady_clock::time_point> refused_logged_;
    SocketHandle listener_;
    std::uint16_t port_{};
};

SchannelDesktopListener::SchannelDesktopListener(std::vector<SchannelDesktopServerOptions> options,
                                                const std::string_view bind_ipv4,
                                                const std::uint16_t port)
    : impl_(std::make_unique<Impl>(std::move(options), false, bind_ipv4, port)) {}
SchannelDesktopListener::SchannelDesktopListener(HostListener, std::vector<SchannelDesktopServerOptions> options,
                                                const std::string_view bind_ipv4,
                                                const std::uint16_t port)
    : impl_(std::make_unique<Impl>(std::move(options), true, bind_ipv4, port)) {}
SchannelDesktopListener::SchannelDesktopListener(const SchannelDesktopServerOptions& options,
                                                const std::string_view bind_ipv4,
                                                const std::uint16_t port)
    : SchannelDesktopListener(std::vector{options}, bind_ipv4, port) {}
SchannelDesktopListener::~SchannelDesktopListener() = default;

std::unique_ptr<SchannelDesktopChannel> SchannelDesktopListener::accept(
    const std::chrono::milliseconds timeout, core::CancellationToken stop) {
    return impl_->accept(timeout, std::move(stop));
}

void check_desktop_server_credentials(const SchannelDesktopServerOptions& options) {
    SchannelFallbackClientOptions credentials;
    credentials.client_certificate_sha1 = options.server_certificate_sha1;
    credentials.certificate_in_machine_store = options.certificate_in_machine_store;
    credentials.exclusive_root_der = options.root_der;
    credentials.exclusive_crl_der = options.crl_der;
    const NativeSchannelChannel usable(NativeSchannelChannel::CredentialsOnly{}, credentials);
}

std::uint16_t SchannelDesktopListener::listen_port() const noexcept {
    return impl_->listen_port();
}

void SchannelDesktopListener::update_credentials(std::vector<SchannelDesktopServerOptions> options) {
    impl_->update_credentials(std::move(options));
}

void SchannelDesktopListener::update_credentials(const SchannelDesktopServerOptions& options) {
    update_credentials(std::vector{options});
}

bool detail::watch_connection(const std::uintptr_t socket) noexcept {
    // Windows sends ten probes: 10 s of silence and ten seconds without an
    // answer are the stall limit.
    constexpr auto limit = std::chrono::duration_cast<std::chrono::seconds>(transport::connection_stall_limit).count();
    static_assert(limit > 10);
    tcp_keepalive probes{};
    probes.onoff = 1;
    probes.keepalivetime = static_cast<ULONG>((limit - 10) * 1000);
    probes.keepaliveinterval = 1000;
    DWORD returned{};
    const bool asked = WSAIoctl(static_cast<SOCKET>(socket), SIO_KEEPALIVE_VALS, &probes, sizeof(probes), nullptr, 0,
                                &returned, nullptr, nullptr) == 0;
    const auto seconds = static_cast<DWORD>(limit);
    const bool bounded = setsockopt(static_cast<SOCKET>(socket), IPPROTO_TCP, TCP_MAXRT,
                                    reinterpret_cast<const char*>(&seconds), sizeof(seconds)) == 0;
    return asked && bounded;
}

void detail::probe_connection_cancellation(core::CancellationToken stop,const std::function<void()>& on_wait){
    require_winsock();SocketHandle listener(socket(AF_INET,SOCK_STREAM,IPPROTO_TCP));
    if(listener.get()==INVALID_SOCKET)fail_winsock("probe socket");
    sockaddr_in address{};address.sin_family=AF_INET;address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    if(bind(listener.get(),reinterpret_cast<sockaddr*>(&address),sizeof(address)) || listen(listener.get(),1))fail_winsock("probe listen");
    int length=sizeof(address);if(getsockname(listener.get(),reinterpret_cast<sockaddr*>(&address),&length))fail_winsock("probe address");
    auto client=connect_socket(TransportEndpoint{"127.0.0.1",ntohs(address.sin_port)},SOCK_STREAM,IPPROTO_TCP,std::chrono::seconds{2},stop);
    wait_socket(listener.get(),false,deadline_after(std::chrono::seconds{2}));
    SocketHandle peer(accept(listener.get(),nullptr,nullptr));if(peer.get()==INVALID_SOCKET)fail_winsock("probe accept");
    core::CancellationCallback cancellation(stop,[&]()noexcept{shutdown(client.get(),SD_BOTH);});
    on_wait();
    try{(void)receive_tcp(client.get(),deadline_after(std::chrono::seconds{2}),stop);}
    catch(...){if(stop.stop_requested())throw rwn::transport::TlsTransportInterrupted(rwn::transport::TlsTransportInterrupted::Reason::cancelled,"native startup probe cancelled");throw;}
    throw std::runtime_error("native startup probe unexpectedly received data");
}

}  // namespace rwn::platform::windows

// Winsock 2 must precede every header that can include <windows.h>. The
// --selector case drives raw loopback sockets and a holding relay with it.
#include <winsock2.h>
#include <ws2tcpip.h>

#include "rwn/platform/windows/schannel_transport.hpp"
#include "rwn/platform/windows/enrollment_key.hpp"
#include "rwn/platform/enrollment_tcp.hpp"
#include "rwn/core/content_hash.hpp"
#include "rwn/transport/pairing_selector.hpp"
#include "rwn/transport/tls_stream_io.hpp"
#include "../viewer/tls_preview.hpp"
#include "../desktop-agent/windows_lan_host.hpp"

#include <wincrypt.h>
#include <ncrypt.h>

#include <array>
#include <atomic>
#include <bit>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <future>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace {

std::uint16_t port(const std::string_view value) {
    std::uint32_t parsed{};
    const auto result = std::from_chars(
        value.data(), value.data() + value.size(), parsed);
    if (result.ec != std::errc{} ||
        result.ptr != value.data() + value.size() ||
        parsed == 0 || parsed > 65'535) {
        throw std::invalid_argument("port is invalid");
    }
    return static_cast<std::uint16_t>(parsed);
}

// Loopback-only paired identities for --label-mismatch and --selector: an
// application root, a server leaf whose only name is IP 127.0.0.1, and a
// client leaf. Fresh nonexportable CurrentUser CNG keys back the leaves. Every
// key and certificate added here is removed again before the probe exits.
class LoopbackPairing final {
public:
    LoopbackPairing() {
        try {
            issue();
        } catch (...) {
            release();
            throw;
        }
    }
    ~LoopbackPairing() { release(); }
    LoopbackPairing(const LoopbackPairing&) = delete;
    LoopbackPairing& operator=(const LoopbackPairing&) = delete;

    std::vector<std::byte> root, crl, other_root, other_crl;
    std::array<std::uint8_t, 20> server_sha1{}, client_sha1{};
    std::array<std::uint8_t, 32> server_sha256{}, client_sha256{};

    // Another server certificate of this pairing, for a key held elsewhere;
    // `place` is where that key is, null for a certificate without one.
    struct Installed {
        std::array<std::uint8_t, 20> sha1{};
        std::array<std::uint8_t, 32> sha256{};
    };
    Installed add_server(const rwn::core::enrollment::PublicKey& key, CRYPT_KEY_PROV_INFO* const place) {
        const auto der = server_certificate(key);
        return {install(der, place), std::bit_cast<std::array<std::uint8_t, 32>>(rwn::core::sha256(der))};
    }
    [[nodiscard]] rwn::core::enrollment::PublicKey server_key() const { return server_.signer->public_key(); }

    // Both ends' certificates again, now naming `url` for their issuer and its
    // revocation list, as certificates of public authorities do.
    void name_address(std::wstring url) {
        const auto server = naming(installed_.at(0), url), client = naming(installed_.at(1), url);
        server_sha256 = std::bit_cast<std::array<std::uint8_t, 32>>(rwn::core::sha256(server));
        client_sha256 = std::bit_cast<std::array<std::uint8_t, 32>>(rwn::core::sha256(client));
        server_sha1 = install(server, server_);
        client_sha1 = install(client, client_);
    }

private:
    struct Key {
        rwn::core::enrollment::KeyReference reference{};
        std::unique_ptr<rwn::core::enrollment::Signer> signer;
    };

    void issue() {
        namespace e = rwn::core::enrollment;
        using namespace std::chrono;
        create(authority_, e::KeyPurpose::authority);
        create(server_, e::KeyPurpose::server);
        create(client_, e::KeyPurpose::client);
        const auto now = floor<seconds>(system_clock::now());
        issuer_ = {now - minutes{5}, now + days{30}};
        leaf_ = {issuer_.before, now + days{7}};
        const e::Validity status{issuer_.before, now + hours{23}};
        root = e::root_certificate(*authority_.signer, serial(), issuer_);
        const auto server = server_certificate(server_.signer->public_key());
        const auto client = e::leaf_certificate(*authority_.signer, serial(),
            client_.signer->public_key(), e::Role::client, leaf_, issuer_);
        crl = e::revocation_list(*authority_.signer, 1, status, issuer_, {});
        // An unrelated authority for the exclusive-root negative case.
        other_root = e::root_certificate(*client_.signer, serial(), issuer_);
        other_crl = e::revocation_list(*client_.signer, 1, status, issuer_, {});
        server_sha256 = std::bit_cast<std::array<std::uint8_t, 32>>(
            rwn::core::sha256(server));
        client_sha256 = std::bit_cast<std::array<std::uint8_t, 32>>(
            rwn::core::sha256(client));
        installed_.reserve(4);
        server_sha1 = install(server, server_);
        client_sha1 = install(client, client_);
    }

    static rwn::core::enrollment::Serial serial() {
        rwn::core::enrollment::Serial value{};
        rwn::platform::enrollment::secure_random(value);
        return value;
    }

    void create(Key& key, const rwn::core::enrollment::KeyPurpose purpose) {
        key.reference.purpose = purpose;
        rwn::platform::enrollment::secure_random(key.reference.id);
        key.signer = keys_->create_new(key.reference);
    }

    static std::vector<std::byte> encoded(const LPCSTR type, const void* const value) {
        DWORD size{};
        std::vector<std::byte> bytes;
        for (int pass = 0; pass < 2; ++pass) {
            if (!CryptEncodeObjectEx(X509_ASN_ENCODING, type, value, CRYPT_ENCODE_NO_SIGNATURE_BYTE_REVERSAL_FLAG,
                                     nullptr, pass == 0 ? nullptr : reinterpret_cast<BYTE*>(bytes.data()), &size))
                throw std::runtime_error("probe certificate was not encoded");
            bytes.resize(size);
        }
        return bytes;
    }

    std::vector<std::byte> naming(const PCCERT_CONTEXT certificate, std::wstring& url) {
        const auto blob = [](std::vector<std::byte>& bytes) {
            return CRYPT_OBJID_BLOB{static_cast<DWORD>(bytes.size()), reinterpret_cast<BYTE*>(bytes.data())};
        };
        CERT_ACCESS_DESCRIPTION issuer{const_cast<LPSTR>(szOID_PKIX_CA_ISSUERS), {}};
        issuer.AccessLocation.dwAltNameChoice = CERT_ALT_NAME_URL;
        issuer.AccessLocation.pwszURL = url.data();
        const CERT_AUTHORITY_INFO_ACCESS access{1, &issuer};
        CRL_DIST_POINT point{};
        point.DistPointName.dwDistPointNameChoice = CRL_DIST_POINT_FULL_NAME;
        point.DistPointName.FullName = {1, &issuer.AccessLocation};
        const CRL_DIST_POINTS_INFO points{1, &point};
        auto issuer_at = encoded(X509_AUTHORITY_INFO_ACCESS, &access), list_at = encoded(X509_CRL_DIST_POINTS, &points);
        CERT_INFO info = *certificate->pCertInfo;
        std::vector<CERT_EXTENSION> extensions(info.rgExtension, info.rgExtension + info.cExtension);
        extensions.push_back({const_cast<LPSTR>(szOID_AUTHORITY_INFO_ACCESS), FALSE, blob(issuer_at)});
        extensions.push_back({const_cast<LPSTR>(szOID_CRL_DIST_POINTS), FALSE, blob(list_at)});
        info.cExtension = static_cast<DWORD>(extensions.size());
        info.rgExtension = extensions.data();
        auto body = encoded(X509_CERT_TO_BE_SIGNED, &info);
        auto signature = authority_.signer->sign_sha256(body);
        const CERT_SIGNED_CONTENT_INFO whole{blob(body), info.SignatureAlgorithm,
            {static_cast<DWORD>(signature.size()), reinterpret_cast<BYTE*>(signature.data()), 0}};
        return encoded(X509_CERT, &whole);
    }

    std::vector<std::byte> server_certificate(const rwn::core::enrollment::PublicKey& key) {
        namespace e = rwn::core::enrollment;
        const e::AlternativeName loopback{
            {std::byte{127}, std::byte{0}, std::byte{0}, std::byte{1}}, {}};
        return e::leaf_certificate(*authority_.signer, serial(), key, e::Role::server, leaf_, issuer_,
            std::span{&loopback, 1});
    }

    std::array<std::uint8_t, 20> install(
        const std::vector<std::byte>& der, const Key& key) {
        const auto name = rwn::core::enrollment::key_reference_name(key.reference);
        std::wstring container(name.begin(), name.end());
        CRYPT_KEY_PROV_INFO info{};
        info.pwszContainerName = container.data();
        info.pwszProvName = const_cast<LPWSTR>(MS_KEY_STORAGE_PROVIDER);
        return install(der, &info);
    }

    std::array<std::uint8_t, 20> install(
        const std::vector<std::byte>& der, CRYPT_KEY_PROV_INFO* const place) {
        if (store_ == nullptr) {
            store_ = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                CERT_SYSTEM_STORE_CURRENT_USER, L"MY");
            if (store_ == nullptr)
                throw std::runtime_error("label probe certificate store unavailable");
        }
        // Where the key is goes in with the certificate, in one write, as the
        // app itself does it. Written afterwards it got lost now and then: a
        // program that makes a secure connection just then writes back the
        // certificate as it had read it, without the key.
        const auto local = CertCreateCertificateContext(X509_ASN_ENCODING,
            reinterpret_cast<const BYTE*>(der.data()), static_cast<DWORD>(der.size()));
        PCCERT_CONTEXT added{};
        const bool installed = local != nullptr &&
            (place == nullptr || CertSetCertificateContextProperty(
                local, CERT_KEY_PROV_INFO_PROP_ID, 0, place)) &&
            CertAddCertificateContextToStore(store_, local, CERT_STORE_ADD_NEW, &added);
        if (local != nullptr) CertFreeCertificateContext(local);
        if (!installed)
            throw std::runtime_error("label probe certificate install failed");
        installed_.push_back(added);
        std::array<std::uint8_t, 20> thumbprint{};
        DWORD size = static_cast<DWORD>(thumbprint.size());
        if (!CertGetCertificateContextProperty(
                added, CERT_HASH_PROP_ID, thumbprint.data(), &size) ||
            size != thumbprint.size())
            throw std::runtime_error("label probe certificate has no thumbprint");
        return thumbprint;
    }

    void release() noexcept {
        bool clean = true;
        for (const auto certificate : installed_)
            clean = CertDeleteCertificateFromStore(certificate) && clean;
        installed_.clear();
        if (store_ != nullptr) CertCloseStore(store_, 0);
        store_ = nullptr;
        for (auto* key : {&authority_, &server_, &client_}) {
            if (!key->signer) continue;
            try {
                const auto point = key->signer->public_key();
                key->signer.reset();
                clean = keys_->remove_if_matches(key->reference, point) && clean;
            } catch (const std::exception&) {
                clean = false;
            }
        }
        if (!clean) std::cerr << "label probe fixture cleanup failed\n";
    }

    std::unique_ptr<rwn::core::enrollment::KeyStore> keys_ =
        rwn::platform::windows::enrollment_key_store();
    Key authority_, server_, client_;
    rwn::core::enrollment::Validity issuer_{}, leaf_{};
    HCERTSTORE store_{};
    std::vector<PCCERT_CONTEXT> installed_;
};

// Connects by one name and verifies the host by its paired label. The pin and
// exclusive root must still decide trust whatever the label is.
int label_address_probe() {
    using namespace rwn;
    using namespace rwn::platform::windows;
    using namespace std::chrono_literals;
    try {
        const LoopbackPairing pairing;
        // Today's single-pairing host: no selector precedes the handshake.
        SchannelDesktopListener listener({.server_certificate_sha1 = pairing.server_sha1,
            .paired_client_sha256 = pairing.client_sha256, .root_der = pairing.root,
            .crl_der = pairing.crl, .legacy_no_selector = true}, "127.0.0.1", 0);
        const transport::TransportEndpoint by_name{
            "localhost", listener.listen_port(), transport::NetworkPath::lan};
        const transport::TransportEndpoint by_address{
            "127.0.0.1", listener.listen_port(), transport::NetworkPath::lan};
        const auto paired = [&](std::wstring label) {
            return SchannelFallbackClientOptions{
                .client_certificate_sha1 = pairing.client_sha1,
                .allowed_server_certificate_sha256 = {pairing.server_sha256},
                .exclusive_root_der = pairing.root,
                .exclusive_crl_der = pairing.crl,
                .expected_server_name = std::move(label),
            };
        };
        constexpr std::array ping{std::byte{0x4c}, std::byte{0x50}};
        const auto echo = [&](const SchannelFallbackClientOptions& credentials,
                              const transport::TransportEndpoint& endpoint) {
            auto server = std::async(std::launch::async, [&] {
                auto channel = listener.accept(10s);
                transport::TlsStreamIo io(*channel);
                std::array<std::byte, ping.size()> bytes{};
                io.read_exact(bytes, 2s);
                if (bytes != ping) throw std::runtime_error("label probe request mismatch");
                io.write_all(bytes, 2s);
            });
            auto client = connect_dedicated_tls_channel(credentials, endpoint);
            transport::TlsStreamIo io(*client);
            io.write_all(ping, 2s);
            std::array<std::byte, ping.size()> bytes{};
            io.read_exact(bytes, 2s);
            server.get();
            if (bytes != ping) throw std::runtime_error("label probe echo mismatch");
        };
        // Final review m7: a pin mismatch is told apart by its type.
        bool not_pinned = false;
        const auto refused = [&](const SchannelFallbackClientOptions& credentials,
                                 const transport::TransportEndpoint& endpoint) {
            not_pinned = false;
            auto server = std::async(std::launch::async, [&] {
                try { static_cast<void>(listener.accept(10s)); }
                catch (const std::exception&) {
                    // The controller's verdict below is the authoritative result.
                }
            });
            std::string reason;
            try { static_cast<void>(connect_dedicated_tls_channel(credentials, endpoint)); }
            catch (const std::exception& error) {
                reason = error.what();
                not_pinned = dynamic_cast<const transport::TlsPeerNotPinned*>(&error) != nullptr;
            }
            server.get();
            if (reason.empty()) throw std::runtime_error("label probe peer was accepted");
            return reason;
        };
        const auto name_mismatch = "Schannel certificate policy failed; status=" +
            std::to_string(static_cast<DWORD>(CERT_E_CN_NO_MATCH));

        // Connect by "localhost"; the certificate names only 127.0.0.1.
        echo(paired(L"127.0.0.1"), by_name);
        if (refused(paired({}), by_name) != name_mismatch)
            throw std::runtime_error("connect name was not verified without a label");
        if (refused(paired(L"127.0.0.2"), by_address) != name_mismatch)
            throw std::runtime_error("label did not replace the connect name");
        auto wrong_pin = paired(L"127.0.0.1");
        wrong_pin.allowed_server_certificate_sha256 = {pairing.client_sha256};
        if (refused(wrong_pin, by_name) != "Schannel peer certificate is not paired" || !not_pinned)
            throw std::runtime_error("label bypassed the server pin");
        auto wrong_root = paired(L"127.0.0.1");
        wrong_root.exclusive_root_der = pairing.other_root;
        wrong_root.exclusive_crl_der = pairing.other_crl;
        const auto chain = refused(wrong_root, by_name);
        if (chain == name_mismatch ||
            (!chain.starts_with("Schannel certificate chain failed") &&
             !chain.starts_with("Schannel certificate policy failed")))
            throw std::runtime_error("label bypassed the exclusive root");

        validate_schannel_fallback_client_options(paired(std::wstring(253, L'a')));
        std::wstring embedded_nul = L"127.0.0.1";
        embedded_nul.push_back(L'\0');
        embedded_nul += L".example";
        unsigned invalid_names = 0;
        for (const auto& name : {std::wstring(254, L'a'), embedded_nul}) {
            try { validate_schannel_fallback_client_options(paired(name)); }
            catch (const std::invalid_argument&) { ++invalid_names; }
        }
        if (invalid_names != 2) throw std::runtime_error("invalid label was accepted");
        std::cout << "schannel_label_address=PASS label_match=1 "
                     "connect_name_rejected=1 label_mismatch_rejected=1 "
                     "pin_enforced=1 exclusive_root_enforced=1 "
                     "invalid_names_rejected=" << invalid_names << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "schannel_label_address=FAIL " << error.what() << '\n';
        return 1;
    }
}

class WinsockSession final {
public:
    WinsockSession() {
        WSADATA data{};
        if (WSAStartup(MAKEWORD(2, 2), &data) != 0)
            throw std::runtime_error("selector probe Winsock unavailable");
    }
    ~WinsockSession() { WSACleanup(); }
    WinsockSession(const WinsockSession&) = delete;
    WinsockSession& operator=(const WinsockSession&) = delete;
};

class RawSocket final {
public:
    RawSocket() = default;
    explicit RawSocket(const SOCKET value) : value_(value) {}
    ~RawSocket() { reset(); }
    RawSocket(RawSocket&& other) noexcept
        : value_(std::exchange(other.value_, INVALID_SOCKET)) {}
    RawSocket& operator=(RawSocket&& other) noexcept {
        if (this != &other) {
            reset();
            value_ = std::exchange(other.value_, INVALID_SOCKET);
        }
        return *this;
    }
    RawSocket(const RawSocket&) = delete;
    RawSocket& operator=(const RawSocket&) = delete;

    [[nodiscard]] SOCKET get() const noexcept { return value_; }
    void reset() noexcept {
        if (value_ != INVALID_SOCKET) closesocket(value_);
        value_ = INVALID_SOCKET;
    }

private:
    SOCKET value_{INVALID_SOCKET};
};

sockaddr_in loopback(const std::uint16_t port) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return address;
}

RawSocket connect_loopback(const std::uint16_t port) {
    RawSocket socket_value(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    const auto address = loopback(port);
    if (socket_value.get() == INVALID_SOCKET ||
        ::connect(socket_value.get(), reinterpret_cast<const sockaddr*>(&address),
                  sizeof(address)) != 0)
        throw std::runtime_error("selector probe connect failed");
    return socket_value;
}

// A raw connection from `source` (a loopback address), for the gate's
// per-source limits.
RawSocket connect_from(const char* const source, const std::uint16_t port) {
    RawSocket socket_value(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    sockaddr_in local{};
    local.sin_family = AF_INET;
    const auto address = loopback(port);
    if (socket_value.get() == INVALID_SOCKET || InetPtonA(AF_INET, source, &local.sin_addr) != 1 ||
        ::bind(socket_value.get(), reinterpret_cast<const sockaddr*>(&local), sizeof(local)) != 0 ||
        ::connect(socket_value.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0)
        throw std::runtime_error("selector probe connect failed");
    return socket_value;
}

void send_raw(const SOCKET socket_value, std::span<const std::byte> bytes) {
    while (!bytes.empty()) {
        const auto sent = ::send(socket_value, reinterpret_cast<const char*>(bytes.data()),
                                 static_cast<int>(bytes.size()), 0);
        if (sent <= 0) throw std::runtime_error("selector probe send failed");
        bytes = bytes.subspan(static_cast<std::size_t>(sent));
    }
}

// True only when the socket becomes readable within the timeout.
bool readable(const SOCKET socket_value, const std::chrono::milliseconds timeout) {
    fd_set reads;
    FD_ZERO(&reads);
    FD_SET(socket_value, &reads);
    timeval interval{static_cast<long>(timeout.count() / 1000),
                     static_cast<long>((timeout.count() % 1000) * 1000)};
    const auto status = select(0, &reads, nullptr, nullptr, &interval);
    if (status == SOCKET_ERROR) throw std::runtime_error("selector probe select failed");
    return status != 0;
}

enum class PeerClose { reset, orderly, data, none };

// How the listener ended this raw connection. Every selector failure must
// end the same way, so callers compare the result against one value.
PeerClose await_close(const SOCKET socket_value, const std::chrono::milliseconds timeout) {
    if (!readable(socket_value, timeout)) return PeerClose::none;
    char byte{};
    const auto received = ::recv(socket_value, &byte, 1, 0);
    if (received == 0) return PeerClose::orderly;
    if (received > 0) return PeerClose::data;
    return WSAGetLastError() == WSAECONNRESET ? PeerClose::reset : PeerClose::none;
}

// One-connection TCP relay in front of the listener. It forwards the 16-byte
// selector at once and holds every later byte until release(), so the listener
// has chosen its credentials before the TLS handshake can progress.
class HoldingRelay final {
public:
    explicit HoldingRelay(const std::uint16_t upstream_port)
        : upstream_port_(upstream_port) {
        listener_ = RawSocket(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        auto address = loopback(0);
        int length = sizeof(address);
        if (listener_.get() == INVALID_SOCKET ||
            ::bind(listener_.get(), reinterpret_cast<const sockaddr*>(&address),
                   sizeof(address)) != 0 ||
            ::listen(listener_.get(), 1) != 0 ||
            getsockname(listener_.get(), reinterpret_cast<sockaddr*>(&address), &length) != 0)
            throw std::runtime_error("selector probe relay listen failed");
        port_ = ntohs(address.sin_port);
        forwarded_ = selector_forwarded_.get_future();
        worker_ = std::jthread([this](const std::stop_token stop) { run(stop); });
    }
    ~HoldingRelay() {
        release();
        worker_.request_stop();
    }
    HoldingRelay(const HoldingRelay&) = delete;
    HoldingRelay& operator=(const HoldingRelay&) = delete;

    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }
    void wait_selector_forwarded() {
        if (forwarded_.wait_for(std::chrono::seconds{10}) != std::future_status::ready)
            throw std::runtime_error("selector probe relay did not forward the selector");
        forwarded_.get();
    }
    void release() {
        if (!released_) {
            released_ = true;
            gate_.set_value();
        }
    }

private:
    void run(const std::stop_token stop) {
        bool notified = false;
        try {
            if (!readable(listener_.get(), std::chrono::seconds{10}))
                throw std::runtime_error("selector probe relay accept timed out");
            RawSocket client(::accept(listener_.get(), nullptr, nullptr));
            if (client.get() == INVALID_SOCKET)
                throw std::runtime_error("selector probe relay accept failed");
            auto upstream = connect_loopback(upstream_port_);
            std::array<std::byte, rwn::transport::pairing_selector_bytes> selector{};
            for (std::size_t received = 0; received < selector.size();) {
                if (!readable(client.get(), std::chrono::seconds{10}))
                    throw std::runtime_error("selector probe relay selector timed out");
                const auto amount = ::recv(client.get(),
                    reinterpret_cast<char*>(selector.data() + received),
                    static_cast<int>(selector.size() - received), 0);
                if (amount <= 0) throw std::runtime_error("selector probe relay selector failed");
                received += static_cast<std::size_t>(amount);
            }
            send_raw(upstream.get(), selector);
            selector_forwarded_.set_value();
            notified = true;
            if (gate_.get_future().wait_for(std::chrono::seconds{10}) != std::future_status::ready)
                return;
            pump(client.get(), upstream.get(), stop);
        } catch (...) {
            if (!notified) selector_forwarded_.set_exception(std::current_exception());
        }
    }

    static void pump(const SOCKET client, const SOCKET upstream, const std::stop_token stop) {
        std::array<char, 16U * 1024U> buffer{};
        bool client_open = true, upstream_open = true;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{20};
        while ((client_open || upstream_open) && !stop.stop_requested() &&
               std::chrono::steady_clock::now() < deadline) {
            fd_set reads;
            FD_ZERO(&reads);
            if (client_open) FD_SET(client, &reads);
            if (upstream_open) FD_SET(upstream, &reads);
            timeval interval{0, 100'000};
            const auto status = select(0, &reads, nullptr, nullptr, &interval);
            if (status == SOCKET_ERROR) return;
            for (const auto& [from, to, open] : {std::tuple{client, upstream, &client_open},
                                                std::tuple{upstream, client, &upstream_open}}) {
                if (!*open || !FD_ISSET(from, &reads)) continue;
                const auto amount = ::recv(from, buffer.data(), static_cast<int>(buffer.size()), 0);
                if (amount <= 0) {
                    *open = false;
                    shutdown(to, SD_SEND);
                    continue;
                }
                try {
                    send_raw(to, std::as_bytes(std::span(buffer.data(), static_cast<std::size_t>(amount))));
                } catch (const std::exception&) {
                    return;
                }
            }
        }
    }

    std::uint16_t upstream_port_{};
    std::uint16_t port_{};
    RawSocket listener_;
    std::promise<void> selector_forwarded_;
    std::future<void> forwarded_;
    std::promise<void> gate_;
    bool released_{};
    std::jthread worker_;
};

// Between a Viewer and the listener, until the network breaks: every connection
// through it is reset, as when a VPN goes away under them.
class BreakingNetwork final {
public:
    explicit BreakingNetwork(const std::uint16_t upstream_port) : upstream_port_(upstream_port) {
        listener_ = RawSocket(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        auto address = loopback(0);
        int length = sizeof(address);
        if (listener_.get() == INVALID_SOCKET ||
            ::bind(listener_.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0 ||
            ::listen(listener_.get(), 2) != 0 ||
            getsockname(listener_.get(), reinterpret_cast<sockaddr*>(&address), &length) != 0)
            throw std::runtime_error("the breaking network cannot listen");
        port_ = ntohs(address.sin_port);
        worker_ = std::jthread([this](const std::stop_token stop) { run(stop); });
    }
    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }
    // Back once the connections are gone.
    void break_now() {
        worker_.request_stop();
        worker_.join();
    }

private:
    void run(const std::stop_token stop) {
        std::vector<std::pair<RawSocket, RawSocket>> links;
        std::array<char, 16U * 1024U> buffer{};
        try {
            while (!stop.stop_requested()) {
                fd_set reads;
                FD_ZERO(&reads);
                FD_SET(listener_.get(), &reads);
                for (const auto& [client, upstream] : links) {
                    FD_SET(client.get(), &reads);
                    FD_SET(upstream.get(), &reads);
                }
                timeval interval{0, 10'000};
                if (select(0, &reads, nullptr, nullptr, &interval) == SOCKET_ERROR) break;
                for (const auto& [client, upstream] : links)
                    for (const auto& [from, to] : {std::pair{client.get(), upstream.get()},
                                                   std::pair{upstream.get(), client.get()}}) {
                        if (!FD_ISSET(from, &reads)) continue;
                        const auto amount = ::recv(from, buffer.data(), static_cast<int>(buffer.size()), 0);
                        if (amount <= 0) throw std::runtime_error("one side ended");
                        send_raw(to, std::as_bytes(std::span(buffer.data(), static_cast<std::size_t>(amount))));
                    }
                if (FD_ISSET(listener_.get(), &reads)) {
                    RawSocket client(::accept(listener_.get(), nullptr, nullptr));
                    links.emplace_back(std::move(client), connect_loopback(upstream_port_));
                }
            }
        } catch (const std::exception&) {
        }
        const linger abortive{1, 0};
        for (const auto& [client, upstream] : links)
            for (const auto end : {client.get(), upstream.get()})
                static_cast<void>(setsockopt(end, SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&abortive),
                                             sizeof(abortive)));
    }

    std::uint16_t upstream_port_{};
    std::uint16_t port_{};
    RawSocket listener_;
    std::jthread worker_;
};

// One listener serves two pairings. The 16-byte selector alone picks the
// credential set; pins still decide trust, and every selector failure closes
// only that socket while the same accept call goes on to the next client.
int pairing_selector_probe() {
    using namespace rwn;
    using namespace rwn::platform::windows;
    using namespace std::chrono_literals;
    using transport::PairingTag;
    try {
        const WinsockSession winsock;
        const LoopbackPairing a, b;
        const auto credentials = [](const LoopbackPairing& pairing, const bool legacy = false) {
            return SchannelDesktopServerOptions{
                .server_certificate_sha1 = pairing.server_sha1,
                .paired_client_sha256 = pairing.client_sha256,
                .root_der = pairing.root,
                .crl_der = pairing.crl,
                .legacy_no_selector = legacy,
            };
        };
        const auto tag_a = transport::pairing_tag(a.root);
        const auto tag_b = transport::pairing_tag(b.root);
        PairingTag unknown{};
        do rwn::platform::enrollment::secure_random(unknown);
        while (unknown == tag_a || unknown == tag_b);
        // identity: whose client certificate; server: whose server pin and root.
        const auto client = [](const LoopbackPairing& identity, const LoopbackPairing& server,
                               const std::optional<PairingTag> tag) {
            return SchannelFallbackClientOptions{
                .client_certificate_sha1 = identity.client_sha1,
                .allowed_server_certificate_sha256 = {server.server_sha256},
                .exclusive_root_der = server.root,
                .exclusive_crl_der = server.crl,
                .pairing_tag = tag,
            };
        };
        SchannelDesktopListener listener(
            std::vector{credentials(a), credentials(b)}, "127.0.0.1", 0);
        const transport::TransportEndpoint endpoint{
            "127.0.0.1", listener.listen_port(), transport::NetworkPath::lan};

        constexpr std::array ping{std::byte{0x53}, std::byte{0x45}};
        // One accept call; it must skip every failed selector and return the
        // next valid client with the tag that chose its credentials.
        const auto serve = [&](SchannelDesktopListener& on, const std::chrono::milliseconds timeout) {
            return std::async(std::launch::async, [&on, &ping, timeout] {
                auto channel = on.accept(timeout);
                transport::TlsStreamIo io(*channel);
                std::array<std::byte, ping.size()> bytes{};
                io.read_exact(bytes, 2s);
                if (bytes != ping) throw std::runtime_error("selector probe request mismatch");
                io.write_all(bytes, 2s);
                return channel->pairing_tag();
            });
        };
        const auto echo = [&](const SchannelFallbackClientOptions& options,
                              const transport::TransportEndpoint& to) {
            auto channel = connect_dedicated_tls_channel(options, to);
            transport::TlsStreamIo io(*channel);
            io.write_all(ping, 2s);
            std::array<std::byte, ping.size()> bytes{};
            io.read_exact(bytes, 2s);
            if (bytes != ping) throw std::runtime_error("selector probe echo mismatch");
        };
        const auto expect_tag = [](std::future<PairingTag>& server, const PairingTag& expected,
                                   const char* what) {
            if (server.get() != expected) throw std::runtime_error(what);
        };
        // The listener's selector failure is an abortive close of that socket.
        const auto client_reset = [&](const SchannelFallbackClientOptions& options) {
            try { static_cast<void>(connect_dedicated_tls_channel(options, endpoint)); }
            catch (const std::exception& error) {
                return std::string_view(error.what()).find("wsa=10054") != std::string_view::npos;
            }
            return false;
        };
        // Final review m7: the client's pin mismatch is told apart by its type.
        bool client_not_pinned = false;
        const auto refused = [&](const SchannelFallbackClientOptions& options) {
            auto server = std::async(std::launch::async, [&] {
                try { static_cast<void>(listener.accept(10s)); }
                catch (const std::exception& error) { return std::string(error.what()); }
                return std::string{};
            });
            std::string reason;
            client_not_pinned = false;
            try { echo(options, endpoint); }
            catch (const std::exception& error) {
                reason = error.what();
                client_not_pinned = dynamic_cast<const transport::TlsPeerNotPinned*>(&error) != nullptr;
            }
            return std::pair{reason, server.get()};
        };
        constexpr std::string_view not_paired = "Schannel peer certificate is not paired";

        // Each tag selects its own server certificate and client pin.
        auto server = serve(listener, 10s);
        echo(client(a, a, tag_a), endpoint);
        expect_tag(server, tag_a, "tag A did not select credential set A");
        server = serve(listener, 10s);
        echo(client(b, b, tag_b), endpoint);
        expect_tag(server, tag_b, "tag B did not select credential set B");

        // Client B selecting B but pinning A's server certificate cannot finish.
        if (refused(client(b, a, tag_b)).first != not_paired || !client_not_pinned)
            throw std::runtime_error("client pin did not reject the selected set");
        // Tag A with B's client certificate: set A's client pin still applies.
        if (refused(client(b, a, tag_a)).second != not_paired)
            throw std::runtime_error("selected set did not enforce its client pin");

        unsigned accept_continued = 0;
        // Unknown tag from a real TLS client: reset, and accept goes on.
        server = serve(listener, 15s);
        if (!client_reset(client(a, a, unknown)))
            throw std::runtime_error("unknown tag was not reset");
        echo(client(a, a, tag_a), endpoint);
        expect_tag(server, tag_a, "accept did not continue after an unknown tag");
        ++accept_continued;

        // Bad magic in front of a known tag.
        server = serve(listener, 15s);
        {
            auto selector = transport::encode_pairing_selector(tag_a);
            selector[0] ^= std::byte{0x01};
            auto raw = connect_loopback(listener.listen_port());
            send_raw(raw.get(), selector);
            if (await_close(raw.get(), 3s) != PeerClose::reset)
                throw std::runtime_error("bad magic was not reset");
        }
        echo(client(b, b, tag_b), endpoint);
        expect_tag(server, tag_b, "accept did not continue after bad magic");
        ++accept_continued;

        // Short read: the sender stops after 10 bytes.
        server = serve(listener, 15s);
        {
            const auto selector = transport::encode_pairing_selector(tag_a);
            auto raw = connect_loopback(listener.listen_port());
            send_raw(raw.get(), std::span(selector).first(10));
            shutdown(raw.get(), SD_SEND);
            if (await_close(raw.get(), 3s) != PeerClose::reset)
                throw std::runtime_error("short selector was not reset");
        }
        echo(client(a, a, tag_a), endpoint);
        expect_tag(server, tag_a, "accept did not continue after a short selector");
        ++accept_continued;

        // Slow sender: 15 of 16 bytes, then silence. Cut at 2 s.
        server = serve(listener, 20s);
        std::chrono::milliseconds slow_cut{};
        {
            const auto selector = transport::encode_pairing_selector(tag_b);
            auto raw = connect_loopback(listener.listen_port());
            const auto started = std::chrono::steady_clock::now();
            send_raw(raw.get(), std::span(selector).first(15));
            if (await_close(raw.get(), 10s) != PeerClose::reset)
                throw std::runtime_error("slow selector was not reset");
            slow_cut = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - started);
            if (slow_cut < 1500ms || slow_cut > 4000ms)
                throw std::runtime_error("slow selector was not cut at 2 s");
        }
        echo(client(b, b, tag_b), endpoint);
        expect_tag(server, tag_b, "accept did not continue after a slow selector");
        ++accept_continued;

        // Review: the firewall opens 45443 on every profile. Silent peers no
        // longer hold up another client's selector and handshake (before,
        // each one held the accept loop for its whole 5 s), and a gate full
        // of them (32, at most 4 from one source) cannot refuse it either: a
        // newcomer evicts the oldest, which is reset. A fifth from one source
        // is reset at once, and one source gets 30 connections per 10 s.
        std::chrono::milliseconds gated_echo{};
        unsigned flood_admitted = 0, flood_reset = 0;
        {
            server = serve(listener, 15s);
            std::vector<RawSocket> silent;
            for (int source = 0; source < 8; ++source)
                for (int each = 0; each < 4; ++each) {
                    const auto address = "127.0.0." + std::to_string(100 + source);
                    silent.push_back(connect_from(address.c_str(), listener.listen_port()));
                    std::this_thread::sleep_for(5ms);  // admitted in this order
                }
            std::this_thread::sleep_for(200ms);
            const auto started = std::chrono::steady_clock::now();
            echo(client(a, a, tag_a), endpoint);
            expect_tag(server, tag_a, "a gate full of silent peers held up a valid client");
            gated_echo = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - started);
            if (gated_echo > 1500ms) throw std::runtime_error("silent peers delayed a valid client");
            if (await_close(silent.front().get(), 300ms) != PeerClose::reset ||
                await_close(silent[1].get(), 0ms) != PeerClose::none)
                throw std::runtime_error("the oldest silent peer was not evicted");
            server = serve(listener, 15s);
            // A fifth silent peer from one source is reset at once.
            auto fifth = connect_from("127.0.0.107", listener.listen_port());
            if (await_close(fifth.get(), 1s) != PeerClose::reset)
                throw std::runtime_error("a fifth silent peer from one source was not reset at once");
            silent.clear();
            std::this_thread::sleep_for(300ms);
            // One source, one connection at a time: held (admitted) or reset.
            for (int attempt = 0; attempt < 35; ++attempt) {
                auto raw = connect_from("127.0.0.80", listener.listen_port());
                const auto close = await_close(raw.get(), 100ms);
                flood_admitted += close == PeerClose::none ? 1U : 0U;
                flood_reset += close == PeerClose::reset ? 1U : 0U;
                raw.reset();
                std::this_thread::sleep_for(20ms);  // its slot is free again
            }
            if (flood_admitted != 30 || flood_reset != 5)
                throw std::runtime_error("one source was not limited to 30 connections per 10 s");
            echo(client(b, b, tag_b), endpoint);
            expect_tag(server, tag_b, "accept did not continue after the gated peers");
        }

        // Review: a selector that is already buffered does not expire while
        // another client's handshake runs. C connects silently; A's handshake
        // then blocks (the relay holds its ClientHello) past C's 2 s; C's
        // selector arrives meanwhile. The next accept reads it and starts
        // C's handshake instead of resetting C.
        bool buffered_kept = false;
        {
            server = serve(listener, 15s);
            auto late = connect_from("127.0.0.90", listener.listen_port());
            std::this_thread::sleep_for(100ms);
            HoldingRelay relay(listener.listen_port());
            const transport::TransportEndpoint relayed{"127.0.0.1", relay.port(), transport::NetworkPath::lan};
            auto in_flight = std::async(std::launch::async, [&] { echo(client(a, a, tag_a), relayed); });
            relay.wait_selector_forwarded();
            std::this_thread::sleep_for(200ms);
            send_raw(late.get(), transport::encode_pairing_selector(tag_b));
            std::this_thread::sleep_for(2300ms);
            relay.release();
            in_flight.get();
            expect_tag(server, tag_a, "the held handshake did not complete");
            auto next = std::async(std::launch::async, [&] {
                try { static_cast<void>(listener.accept(3s)); }
                catch (const std::exception&) {}
            });
            buffered_kept = await_close(late.get(), 1s) == PeerClose::none;
            late.reset();
            next.get();
            if (!buffered_kept) throw std::runtime_error("a buffered selector expired during a handshake");
        }

        // An in-flight handshake keeps the set it selected while the whole set
        // is replaced; the relay holds the ClientHello until after the swap.
        server = serve(listener, 15s);
        {
            HoldingRelay relay(listener.listen_port());
            const transport::TransportEndpoint relayed{
                "127.0.0.1", relay.port(), transport::NetworkPath::lan};
            auto in_flight = std::async(std::launch::async, [&] { echo(client(a, a, tag_a), relayed); });
            relay.wait_selector_forwarded();
            std::this_thread::sleep_for(300ms);
            listener.update_credentials(std::vector{credentials(b)});
            relay.release();
            in_flight.get();
        }
        expect_tag(server, tag_a, "in-flight handshake lost its credential set");
        // Later accepts see only the new set: A is now unknown, B still works.
        server = serve(listener, 15s);
        if (!client_reset(client(a, a, tag_a)))
            throw std::runtime_error("replaced set still served tag A");
        echo(client(b, b, tag_b), endpoint);
        expect_tag(server, tag_b, "replaced set did not serve tag B");

        // Legacy mode only with exactly one set; the mode cannot change later.
        unsigned invalid = 0;
        const auto rejected = [&](auto&& construct) {
            try { construct(); }
            catch (const std::invalid_argument&) { ++invalid; }
        };
        rejected([&] { SchannelDesktopListener l(std::vector<SchannelDesktopServerOptions>{}, "127.0.0.1", 0); });
        rejected([&] { SchannelDesktopListener l(std::vector{credentials(a, true), credentials(b)}, "127.0.0.1", 0); });
        rejected([&] { SchannelDesktopListener l(std::vector{credentials(a), credentials(b, true)}, "127.0.0.1", 0); });
        rejected([&] { SchannelDesktopListener l(std::vector{credentials(a, true), credentials(b, true)}, "127.0.0.1", 0); });
        rejected([&] { SchannelDesktopListener l(std::vector{credentials(a), credentials(a)}, "127.0.0.1", 0); });
        rejected([&] { listener.update_credentials(std::vector{credentials(b, true)}); });
        rejected([&] { listener.update_credentials(std::vector{credentials(a, true), credentials(b)}); });
        if (invalid != 7) throw std::runtime_error("invalid credential combination was accepted");
        // A rejected update leaves the previous set in place.
        server = serve(listener, 10s);
        echo(client(b, b, tag_b), endpoint);
        expect_tag(server, tag_b, "rejected update changed the credential set");

        SchannelDesktopListener legacy(std::vector{credentials(a, true)}, "127.0.0.1", 0);
        const transport::TransportEndpoint legacy_endpoint{
            "127.0.0.1", legacy.listen_port(), transport::NetworkPath::lan};
        server = serve(legacy, 10s);
        echo(client(a, a, std::nullopt), legacy_endpoint);
        expect_tag(server, tag_a, "legacy listener did not serve its only set");
        rejected([&] { legacy.update_credentials(std::vector{credentials(a)}); });
        rejected([&] { legacy.update_credentials(std::vector{credentials(a, true), credentials(b, true)}); });
        if (invalid != 9) throw std::runtime_error("legacy mode change was accepted");

        // The unattended host's listener: selector sets only, and it may
        // start, and be left, with none. Only it may bind every interface,
        // and then only with a fixed port.
        using Host = SchannelDesktopListener::HostListener;
        SchannelDesktopListener host(Host{}, std::vector<SchannelDesktopServerOptions>{}, "127.0.0.1", 0);
        host.update_credentials(std::vector{credentials(a)});
        host.update_credentials(std::vector<SchannelDesktopServerOptions>{});
        rejected([&] { SchannelDesktopListener l(Host{}, std::vector{credentials(a, true)}, "127.0.0.1", 0); });
        rejected([&] { host.update_credentials(std::vector{credentials(a, true)}); });
        rejected([&] { SchannelDesktopListener l(std::vector{credentials(a)}, "0.0.0.0", 45443); });
        rejected([&] { SchannelDesktopListener l(Host{}, std::vector<SchannelDesktopServerOptions>{}, "0.0.0.0", 0); });
        if (invalid != 13) throw std::runtime_error("host listener accepted an invalid configuration");
        // The host listener waits in short accept windows. A connection that
        // arrives late in a window still gets the whole selector and
        // handshake time: here its handshake only starts after the window.
        // The connection and its selector are queued before the window
        // opens, so how long they take to arrive does not matter.
        {
            host.update_credentials(std::vector{credentials(a)});
            const transport::TransportEndpoint host_endpoint{
                "127.0.0.1", host.listen_port(), transport::NetworkPath::lan};
            HoldingRelay relay(host_endpoint.port);
            const transport::TransportEndpoint relayed{"127.0.0.1", relay.port(), transport::NetworkPath::lan};
            auto in_flight = std::async(std::launch::async, [&] { echo(client(a, a, tag_a), relayed); });
            relay.wait_selector_forwarded();
            const auto window = std::chrono::steady_clock::now() + 1s;
            auto late = serve(host, 1s);
            std::this_thread::sleep_until(window + 500ms);
            relay.release();
            in_flight.get();
            expect_tag(late, tag_a, "host listener cut a handshake at its accept window");
        }

        std::cout << "schannel_pairing_selector=PASS selected_a=1 selected_b=1 "
                     "client_pin_enforced=1 server_pin_enforced=1 unknown_tag_reset=1 "
                     "bad_magic_reset=1 short_read_reset=1 slow_cut_ms=" << slow_cut.count()
                  << " accept_continued=" << accept_continued
                  << " in_flight_kept=1 replaced=1 legacy=1 invalid_rejected=" << invalid
                  << " gated_echo_ms=" << gated_echo.count() << " flood_admitted=" << flood_admitted
                  << " flood_reset=" << flood_reset << " buffered_kept=" << buffered_kept << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "schannel_pairing_selector=FAIL " << error.what() << '\n';
        return 1;
    }
}

// The host sends the channel hello and echoes before its policy decision, so
// a decision that waits on a consent prompt (up to 30 s) delays only the
// admission message. A Viewer that sends a selector waits 45 s for it: a 20 s
// decision admits the Viewer on its first connection, with no reconnect and
// one decision. Captures the desktop; run it in an interactive session.
int admission_delay_probe() {
    using namespace rwn;
    using namespace rwn::platform::windows;
    using namespace std::chrono_literals;
    using Clock = std::chrono::steady_clock;
    try {
        static_cast<void>(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
        const WinsockSession winsock;
        const LoopbackPairing pairing;
        const auto tag = transport::pairing_tag(pairing.root);
        SchannelDesktopListener listener(std::vector{SchannelDesktopServerOptions{
            .server_certificate_sha1 = pairing.server_sha1,
            .paired_client_sha256 = pairing.client_sha256,
            .root_der = pairing.root,
            .crl_der = pairing.crl,
        }}, "127.0.0.1", 0);
        const transport::TransportEndpoint endpoint{
            "127.0.0.1", listener.listen_port(), transport::NetworkPath::lan};
        constexpr auto decision_delay = 20s;
        core::CancellationSource stop;
        std::atomic_uint decisions{};
        auto host = std::async(std::launch::async, [&] {
            return preview::serve_windows_lan_connection(
                listener,
                [&](const transport::PairingTag& selected, bool) -> preview::WindowsLanAdmission {
                    ++decisions;
                    if (selected != tag) return host::EndReason::rejected;
                    std::this_thread::sleep_for(decision_delay);
                    return preview::SessionGrants{};
                },
                stop.token(), 10s, [] {}, []() -> std::optional<host::EndReason> { return std::nullopt; });
        });
        const auto started = Clock::now();
        std::unique_ptr<viewer::TlsPreviewConnection> client;
        try {
            client = std::make_unique<viewer::TlsPreviewConnection>(SchannelFallbackClientOptions{
                .client_certificate_sha1 = pairing.client_sha1,
                .allowed_server_certificate_sha256 = {pairing.server_sha256},
                .exclusive_root_der = pairing.root,
                .exclusive_crl_der = pairing.crl,
                .pairing_tag = tag,
            }, endpoint, false);
        } catch (...) {
            stop.request_stop();
            host.wait();
            throw;
        }
        const auto admitted_after = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started);
        std::array<std::byte, desktop::visual_message_header_size> raw{};
        client->read(raw, true);
        const auto first = desktop::decode_visual_message_header(raw);
        stop.request_stop();
        const auto reason = host.get();
        if (admitted_after < decision_delay)
            throw std::runtime_error("Viewer was admitted before the decision returned");
        if (decisions.load() != 1) throw std::runtime_error("Viewer connected more than once");
        if (first.type != desktop::VisualMessageType::state_reset)
            throw std::runtime_error("admitted session did not start with a state reset");
        if (reason != host::EndReason::host_disconnect)
            throw std::runtime_error("admitted session did not end by host stop");
        std::cout << "admission_delay=PASS decision_ms=" << std::chrono::milliseconds{decision_delay}.count()
                  << " admitted_after_ms=" << admitted_after.count()
                  << " decisions=1 reconnects=0 first_message=state_reset\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "admission_delay=FAIL " << error.what() << '\n';
        return 1;
    }
}

// A window whose connection was lost comes back by itself and says so after its
// control hello, to a host that reads it. An earlier LanPilot that was
// installed there since refuses whatever follows the hello: that attempt fails
// and the next one goes without. Nobody is let in, so nothing is captured.
int returning_window_probe() {
    using namespace rwn;
    using namespace rwn::platform::windows;
    using namespace std::chrono_literals;
    try {
        const WinsockSession winsock;
        const LoopbackPairing pairing;
        SchannelDesktopListener listener(std::vector{SchannelDesktopServerOptions{
            .server_certificate_sha1 = pairing.server_sha1,
            .paired_client_sha256 = pairing.client_sha256,
            .root_der = pairing.root,
            .crl_der = pairing.crl,
        }}, "127.0.0.1", 0);
        const auto check = [](const bool value, const char* what) {
            if (!value) throw std::runtime_error(what);
        };
        // What the Viewer reads first: session_end, unless the attempt fails.
        const auto attempt = [&](viewer::ReturningWindow& window, const std::uint16_t through) {
            viewer::TlsPreviewConnection client(SchannelFallbackClientOptions{
                .client_certificate_sha1 = pairing.client_sha1,
                .allowed_server_certificate_sha256 = {pairing.server_sha256},
                .exclusive_root_der = pairing.root,
                .exclusive_crl_der = pairing.crl,
                .pairing_tag = transport::pairing_tag(pairing.root),
            }, {"127.0.0.1", through, transport::NetworkPath::lan}, true, nullptr, true, &window);
            std::array<std::byte, desktop::visual_message_header_size> raw{};
            client.read(raw, true);
            return desktop::decode_visual_message_header(raw).type;
        };
        for (const bool marked : {false, true}) {
            std::optional<bool> told;
            auto host = std::async(std::launch::async, [&] {
                return preview::serve_windows_lan_connection(
                    listener,
                    [&](const transport::PairingTag&, const bool returning) -> preview::WindowsLanAdmission {
                        told = returning;
                        return host::EndReason::busy;
                    },
                    {}, 10s, [] {}, []() -> std::optional<host::EndReason> { return std::nullopt; });
            });
            viewer::ReturningWindow window{.by_itself = marked, .host_reads_it = true};
            check(attempt(window, listener.listen_port()) == desktop::VisualMessageType::session_end,
                  "the refusal did not arrive");
            check(host.get() == host::EndReason::busy, "the host did not refuse");
            check(told == marked, "the host does not know whether the window came back by itself");
            check(window.host_reads_it, "a refusal made the window forget that its host reads the mark");
        }
        // As a host up to 0.4.2 reads the hellos; false when it refused them.
        const auto earlier_host = [&] {
            return std::async(std::launch::async, [&] {
                const auto visual = listener.accept(10s, {});
                const auto control = listener.accept(10s, {});
                transport::TlsStreamIo visual_io(*visual), control_io(*control);
                visual_io.write_all(transport::encode_channel_hello({transport::TcpChannel::visual, {1}, 1}), 5s);
                for (auto* const io : {&visual_io, &control_io}) {
                    std::array<std::byte, transport::channel_hello_bytes> wire{};
                    io->read_exact(wire, 5s);
                    if (io->buffered_bytes() != 0) return false;
                    io->write_all(wire, 5s);
                }
                return true;
            });
        };
        viewer::ReturningWindow window{.by_itself = true, .host_reads_it = true};
        for (const bool taken : {false, true}) {
            auto host = earlier_host();
            bool lost = false;
            try {
                static_cast<void>(attempt(window, listener.listen_port()));
            } catch (const transport::TlsTransportInterrupted&) {
                lost = true;  // refused, or this stand-in's end after the hellos
            }
            check(lost, "an earlier host's end was not told as a lost connection");
            check(host.get() == taken, "the mark was not left out after an earlier host refused it");
            check(!window.host_reads_it, "the window would send the mark to an earlier host again");
        }
        // The network breaks before the hello is answered. That says nothing
        // about the host: the next attempt tells it again that nobody asked.
        BreakingNetwork network(listener.listen_port());
        auto host = std::async(std::launch::async, [&] {
            const auto visual = listener.accept(10s, {});
            const auto control = listener.accept(10s, {});
            transport::TlsStreamIo visual_io(*visual), control_io(*control);
            std::array<std::byte, transport::channel_hello_bytes> wire{};
            visual_io.write_all(transport::encode_channel_hello({transport::TcpChannel::visual, {1}, 1}), 5s);
            visual_io.read_exact(wire, 5s);
            visual_io.write_all(wire, 5s);
            control_io.read_exact(wire, 5s);
            network.break_now();
        });
        viewer::ReturningWindow cut_off{.by_itself = true, .host_reads_it = true};
        std::optional<transport::TlsTransportInterrupted::Reason> reason;
        try {
            static_cast<void>(attempt(cut_off, network.port()));
        } catch (const transport::TlsTransportInterrupted& error) {
            reason = error.reason();
        }
        host.get();
        check(reason == transport::TlsTransportInterrupted::Reason::unavailable, "a broken network was not told as one");
        check(cut_off.host_reads_it, "a broken network made the window forget that its host reads the mark");
        std::cout << "returning_window=PASS told=1 earlier_host_refused=1 next_attempt_without_mark=1 "
                     "broken_network_forgets_nothing=1\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "returning_window=FAIL " << error.what() << '\n';
        return 1;
    }
}

// An attempt whose first channel stands and which gets no further. A Windows
// host may be waiting for the second one, so the Viewer must know to stay away
// until that is over (SessionReconnectPolicy::unanswered_wait), whether it
// chose the host by a selector or not. A Mac starts over by itself.
int half_attempt_probe() {
    using namespace rwn;
    using namespace rwn::platform::windows;
    using namespace std::chrono_literals;
    using Reason = transport::TlsTransportInterrupted::Reason;
    try {
        const WinsockSession winsock;
        const LoopbackPairing pairing;
        struct Case {
            const char* name;
            bool selector, windows;
            Reason expected;
        };
        for (const auto& [name, selector, windows, expected] :
             {Case{"paired", true, true, Reason::unanswered}, Case{"preview", false, true, Reason::unanswered},
              Case{"mac", false, false, Reason::closed}}) {
            SchannelDesktopServerOptions options{
                .server_certificate_sha1 = pairing.server_sha1,
                .paired_client_sha256 = pairing.client_sha256,
                .root_der = pairing.root,
                .crl_der = pairing.crl,
            };
            options.legacy_no_selector = !selector;
            SchannelDesktopListener listener(std::vector{options}, "127.0.0.1", 0);
            // Takes both channels and closes them without a hello.
            auto host = std::async(std::launch::async, [&] {
                const auto visual = listener.accept(10s, {});
                const auto control = listener.accept(10s, {});
            });
            SchannelFallbackClientOptions client{
                .client_certificate_sha1 = pairing.client_sha1,
                .allowed_server_certificate_sha256 = {pairing.server_sha256},
                .exclusive_root_der = pairing.root,
                .exclusive_crl_der = pairing.crl,
            };
            if (selector) client.pairing_tag = transport::pairing_tag(pairing.root);
            std::optional<Reason> reason;
            try {
                viewer::TlsPreviewConnection(client, {"127.0.0.1", listener.listen_port(), transport::NetworkPath::lan},
                                             true, nullptr, windows);
            } catch (const transport::TlsTransportInterrupted& error) {
                reason = error.reason();
            }
            host.get();
            if (reason != expected)
                throw std::runtime_error(std::string(name) + ": reason " +
                                         (reason ? std::to_string(static_cast<int>(*reason)) : "none"));
        }
        std::cout << "half_attempt=PASS paired=1 preview=1 mac=1\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "half_attempt=FAIL " << error.what() << '\n';
        return 1;
    }
}

// The clipboard offer over a real session: a host that shares it says so, the
// Viewer turns it on and off, and a host that does not share it is not asked
// and ends a session that tries. No text is sent: this runs beside the user's
// own clipboard. Captures the desktop; run it in an interactive session.
int clipboard_session_probe() {
    using namespace rwn;
    using namespace rwn::platform::windows;
    using namespace std::chrono_literals;
    try {
        static_cast<void>(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
        const WinsockSession winsock;
        const LoopbackPairing pairing;
        const auto tag = transport::pairing_tag(pairing.root);
        SchannelDesktopListener listener(std::vector{SchannelDesktopServerOptions{
            .server_certificate_sha1 = pairing.server_sha1,
            .paired_client_sha256 = pairing.client_sha256,
            .root_der = pairing.root,
            .crl_der = pairing.crl,
        }}, "127.0.0.1", 0);
        const transport::TransportEndpoint endpoint{
            "127.0.0.1", listener.listen_port(), transport::NetworkPath::lan};
        const auto check = [](const bool value, const char* what) {
            if (!value) throw std::runtime_error(what);
        };
        const auto session = [&](const bool shared, const bool reads_offer) {
            core::CancellationSource stop;
            auto host = std::async(std::launch::async, [&] {
                return preview::serve_windows_lan_connection(
                    listener,
                    [&](const transport::PairingTag&, bool) -> preview::WindowsLanAdmission {
                        return preview::SessionGrants{.input = true, .audio = true, .clipboard = shared};
                    },
                    stop.token(), 10s, [] {}, []() -> std::optional<host::EndReason> { return std::nullopt; });
            });
            try {
                viewer::TlsPreviewConnection client(SchannelFallbackClientOptions{
                    .client_certificate_sha1 = pairing.client_sha1,
                    .allowed_server_certificate_sha256 = {pairing.server_sha256},
                    .exclusive_root_der = pairing.root,
                    .exclusive_crl_der = pairing.crl,
                    .pairing_tag = tag,
                }, endpoint, true, nullptr, reads_offer);
                std::array<std::byte, desktop::visual_message_header_size> raw{};
                client.read(raw, true);
                check(client.clipboard_allowed() == (shared && reads_offer) &&
                          client.clipboard_parts() == (shared && reads_offer),
                      "clipboard offer mismatch");
                std::uint64_t sequence{};
                const auto send = [&](const desktop::TextClipboardMessage& message) {
                    const auto payload = desktop::encode_text_clipboard(message);
                    client.write(desktop::encode_reverse_control_header({
                        .type = desktop::ReverseControlType::text_clipboard, .flags = 0,
                        .payload_size = static_cast<std::uint32_t>(payload.size()),
                        .input_epoch = 1, .sequence = ++sequence, .occurred_at_us = 1}));
                    client.write(payload);
                };
                if (shared && reads_offer) {
                    // Off and on again, as the window's menu does.
                    for (std::uint64_t epoch = 1; epoch <= 2; ++epoch) {
                        send({desktop::TextClipboardKind::enable, epoch, 0, {}});
                        std::optional<desktop::TextClipboardMessage> reply;
                        for (int wait = 0; !reply && wait < 6; ++wait) reply = client.read_clipboard();
                        check(reply && reply->kind == desktop::TextClipboardKind::enabled && reply->epoch == epoch,
                              "the host did not turn the clipboard on");
                        send({desktop::TextClipboardKind::disable, epoch, 0, {}});
                    }
                    std::this_thread::sleep_for(300ms);
                    check(host.wait_for(0s) == std::future_status::timeout, "the session ended");
                    stop.request_stop();
                    check(host.get() == host::EndReason::host_disconnect, "the session did not end by host stop");
                    return;
                }
                if (shared) {  // A Viewer that never read the offer gets nothing and stays connected.
                    std::this_thread::sleep_for(300ms);
                    check(host.wait_for(0s) == std::future_status::timeout, "an older Viewer's session ended");
                    stop.request_stop();
                    static_cast<void>(host.get());
                    return;
                }
                send({desktop::TextClipboardKind::enable, 1, 0, {}});
                bool refused = false;
                try { static_cast<void>(host.get()); }
                catch (const std::invalid_argument& error) {
                    refused = std::string_view(error.what()) == "Windows host clipboard was not granted";
                }
                check(refused, "an unshared clipboard was not refused");
            } catch (...) {
                stop.request_stop();
                if (host.valid()) host.wait();
                throw;
            }
        };
        session(true, true);
        session(true, false);
        session(false, true);
        std::cout << "clipboard_session=PASS\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "clipboard_session=FAIL " << error.what() << '\n';
        return 1;
    }
}

// The first picture of a session: this desktop, shared over the real
// channels with a Viewer that answers the offer 300 ms later (its round trip,
// window and decoder) and with one that never does. How to send the picture
// is in the answer, so it waits for that and is no raw snapshot then (8 MB at
// 1080p: five seconds at 14 Mbit/s). Captures the desktop; run it in an
// interactive session.
int first_picture_probe() {
    using namespace rwn;
    using namespace rwn::platform::windows;
    using namespace std::chrono_literals;
    using Clock = std::chrono::steady_clock;
    try {
        static_cast<void>(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
        const WinsockSession winsock;
        const LoopbackPairing pairing;
        SchannelDesktopListener listener(std::vector{SchannelDesktopServerOptions{
            .server_certificate_sha1 = pairing.server_sha1,
            .paired_client_sha256 = pairing.client_sha256,
            .root_der = pairing.root,
            .crl_der = pairing.crl,
        }}, "127.0.0.1", 0);
        const transport::TransportEndpoint endpoint{
            "127.0.0.1", listener.listen_port(), transport::NetworkPath::lan};
        const auto check = [](const bool value, const char* what) {
            if (!value) throw std::runtime_error(what);
        };
        struct Seen {
            std::int64_t first_ms{-1}, whole_ms{-1};
            std::uint64_t bytes{}, snapshots{}, video{}, patches{};
            bool before_answer{};
        };
        const auto session = [&](const bool answers) {
            core::CancellationSource stop;
            auto host = std::async(std::launch::async, [&] {
                return preview::serve_windows_lan_connection(
                    listener,
                    [](const transport::PairingTag&, bool) -> preview::WindowsLanAdmission {
                        return preview::SessionGrants{};
                    },
                    stop.token(), 10s, [] {}, []() -> std::optional<host::EndReason> { return std::nullopt; });
            });
            Seen seen;
            try {
                viewer::TlsPreviewConnection client(SchannelFallbackClientOptions{
                    .client_certificate_sha1 = pairing.client_sha1,
                    .allowed_server_certificate_sha256 = {pairing.server_sha256},
                    .exclusive_root_der = pairing.root,
                    .exclusive_crl_der = pairing.crl,
                    .pairing_tag = transport::pairing_tag(pairing.root),
                }, endpoint, false, nullptr, true);
                const auto admitted = Clock::now();
                const auto since = [&] {
                    return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - admitted).count();
                };
                std::mutex control;
                std::uint64_t sequence{};
                std::atomic_bool answered{};
                const auto send = [&](const desktop::ReverseControlType type, const std::span<const std::byte> payload) {
                    std::lock_guard lock(control);
                    client.write(desktop::encode_reverse_control_header({
                        .type = type, .flags = 0, .payload_size = static_cast<std::uint32_t>(payload.size()),
                        .input_epoch = 1, .sequence = ++sequence, .occurred_at_us = 1}));
                    client.write(payload);
                };
                std::jthread answer([&] {
                    if (!answers) return;
                    std::this_thread::sleep_for(300ms);
                    answered = true;
                    send(desktop::ReverseControlType::visual_capabilities,
                         desktop::encode_visual_capabilities(desktop::negotiate_visual_capabilities(
                             client.visual_offer(), desktop::visual_answer_for(true, true, true, true, true, true))));
                });
                std::vector<std::byte> payload;
                while (seen.whole_ms < 0) {
                    std::array<std::byte, desktop::visual_message_header_size> raw{};
                    client.read(raw, true);
                    if (seen.first_ms < 0) seen.first_ms = since();
                    if (answers && !answered) seen.before_answer = true;
                    const auto header = desktop::decode_visual_message_header(raw);
                    payload.resize(header.payload_size);
                    client.read(payload, true);
                    seen.bytes += raw.size() + payload.size();
                    using enum desktop::VisualMessageType;
                    switch (header.type) {
                    case full_snapshot: ++seen.snapshots; break;
                    case h264_access_unit:
                    case h265_access_unit: ++seen.video; break;
                    case lz4_rect:
                    case pixel_batch: ++seen.patches; break;
                    default: break;
                    }
                    if ((header.flags & desktop::visual_flag_frame_final) != 0U) seen.whole_ms = since();
                    if (answered && seen.whole_ms < 0)
                        send(desktop::ReverseControlType::visual_receipt, desktop::encode_visual_receipt(seen.bytes));
                }
                answer.join();
                stop.request_stop();
                static_cast<void>(host.get());
            } catch (...) {
                stop.request_stop();
                if (host.valid()) host.wait();
                throw;
            }
            std::cout << (answers ? "answers after 300 ms:" : "never answers:") << " first_message_ms=" << seen.first_ms
                      << " whole_ms=" << seen.whole_ms << " bytes=" << seen.bytes << " snapshot_messages="
                      << seen.snapshots << " video=" << seen.video << " patches=" << seen.patches << '\n';
            return seen;
        };
        const auto current = session(true);
        const auto old = session(false);
        check(!current.before_answer, "a picture was sent before the Viewer said how it takes them");
        check(current.snapshots == 0 && current.patches + current.video != 0, "the first picture was a raw snapshot");
        check(current.whole_ms < 3000, "the first picture waited too long");
        check(old.snapshots != 0 && old.first_ms < 5000, "a Viewer without an answer got no picture");
        std::cout << "first_picture=PASS\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "first_picture=FAIL " << error.what() << '\n';
        return 1;
    }
}

}  // namespace

// A signing key of this user in the TPM, removed again at the end.
class TpmKey final {
public:
    TpmKey() {
        NCRYPT_PROV_HANDLE provider{};
        if ((status_ = NCryptOpenStorageProvider(&provider, MS_PLATFORM_CRYPTO_PROVIDER, 0)) != ERROR_SUCCESS) return;
        status_ = NCryptCreatePersistedKey(provider, &key_, BCRYPT_ECDSA_P256_ALGORITHM, name_.c_str(), 0, 0);
        if (status_ == ERROR_SUCCESS) status_ = NCryptFinalizeKey(key_, 0);
        std::array<BYTE, sizeof(BCRYPT_ECCKEY_BLOB) + 64> blob{};
        DWORD size{};
        if (status_ == ERROR_SUCCESS)
            status_ = NCryptExportKey(key_, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, blob.data(),
                                      static_cast<DWORD>(blob.size()), &size, 0);
        if (status_ == ERROR_SUCCESS) std::memcpy(point_.data(), blob.data() + sizeof(BCRYPT_ECCKEY_BLOB), point_.size());
        else if (key_) NCryptFreeObject(std::exchange(key_, 0));
        NCryptFreeObject(provider);
    }
    ~TpmKey() {
        if (key_ && NCryptDeleteKey(key_, 0) != ERROR_SUCCESS) std::cerr << "server key probe: a TPM key was left behind\n";
    }
    TpmKey(const TpmKey&) = delete;
    TpmKey& operator=(const TpmKey&) = delete;

    [[nodiscard]] explicit operator bool() const noexcept { return key_ != 0; }
    [[nodiscard]] const rwn::core::enrollment::PublicKey& point() const noexcept { return point_; }
    [[nodiscard]] CRYPT_KEY_PROV_INFO place() {
        CRYPT_KEY_PROV_INFO info{};
        info.pwszContainerName = name_.data();
        info.pwszProvName = const_cast<LPWSTR>(MS_PLATFORM_CRYPTO_PROVIDER);
        return info;
    }

private:
    std::wstring name_ = L"LanPilot.Probe.ServerKey." + std::to_wstring(GetCurrentProcessId());
    SECURITY_STATUS status_{};
    NCRYPT_KEY_HANDLE key_{};
    rwn::core::enrollment::PublicKey point_{};
};

// A host whose key Windows will not use for a server's connections (it is
// gone, or in the TPM) can tell so before anyone connects; whoever connects
// learns that the computer answered, unlike one that is off or silent.
int server_key_probe() {
    using namespace rwn;
    using namespace rwn::platform::windows;
    using namespace std::chrono_literals;
    using Reason = transport::TlsTransportInterrupted::Reason;
    try {
        const WinsockSession winsock;
        TpmKey tpm;
        LoopbackPairing pairing;
        const auto host = [&](const std::array<std::uint8_t, 20>& certificate) {
            return SchannelDesktopServerOptions{.server_certificate_sha1 = certificate,
                .paired_client_sha256 = pairing.client_sha256, .root_der = pairing.root, .crl_der = pairing.crl};
        };
        const auto usable = [&](const std::array<std::uint8_t, 20>& certificate) {
            try { check_desktop_server_credentials(host(certificate)); }
            catch (const std::exception& error) {
                std::cout << "  " << error.what() << '\n';
                return false;
            }
            return true;
        };
        // How the connection ends for the one who connects; nullopt: it is made.
        const auto connect = [&](const std::uint16_t to, const std::array<std::uint8_t, 32>& pin) -> std::optional<Reason> {
            const SchannelFallbackClientOptions options{
                .client_certificate_sha1 = pairing.client_sha1,
                .allowed_server_certificate_sha256 = {pin},
                .connect_timeout = 2s,
                .exclusive_root_der = pairing.root,
                .exclusive_crl_der = pairing.crl,
                .pairing_tag = transport::pairing_tag(pairing.root),
            };
            try {
                auto channel = connect_dedicated_tls_channel(options, {"127.0.0.1", to, transport::NetworkPath::lan});
                constexpr std::array ping{std::byte{0x4b}};
                std::array<std::byte, 1> answer{};
                transport::TlsStreamIo io(*channel);
                io.write_all(ping, 2s);
                io.read_exact(answer, 2s);
                return std::nullopt;
            } catch (const transport::TlsTransportInterrupted& error) {
                return error.reason();
            }
        };
        const auto connect_to_host = [&](const LoopbackPairing::Installed& certificate) {
            SchannelDesktopListener listener(host(certificate.sha1), "127.0.0.1", 0);
            auto server = std::async(std::launch::async, [&] {
                try {
                    auto channel = listener.accept(5s);
                    transport::TlsStreamIo io(*channel);
                    std::array<std::byte, 1> request{};
                    io.read_exact(request, 2s);
                    io.write_all(request, 2s);
                } catch (const std::exception&) {
                    // What the one who connects makes of it is checked.
                }
            });
            const auto end = connect(listener.listen_port(), certificate.sha256);
            server.wait();
            return end;
        };
        const auto require = [](const bool ok, const char* what) {
            if (!ok) throw std::runtime_error(what);
        };

        const LoopbackPairing::Installed good{pairing.server_sha1, pairing.server_sha256};
        require(usable(good.sha1) && !connect_to_host(good), "a usable key was refused");
        const auto without = pairing.add_server(pairing.server_key(), nullptr);
        require(!usable(without.sha1), "a certificate without its key passed");
        require(connect_to_host(without) == Reason::not_secured, "a computer that answered looks unreachable");
        std::array<std::uint8_t, 20> missing{};
        missing.fill(0x5a);
        require(!usable(missing), "a certificate that is gone passed");

        // What Windows makes of a TPM's key is its own business; the check has
        // to say the same as the connection.
        const char* held_by_tpm = "no_tpm";
        if (tpm) {
            auto place = tpm.place();
            const auto certificate = pairing.add_server(tpm.point(), &place);
            const bool passes = usable(certificate.sha1);
            const auto end = connect_to_host(certificate);
            require(passes ? !end : end == Reason::not_secured, "the check and the connection disagree about a TPM key");
            held_by_tpm = passes ? "accepted" : "refused";
        }

        // Something that closes at once, nobody, and somebody who stays silent.
        RawSocket raw(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        auto address = loopback(0);
        int length = sizeof(address);
        require(::bind(raw.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0 &&
                ::listen(raw.get(), 1) == 0 &&
                getsockname(raw.get(), reinterpret_cast<sockaddr*>(&address), &length) == 0, "raw listener failed");
        const auto raw_port = ntohs(address.sin_port);
        {
            auto closes = std::async(std::launch::async, [&] { const RawSocket peer(::accept(raw.get(), nullptr, nullptr)); });
            require(connect(raw_port, good.sha256) == Reason::not_secured, "a computer that closed at once looks unreachable");
        }
        require(connect(raw_port, good.sha256) == Reason::timeout, "a silent computer is not a timeout");
        raw = RawSocket{};
        const auto nobody = connect(raw_port, good.sha256);
        require(nobody == Reason::unavailable || nobody == Reason::timeout, "nobody there looks like an answer");

        std::cout << "schannel_server_key=PASS usable=1 unusable_told_before=3 answered_not_secured=2 silent=1 nobody=1 "
                     "tpm_held_key=" << held_by_tpm << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "schannel_server_key=FAIL " << error.what() << '\n';
        return 1;
    }
}

// A web server on this computer that takes every connection and never says
// anything, like a network that has gone quiet.
class SilentWebServer final {
public:
    SilentWebServer() : listener_(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)) {
        auto address = loopback(0);
        int length = sizeof(address);
        if (::bind(listener_.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0 ||
            ::listen(listener_.get(), SOMAXCONN) != 0 ||
            getsockname(listener_.get(), reinterpret_cast<sockaddr*>(&address), &length) != 0)
            throw std::runtime_error("silent web server unavailable");
        // Never the same address twice: Windows remembers those that failed.
        url_ = L"http://127.0.0.1:" + std::to_wstring(ntohs(address.sin_port)) + L"/" + std::to_wstring(GetTickCount64());
        thread_ = std::thread([this, listener = listener_.get()] {
            std::vector<RawSocket> held;
            for (;;) {
                RawSocket peer(::accept(listener, nullptr, nullptr));
                if (peer.get() == INVALID_SOCKET) return;
                held.push_back(std::move(peer));
                ++connections_;
            }
        });
    }
    ~SilentWebServer() {
        // Closing it ends the accept.
        listener_.reset();
        thread_.join();
    }
    SilentWebServer(const SilentWebServer&) = delete;
    SilentWebServer& operator=(const SilentWebServer&) = delete;

    [[nodiscard]] const std::wstring& url() const noexcept { return url_; }
    [[nodiscard]] unsigned connections() const noexcept { return connections_; }

private:
    RawSocket listener_;
    std::wstring url_;
    std::atomic_uint connections_{};
    std::thread thread_;
};

// The certificates are LanPilot's own and each end brings all that proves
// them. Windows must not look on the network for more: one that is slow or
// silent holds up each end by 15 s for its own certificate and 5 s for the
// other's, longer than anybody waits for a connection.
int offline_probe() {
    using namespace rwn;
    using namespace rwn::platform::windows;
    using namespace std::chrono_literals;
    try {
        const WinsockSession winsock;
        const SilentWebServer web;
        LoopbackPairing pairing;
        pairing.name_address(web.url());
        const SchannelDesktopServerOptions host{.server_certificate_sha1 = pairing.server_sha1,
            .paired_client_sha256 = pairing.client_sha256, .root_der = pairing.root, .crl_der = pairing.crl};
        const SchannelFallbackClientOptions viewer{
            .client_certificate_sha1 = pairing.client_sha1,
            .allowed_server_certificate_sha256 = {pairing.server_sha256},
            .exclusive_root_der = pairing.root,
            .exclusive_crl_der = pairing.crl,
            .pairing_tag = transport::pairing_tag(pairing.root),
        };
        // Why the connection was not made; empty: it was, and carried a byte.
        const auto connect = [&](const SchannelFallbackClientOptions& options) -> std::string {
            SchannelDesktopListener listener(host, "127.0.0.1", 0);
            auto server = std::async(std::launch::async, [&] {
                try {
                    auto channel = listener.accept(60s);
                    transport::TlsStreamIo io(*channel);
                    std::array<std::byte, 1> request{};
                    io.read_exact(request, 10s);
                    io.write_all(request, 2s);
                } catch (const std::exception&) {
                    // What the one who connects makes of it is checked.
                }
            });
            std::string why;
            try {
                auto channel = connect_dedicated_tls_channel(options,
                    {"127.0.0.1", listener.listen_port(), transport::NetworkPath::lan});
                constexpr std::array ping{std::byte{0x4b}};
                std::array<std::byte, 1> answer{};
                transport::TlsStreamIo io(*channel);
                io.write_all(ping, 2s);
                io.read_exact(answer, 10s);
            } catch (const std::exception& error) {
                why = error.what();
                if (why.empty()) why = "unknown";
            }
            server.wait();
            return why;
        };
        unsigned asked{};
        const auto step = [&](const char* const what, const auto& run) {
            const auto from = std::chrono::steady_clock::now();
            const auto before = web.connections();
            run();
            const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - from);
            std::this_thread::sleep_for(100ms);  // for one still on its way
            const auto times = web.connections() - before;
            asked += times;
            std::cout << "  " << what << ": " << took.count() << " ms, asked the network " << times << " times\n";
        };
        step("the host's own certificate", [&] { check_desktop_server_credentials(host); });
        step("a connection", [&] {
            if (const auto why = connect(viewer); !why.empty()) throw std::runtime_error("not connected: " + why);
        });
        // Nothing says whether the host's certificate was revoked: refused, and
        // still without a look at the address the certificate names.
        auto without_list = viewer;
        without_list.exclusive_crl_der.clear();
        step("a host whose revocation is unknown", [&] {
            if (const auto why = connect(without_list); !why.starts_with("Schannel certificate policy failed"))
                throw std::runtime_error("a certificate without its revocation list: " + (why.empty() ? "accepted" : why));
        });
        if (asked != 0) throw std::runtime_error("Windows looked for LanPilot's certificates on the network");
        std::cout << "schannel_offline=PASS own=1 connected=1 unknown_revocation_refused=1 network=0\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "schannel_offline=FAIL " << error.what() << '\n';
        return 1;
    }
}

int main(const int argc, const char* const argv[]) {
    // As the host and the Viewer do.
    rwn::platform::windows::put_session_first();
    if (argc == 2 && std::string_view(argv[1]) == "--offline")
        return offline_probe();
    if (argc == 2 && std::string_view(argv[1]) == "--server-key")
        return server_key_probe();
    if (argc == 2 && std::string_view(argv[1]) == "--returning-window")
        return returning_window_probe();
    if (argc == 2 && std::string_view(argv[1]) == "--half-attempt")
        return half_attempt_probe();
    if (argc == 2 && std::string_view(argv[1]) == "--clipboard-session")
        return clipboard_session_probe();
    if (argc == 2 && std::string_view(argv[1]) == "--first-picture")
        return first_picture_probe();
    if (argc == 2 && std::string_view(argv[1]) == "--label-mismatch")
        return label_address_probe();
    if (argc == 2 && std::string_view(argv[1]) == "--admission-delay")
        return admission_delay_probe();
    if (argc == 2 && std::string_view(argv[1]) == "--selector")
        return pairing_selector_probe();
    if (argc >= 7 && argc <= 9 && std::string_view(argv[1]) == "--desktop-reopen") {
        using namespace rwn;
        using namespace rwn::platform::windows;
        using namespace std::chrono_literals;
        try {
            bool audio_first_session{}, pointer_preview{};
            for (int i = 7; i < argc; ++i) {
                const std::string_view option = argv[i];
                if (option == "--system-audio" && !audio_first_session) audio_first_session = true;
                else if (option == "--pointer-preview" && !pointer_preview) pointer_preview = true;
                else throw std::invalid_argument("unknown desktop reopen probe option");
            }
            static_cast<void>(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
            // The Viewer sends no selector: today's single-pairing listener.
            SchannelDesktopListener listener({
                .server_certificate_sha1 = parse_schannel_sha1_thumbprint(argv[3]),
                .paired_client_sha256 = parse_schannel_sha256_fingerprint(argv[4]),
                .root_der = viewer::TlsPreviewConnection::read_der(argv[5]),
                .crl_der = viewer::TlsPreviewConnection::read_der(argv[6]),
                .legacy_no_selector = true,
            }, "127.0.0.1", port(argv[2]));
            std::cerr << "LanPilot Windows host is listening on loopback\n";
            host::SessionPolicy policy;
            for (unsigned session = 0; session < 2; ++session) {
                static_cast<void>(preview::serve_paired_windows_lan_session(
                    listener, {.input = pointer_preview && session == 0,
                               .audio = audio_first_session && session == 0}, {}, 15s, policy));
                std::cerr << "desktop_session_closed=" << (session + 1) << '\n';
            }
            core::CancellationSource stop;
            std::jthread cancel([&] {
                std::this_thread::sleep_for(100ms);
                stop.request_stop();
            });
            bool stopped = false;
            try { static_cast<void>(preview::serve_paired_windows_lan_session(listener, {}, stop.token(), 10s, policy)); }
            catch (const transport::TlsTransportInterrupted& error) {
                stopped = error.reason() == transport::TlsTransportInterrupted::Reason::cancelled;
                if (!stopped) throw;
            }
            if (!stopped) throw std::runtime_error("idle listener did not stop");
            std::cerr << "desktop_reopen=PASS sessions=2 idle_cancelled=1\n";
            return 0;
        } catch (const std::exception& error) {
            std::cerr << "desktop_reopen=FAIL " << error.what() << '\n';
            return 1;
        }
    }
    if ((argc == 8 || argc == 12) && std::string_view(argv[1]) == "--desktop-tls") {
        using namespace rwn;
        using namespace rwn::platform::windows;
        using namespace std::chrono_literals;
        try {
            const auto root = viewer::TlsPreviewConnection::read_der(argv[6]);
            const auto crl = viewer::TlsPreviewConnection::read_der(argv[7]);
            // Clients below send no selector: today's single-pairing listener.
            SchannelDesktopListener listener({
                .server_certificate_sha1 = parse_schannel_sha1_thumbprint(argv[2]),
                .paired_client_sha256 = parse_schannel_sha256_fingerprint(argv[3]),
                .root_der = root, .crl_der = crl, .legacy_no_selector = true},
                "127.0.0.1", 0);
            const transport::TransportEndpoint endpoint{
                "127.0.0.1", listener.listen_port(), transport::NetworkPath::lan};
            const auto options = [&](const char* thumbprint, const char* server_pin) {
                return SchannelFallbackClientOptions{
                    .client_certificate_sha1 = parse_schannel_sha1_thumbprint(thumbprint),
                    .allowed_server_certificate_sha256 = {parse_schannel_sha256_fingerprint(server_pin)},
                    .exclusive_root_der = root, .exclusive_crl_der = crl,
                };
            };
            constexpr std::array ping{std::byte{0x12}, std::byte{0x34}};
            const auto echo = [&](const SchannelFallbackClientOptions& credentials) {
                auto server = std::async(std::launch::async, [&] {
                    auto channel = listener.accept(10s);
                    transport::TlsStreamIo io(*channel);
                    std::array<std::byte, ping.size()> bytes{};
                    io.read_exact(bytes, 2s);
                    if (bytes != ping) throw std::runtime_error("desktop TLS request mismatch");
                    io.write_all(bytes, 2s);
                });
                auto client = connect_dedicated_tls_channel(credentials, endpoint);
                transport::TlsStreamIo io(*client);
                io.write_all(ping, 2s);
                std::array<std::byte, ping.size()> bytes{};
                io.read_exact(bytes, 2s);
                server.get();
                if (bytes != ping) throw std::runtime_error("desktop TLS echo mismatch");
            };
            echo(options(argv[4], argv[5]));
            if (argc == 12) {
                listener.update_credentials({
                    .server_certificate_sha1 = parse_schannel_sha1_thumbprint(argv[8]),
                    .paired_client_sha256 = parse_schannel_sha256_fingerprint(argv[9]),
                    .root_der = root, .crl_der = crl, .legacy_no_selector = true,
                });
                auto rejected = std::async(std::launch::async, [&] {
                    try { static_cast<void>(listener.accept(5s)); }
                    catch (const std::exception& error) {
                        if (std::string_view(error.what()) != "Schannel peer certificate is not paired") throw;
                        return true;
                    }
                    return false;
                });
                try { static_cast<void>(connect_dedicated_tls_channel(options(argv[4], argv[11]), endpoint)); }
                catch (const std::exception&) {
                    // The listener's admission is the authoritative result.
                }
                if (!rejected.get()) throw std::runtime_error("retired TLS client was accepted");
                echo(options(argv[10], argv[11]));
                std::cout << "desktop_tls_rotation=PASS same_listener=1 retired_client_rejected=1\n";
            }
            std::cout << "desktop_tls_loopback=PASS tls=1.3 mutual_certificate_validation=1\n";
            return 0;
        } catch (const std::exception& error) {
            std::cerr << "desktop_tls_loopback=FAIL " << error.what() << '\n';
            return 1;
        }
    }
    if (argc != 5) {
        std::cerr << "usage: rwn-schannel-fallback-loopback-probe "
                     "<host> <port> <client-cert-sha1> "
                     "<server-cert-sha256>\n";
        return 64;
    }
    try {
        rwn::platform::windows::SchannelFallbackClientProvider provider({
            .client_certificate_sha1 =
                rwn::platform::windows::parse_schannel_sha1_thumbprint(
                    argv[3]),
            .allowed_server_certificate_sha256 = {
                rwn::platform::windows::parse_schannel_sha256_fingerprint(
                    argv[4])},
        });
        rwn::transport::EncryptedFallbackConnector connector(provider);
        auto transport = connector.connect(
            rwn::transport::TransportMode::tls_tcp_udp_fallback,
            {.host = argv[1], .port = port(argv[2]),
             .path = rwn::transport::NetworkPath::lan},
            {});
        auto* duplex = dynamic_cast<rwn::transport::DuplexTransport*>(
            transport.get());
        if (duplex == nullptr) {
            throw std::runtime_error("fallback is not duplex");
        }

        auto control = duplex->open_stream(
            rwn::transport::StreamPurpose::control);
        const std::array request{
            std::byte{'R'}, std::byte{'W'}, std::byte{'N'}, std::byte{1}};
        control->write(request);
        const auto response = control->read();
        if (response != std::vector<std::byte>(
                            request.begin(), request.end())) {
            throw std::runtime_error("control echo mismatch");
        }
        const std::array audio{std::byte{0x11}, std::byte{0x22}};
        duplex->send_datagram(
            rwn::transport::DatagramChannel::audio, audio);
        const auto datagram = duplex->receive_datagram(
            std::chrono::seconds{5});
        if (datagram.channel != rwn::transport::DatagramChannel::audio ||
            datagram.payload != std::vector<std::byte>(
                                    audio.begin(), audio.end())) {
            throw std::runtime_error("datagram echo mismatch");
        }
        std::cout << "provider=schannel-fallback tls=1.3 dtls=1.2 "
                     "stream_echo=1 datagram_echo=1\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "rwn-schannel-fallback-loopback-probe: "
                  << error.what() << '\n';
        return 1;
    }
}

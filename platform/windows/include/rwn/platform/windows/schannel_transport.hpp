#pragma once

#include "rwn/transport/encrypted_fallback.hpp"
#include "rwn/transport/pairing_selector.hpp"
#include "rwn/transport/tls_byte_channel.hpp"
#include "rwn/core/cancellation.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace rwn::platform::windows {

struct SchannelFallbackClientOptions {
    std::array<std::uint8_t, 20> client_certificate_sha1{};
    std::vector<std::array<std::uint8_t, 32>>
        allowed_server_certificate_sha256;
    std::wstring certificate_store_name{L"MY"};
    bool certificate_in_machine_store{};
    std::chrono::milliseconds connect_timeout{10'000};
    std::chrono::milliseconds io_timeout{30'000};
    std::size_t maximum_streams{64};
    std::size_t maximum_queued_stream_messages{256};
    std::size_t maximum_queued_stream_bytes{32U * 1024U * 1024U};
    // Optional application-exclusive DER root. Never added to a system store.
    // Empty preserves existing system-chain validation.
    std::vector<std::byte> exclusive_root_der{};
    std::vector<std::byte> exclusive_crl_der{};
    // Paired verification label (the address the host was paired with).
    // Empty verifies endpoint.host. The socket always connects to
    // endpoint.host; the pin and exclusive root apply in every case.
    std::wstring expected_server_name{};
    // Pairing selector for a Windows host listener that serves several
    // pairings. Set only for such hosts: it is written right after TCP
    // connect, before TLS. Unset (Mac hosts and legacy Windows hosts) sends
    // nothing extra. Dedicated desktop TLS channels only.
    std::optional<transport::PairingTag> pairing_tag{};
    // Connection establishment only. Every new session gets its own source;
    // ongoing session shutdown is still owned by TlsByteChannel::cancel().
    core::CancellationToken establishment_stop{};
};

void validate_schannel_fallback_client_options(
    const SchannelFallbackClientOptions& options);

// Every invocation creates a separate socket. No RWF multiplex framing or
// TLS/DTLS pairing is used. LPT1 admission must follow TLS establishment.
[[nodiscard]] std::unique_ptr<rwn::transport::TlsByteChannel>
connect_dedicated_tls_channel(const SchannelFallbackClientOptions& options,
    const rwn::transport::TransportEndpoint& endpoint);

struct SchannelDesktopServerOptions {
    std::array<std::uint8_t, 20> server_certificate_sha1{};
    std::array<std::uint8_t, 32> paired_client_sha256{};
    std::vector<std::byte> root_der;
    std::vector<std::byte> crl_der;
    bool certificate_in_machine_store{};
    // Today's single-pairing host: no selector is read before the handshake.
    // Valid only as the one and only credential set of a listener.
    bool legacy_no_selector{};
};

// Whether Windows will use this certificate and its key for a server's
// connections. Throws with what Schannel says when it will not: a key that is
// gone or that the TPM holds. Nobody has to connect to find out, and nothing
// is sent.
void check_desktop_server_credentials(const SchannelDesktopServerOptions& options);

// A desktop TLS channel accepted by SchannelDesktopListener. pairing_tag()
// names the credential set whose server certificate and client pin completed
// the handshake.
class SchannelDesktopChannel : public transport::TlsByteChannel {
public:
    [[nodiscard]] virtual transport::PairingTag pairing_tag() const noexcept = 0;
};

class SchannelDesktopListener final {
public:
    // Each set is chosen only by the 16-byte selector that precedes TLS,
    // matched against pairing_tag(root_der). Tags must be distinct. A
    // legacy_no_selector set must be the only one; other combinations are
    // rejected with std::invalid_argument.
    SchannelDesktopListener(std::vector<SchannelDesktopServerOptions> options,
                            std::string_view bind_ipv4, std::uint16_t port);
    SchannelDesktopListener(const SchannelDesktopServerOptions& options,
                            std::string_view bind_ipv4, std::uint16_t port);
    // The unattended host's listener (--host-session): selector sets only,
    // possibly none at all (every selector is then reset, here and after an
    // update to no set), and it alone may bind 0.0.0.0, with a fixed port.
    // Source admission applies as for every listener. Its accept() timeout
    // bounds only the wait for a connection: an accepted one always gets the
    // full selector (5 s) and handshake time.
    struct HostListener {
        explicit HostListener() = default;
    };
    SchannelDesktopListener(HostListener, std::vector<SchannelDesktopServerOptions> options,
                            std::string_view bind_ipv4, std::uint16_t port);
    ~SchannelDesktopListener();
    SchannelDesktopListener(const SchannelDesktopListener&) = delete;
    SchannelDesktopListener& operator=(const SchannelDesktopListener&) = delete;

    // An unknown tag, bad magic, short read or a selector not complete within
    // 5 s resets that socket and keeps accepting; it is never returned or
    // thrown. Handshake and verification failures still throw.
    [[nodiscard]] std::unique_ptr<SchannelDesktopChannel> accept(
        std::chrono::milliseconds timeout, core::CancellationToken stop = {});
    // Replaces the whole credential set atomically for later selections; the
    // listener mode (selector or legacy) cannot change. Handshakes that have
    // already selected a set, and accepted channels, keep that set. On error
    // the previous set stays in place.
    void update_credentials(std::vector<SchannelDesktopServerOptions> options);
    void update_credentials(const SchannelDesktopServerOptions& options);
    [[nodiscard]] std::uint16_t listen_port() const noexcept;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

[[nodiscard]] std::array<std::uint8_t, 20>
parse_schannel_sha1_thumbprint(std::string_view value);
[[nodiscard]] std::array<std::uint8_t, 32>
parse_schannel_sha256_fingerprint(std::string_view value);

class SchannelFallbackClientProvider final
    : public rwn::transport::EncryptedFallbackProvider {
public:
    explicit SchannelFallbackClientProvider(
        SchannelFallbackClientOptions options);
    ~SchannelFallbackClientProvider() override;

    SchannelFallbackClientProvider(
        SchannelFallbackClientProvider&&) noexcept;
    SchannelFallbackClientProvider& operator=(
        SchannelFallbackClientProvider&&) noexcept;
    SchannelFallbackClientProvider(
        const SchannelFallbackClientProvider&) = delete;
    SchannelFallbackClientProvider& operator=(
        const SchannelFallbackClientProvider&) = delete;

    [[nodiscard]] std::unique_ptr<rwn::transport::FallbackReliablePlane>
    connect_tls13(
        const rwn::transport::TransportEndpoint& endpoint,
        const rwn::transport::QuicTransportSettings& settings) override;
    [[nodiscard]] std::unique_ptr<rwn::transport::FallbackDatagramPlane>
    connect_dtls12(
        const rwn::transport::TransportEndpoint& endpoint,
        const rwn::transport::QuicTransportSettings& settings) override;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace rwn::platform::windows

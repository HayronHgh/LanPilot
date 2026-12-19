#pragma once

#include "rwn/transport/encrypted_fallback.hpp"
#include "rwn/transport/tls_byte_channel.hpp"
#include "rwn/core/cancellation.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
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
};

class SchannelDesktopListener final {
public:
    SchannelDesktopListener(const SchannelDesktopServerOptions& options,
                            std::string_view bind_ipv4, std::uint16_t port);
    ~SchannelDesktopListener();
    SchannelDesktopListener(const SchannelDesktopListener&) = delete;
    SchannelDesktopListener& operator=(const SchannelDesktopListener&) = delete;

    [[nodiscard]] std::unique_ptr<transport::TlsByteChannel> accept(
        std::chrono::milliseconds timeout, core::CancellationToken stop = {});
    // Call between accepts on the listener owner thread. Accepted channels
    // retain the credentials with which they completed their handshake.
    void update_credentials(const SchannelDesktopServerOptions&);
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

#pragma once
#include "rwn/platform/windows/schannel_transport.hpp"
#include "rwn/platform/windows/enrollment_journal.hpp"
namespace rwn::platform::windows {
// Schema-2 native profiles only. Fails closed on missing/mismatched native
// enrollment; legacy profiles never call this entry point.
SchannelFallbackClientOptions refresh_native_credentials(const SchannelFallbackClientOptions&,
    const transport::TransportEndpoint&,core::CancellationToken stop = {},
    EnrollmentSlot slot = EnrollmentSlot::mac_client);
// endpoint must be the paired address and port (the label). route, when
// set, is where the status port is reached instead: another admissible
// IPv4 of the same host (DHCP renewal, Tailscale). The signed status and
// every pin are checked exactly as without it.
SchannelFallbackClientOptions refresh_native_credentials(const SchannelFallbackClientOptions&,
    const transport::TransportEndpoint&, core::enrollment::FileEnrollmentJournal&,
    core::enrollment::KeyStore&, core::enrollment::IdentityStore&,
    const core::enrollment::PairProofVerifier&, std::uint16_t status_port, core::CancellationToken stop,
    std::optional<std::array<std::byte,4>> route = std::nullopt);

struct WindowsLanConnection {
    transport::TransportEndpoint endpoint;
    SchannelFallbackClientOptions options;
};
[[nodiscard]] WindowsLanConnection saved_windows_lan_connection();
[[nodiscard]] WindowsLanConnection saved_windows_lan_connection(
    core::enrollment::FileEnrollmentJournal&, core::enrollment::IdentityStore&,
    const core::enrollment::PairProofVerifier&);
}

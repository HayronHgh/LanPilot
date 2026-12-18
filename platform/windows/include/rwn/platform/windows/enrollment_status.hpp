#pragma once
#include "rwn/platform/windows/schannel_transport.hpp"
#include "rwn/platform/windows/enrollment_journal.hpp"
namespace rwn::platform::windows {
// Schema-2 native profiles only. Fails closed on missing/mismatched native
// enrollment; legacy profiles never call this entry point.
SchannelFallbackClientOptions refresh_native_credentials(const SchannelFallbackClientOptions&,
    const transport::TransportEndpoint&,core::CancellationToken stop = {},
    EnrollmentSlot slot = EnrollmentSlot::mac_client);

struct WindowsLanConnection {
    transport::TransportEndpoint endpoint;
    SchannelFallbackClientOptions options;
};
[[nodiscard]] WindowsLanConnection saved_windows_lan_connection();
}

#include "rwn/platform/windows/enrollment_status.hpp"
#include "rwn/platform/windows/enrollment_key.hpp"
#include "rwn/platform/windows/enrollment_identity.hpp"
#include "rwn/platform/windows/enrollment_journal.hpp"
#include "rwn/platform/enrollment_tcp.hpp"
#include "rwn/core/enrollment_status.hpp"
#include "rwn/core/enrollment_credentials.hpp"

namespace rwn::platform::windows {
SchannelFallbackClientOptions refresh_native_credentials(const SchannelFallbackClientOptions& options,const transport::TransportEndpoint& endpoint,core::CancellationToken stop,EnrollmentSlot slot){
    if(stop.stop_requested())throw transport::TlsTransportInterrupted(transport::TlsTransportInterrupted::Reason::cancelled,"credential refresh cancelled");
    auto file=enrollment_journal_when_free(slot,stop);auto keys=enrollment_key_store();auto ids=enrollment_identity_store();auto verifier=enrollment_pairing_verifier();
    return refresh_native_credentials(options,endpoint,*file,*keys,*ids,*verifier,platform::enrollment::pairing_port,stop);
}

SchannelFallbackClientOptions refresh_native_credentials(const SchannelFallbackClientOptions& options,
    const transport::TransportEndpoint& endpoint, core::enrollment::FileEnrollmentJournal& file,
    core::enrollment::KeyStore& keys, core::enrollment::IdentityStore& ids,
    const core::enrollment::PairProofVerifier& verifier, const std::uint16_t status_port,
    core::CancellationToken stop, const std::optional<std::array<std::byte,4>> route) {
    namespace e=core::enrollment;namespace tcp=platform::enrollment;
    auto check_stop=[&]{if(stop.stop_requested())throw transport::TlsTransportInterrupted(transport::TlsTransportInterrupted::Reason::cancelled,"credential refresh cancelled");};
    check_stop();std::atomic_bool cancelled{stop.stop_requested()};
    core::CancellationCallback cancellation(stop,[&]()noexcept{cancelled.store(true);});
    const auto saved=e::DurablePairing::inspect(file,verifier);const auto address=tcp::parse_route_ipv4(endpoint.host);
    if(!saved || saved->transcript.host.desktop_ipv4!=address || saved->transcript.host.desktop_port!=endpoint.port || options.allowed_server_certificate_sha256.size()!=1)
        throw std::runtime_error("saved native connection does not match this endpoint");
    // Only where the status port is reached changes; the record above must
    // still be this pairing at its paired address.
    const auto reach=route.value_or(address);
    if(route && !tcp::admissible_source_ipv4(*route))throw std::runtime_error("status route is not an admissible address");
    const auto now=std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
    const auto snapshot=e::EnrollmentStatus::connection_credentials(file,keys,ids,verifier,options.exclusive_root_der,
        std::as_bytes(std::span{options.allowed_server_certificate_sha256.front()}),std::as_bytes(std::span{options.client_certificate_sha1}),now,[&]{
            // Getting the bytes is the network's part: a host that is off, or
            // whose service is starting, is no verdict on the pairing, and a
            // lost session is tried again after it. What the bytes say is
            // checked by the caller, whose errors stay final.
            check_stop();
            try{
                auto channel=tcp::connect(reach,status_port,std::chrono::seconds{1},cancelled);
                return e::exchange_status(*channel,e::status_request(*saved),cancelled);
            }catch(const e::StatusRefused& error){
                // It is there: the pairing was removed, or it cannot serve
                // it. The same as when it closes the secure channel.
                check_stop();
                throw transport::TlsTransportInterrupted(transport::TlsTransportInterrupted::Reason::not_secured,error.what());
            }catch(const std::exception&){
                check_stop();
                throw transport::TlsTransportInterrupted(transport::TlsTransportInterrupted::Reason::unavailable,
                    "the paired computer did not answer on its status port");
            }
        });
    check_stop();
    const auto local=e::CredentialInstaller::install(file,keys,ids,verifier,now);if(local.native_reference.size()!=20)throw std::runtime_error("renewed native client reference unavailable");
    check_stop();
    auto active=options;active.exclusive_root_der=snapshot.bundle.root;active.exclusive_crl_der=snapshot.bundle.crl;
    for(std::size_t i=0;i<20;++i)active.client_certificate_sha1[i]=std::to_integer<std::uint8_t>(local.native_reference[i]);
    const auto peer=core::sha256(snapshot.bundle.server);for(std::size_t i=0;i<32;++i)active.allowed_server_certificate_sha256.front()[i]=std::to_integer<std::uint8_t>(peer[i]);return active;
}

WindowsLanConnection saved_windows_lan_connection() {
    auto file = enrollment_journal(EnrollmentSlot::windows_client);
    auto ids = enrollment_identity_store();
    auto verifier = enrollment_pairing_verifier();
    return saved_windows_lan_connection(*file, *ids, *verifier);
}

WindowsLanConnection saved_windows_lan_connection(
    core::enrollment::FileEnrollmentJournal& file, core::enrollment::IdentityStore& ids,
    const core::enrollment::PairProofVerifier& verifier) {
    namespace e = core::enrollment;
    const auto saved = e::DurablePairing::inspect(file, verifier);
    if (!saved || saved->staged.role != e::PairRole::client ||
        saved->receipts[4].empty() || !saved->receipts[5].empty())
        throw std::runtime_error("Pair with a Windows computer first");
    const auto& address = saved->transcript.host.desktop_ipv4;
    std::string ip;
    for (const auto octet : address) {
        if (!ip.empty()) ip += '.';
        ip += std::to_string(std::to_integer<unsigned>(octet));
    }
    const auto& evidence = saved->staged.bundle;
    const auto local = ids.describe(saved->staged.keys.back().reference, evidence.client, address);
    WindowsLanConnection result;
    result.endpoint = {ip, saved->transcript.host.desktop_port, transport::NetworkPath::lan};
    if (local.size() != result.options.client_certificate_sha1.size())
        throw std::runtime_error("Saved Windows client identity is unavailable");
    for (std::size_t i = 0; i < local.size(); ++i)
        result.options.client_certificate_sha1[i] = std::to_integer<std::uint8_t>(local[i]);
    const auto hash = core::sha256(evidence.server);
    transport::CertificateSha256 pin{};
    for (std::size_t i = 0; i < hash.size(); ++i)
        pin[i] = std::to_integer<std::uint8_t>(hash[i]);
    result.options.allowed_server_certificate_sha256 = {pin};
    result.options.exclusive_root_der = evidence.root;
    result.options.exclusive_crl_der = evidence.crl;
    return result;
}
}

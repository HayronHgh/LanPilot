#include "rwn/platform/windows/schannel_fallback.hpp"

#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#ifndef SCHANNEL_USE_BLACKLISTS
#define SCHANNEL_USE_BLACKLISTS
#endif

#include <windows.h>
#include <winternl.h>
#include <security.h>
#include <schannel.h>

#include <cstdint>

namespace rwn::platform::windows {
namespace {

[[nodiscard]] SECURITY_STATUS acquire_credentials(
    const DWORD protocol, CredHandle& handle) noexcept {
    TLS_PARAMETERS parameters{};
    if (protocol != 0) {
        parameters.grbitDisabledProtocols =
            SP_PROT_X_CLIENTS & ~protocol;
    }

    SCH_CREDENTIALS credentials{};
    credentials.dwVersion = SCH_CREDENTIALS_VERSION;
    credentials.dwFlags =
        SCH_CRED_MANUAL_CRED_VALIDATION |
        SCH_CRED_NO_DEFAULT_CREDS |
        SCH_USE_STRONG_CRYPTO;
    if (protocol == SP_PROT_DTLS1_2_CLIENT) {
        credentials.dwFlags |= SCH_USE_DTLS_ONLY;
    }
    if (protocol != 0) {
        credentials.cTlsParameters = 1;
        credentials.pTlsParameters = &parameters;
    }
    TimeStamp expiry{};
    return AcquireCredentialsHandleW(
        nullptr, const_cast<wchar_t*>(SCHANNEL_NAME_W),
        SECPKG_CRED_OUTBOUND, nullptr, &credentials,
        nullptr, nullptr, &handle, &expiry);
}

[[nodiscard]] std::int32_t acquire_protocol_credentials(
    const DWORD protocol) noexcept {
    CredHandle handle{};
    const auto status = acquire_credentials(protocol, handle);
    if (status == SEC_E_OK) {
        static_cast<void>(FreeCredentialsHandle(&handle));
    }
    return static_cast<std::int32_t>(status);
}

// Reads on in a message and never past its end: what is not there reads as
// zero or nothing.
class Reader {
public:
    explicit Reader(const std::span<const std::byte> message) noexcept : rest_(message) {}
    [[nodiscard]] bool empty() const noexcept { return rest_.empty(); }
    std::size_t number(const std::size_t bytes) noexcept {
        std::size_t value{};
        for (const auto part : take(bytes)) value = (value << 8U) | std::to_integer<std::size_t>(part);
        return value;
    }
    std::span<const std::byte> take(const std::size_t bytes) noexcept {
        if (rest_.size() < bytes) {
            rest_ = {};
            return {};
        }
        const auto taken = rest_.first(bytes);
        rest_ = rest_.subspan(bytes);
        return taken;
    }

private:
    std::span<const std::byte> rest_;
};

}  // namespace

SchannelFallbackSupport probe_schannel_fallback_support() noexcept {
    SchannelFallbackSupport result{};
    result.default_status = acquire_protocol_credentials(0);
    result.tls13_status =
        acquire_protocol_credentials(SP_PROT_TLS1_3_CLIENT);
    result.dtls12_status =
        acquire_protocol_credentials(SP_PROT_DTLS1_2_CLIENT);
    result.default_client_credentials = result.default_status == SEC_E_OK;
    result.tls13_client_credentials = result.tls13_status == SEC_E_OK;
    result.dtls12_client_credentials = result.dtls12_status == SEC_E_OK;
    return result;
}

std::vector<std::byte> tls_client_hello(const std::uint32_t protocol) noexcept {
    CredHandle credentials{};
    if (acquire_credentials(protocol, credentials) != SEC_E_OK) return {};
    wchar_t target[] = L"lanpilot";
    SecBuffer token{0, SECBUFFER_TOKEN, nullptr};
    SecBufferDesc output{SECBUFFER_VERSION, 1, &token};
    CtxtHandle context{};
    ULONG attributes{};
    TimeStamp expiry{};
    const auto status = InitializeSecurityContextW(
        &credentials, nullptr, target,
        ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY |
            ISC_REQ_INTEGRITY | ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |
            ISC_REQ_MANUAL_CRED_VALIDATION,
        0, 0, nullptr, 0, &context, &output, &attributes, &expiry);
    std::vector<std::byte> hello;
    if (status == SEC_I_CONTINUE_NEEDED && token.pvBuffer != nullptr) {
        const auto* const first = static_cast<const std::byte*>(token.pvBuffer);
        try {
            hello.assign(first, first + token.cbBuffer);
        } catch (...) {
            // No memory: as if Windows had made none.
        }
    }
    if (token.pvBuffer != nullptr) static_cast<void>(FreeContextBuffer(token.pvBuffer));
    if (status == SEC_I_CONTINUE_NEEDED || status == SEC_E_OK) static_cast<void>(DeleteSecurityContext(&context));
    static_cast<void>(FreeCredentialsHandle(&credentials));
    return hello;
}

bool offers_tls13(const std::span<const std::byte> client_hello) noexcept {
    Reader record(client_hello);
    if (record.number(1) != 22) return false;  // a handshake record
    record.take(2);                             // its version
    Reader message(record.take(record.number(2)));
    if (message.number(1) != 1) return false;  // a ClientHello
    Reader body(message.take(message.number(3)));
    body.take(2 + 32);           // version, random
    body.take(body.number(1));   // session id
    body.take(body.number(2));   // cipher suites
    body.take(body.number(1));   // compression methods
    Reader extensions(body.take(body.number(2)));
    while (!extensions.empty()) {
        const auto type = extensions.number(2);
        Reader extension(extensions.take(extensions.number(2)));
        if (type != 43) continue;  // supported_versions
        Reader versions(extension.take(extension.number(1)));
        while (!versions.empty())
            if (versions.number(2) == 0x0304) return true;
    }
    return false;
}

bool tls13_available() noexcept { return offers_tls13(tls_client_hello(SP_PROT_TLS1_3_CLIENT)); }

}  // namespace rwn::platform::windows

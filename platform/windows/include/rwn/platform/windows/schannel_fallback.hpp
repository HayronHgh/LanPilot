#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace rwn::platform::windows {

struct SchannelFallbackSupport {
    bool default_client_credentials{};
    bool tls13_client_credentials{};
    bool dtls12_client_credentials{};
    std::int32_t default_status{};
    std::int32_t tls13_status{};
    std::int32_t dtls12_status{};

    [[nodiscard]] bool ready() const noexcept {
        return default_client_credentials && tls13_client_credentials &&
               dtls12_client_credentials;
    }
};

[[nodiscard]] SchannelFallbackSupport
probe_schannel_fallback_support() noexcept;

// Whether this Windows can make the app's connections, which are TLS 1.3
// only: Windows 11 and Windows Server 2022 can, Windows 10 cannot. Windows is
// asked for the first message of such a connection; nothing is sent.
[[nodiscard]] bool tls13_available() noexcept;

// Its two halves, for the tests: the first message of a connection limited to
// one protocol (SP_PROT_..._CLIENT; empty when Windows makes none), and
// whether such a message offers TLS 1.3.
[[nodiscard]] std::vector<std::byte> tls_client_hello(std::uint32_t protocol) noexcept;
[[nodiscard]] bool offers_tls13(std::span<const std::byte> client_hello) noexcept;

}  // namespace rwn::platform::windows

#include "rwn/platform/windows/schannel_transport.hpp"
#include "rwn/platform/windows/enrollment_key.hpp"
#include "rwn/platform/enrollment_tcp.hpp"
#include "rwn/core/content_hash.hpp"
#include "rwn/transport/tls_stream_io.hpp"
#include "../viewer/tls_preview.hpp"
#include "../desktop-agent/windows_lan_host.hpp"

#include <wincrypt.h>
#include <ncrypt.h>

#include <array>
#include <bit>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <future>
#include <stdexcept>
#include <string>
#include <string_view>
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

// Loopback-only paired identities for --label-mismatch: an application root,
// a server leaf whose only name is IP 127.0.0.1, and a client leaf. Fresh
// nonexportable CurrentUser CNG keys back the leaves. Every key and
// certificate added here is removed again before the probe exits.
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
        const e::Validity issuer{now - minutes{5}, now + days{30}};
        const e::Validity leaf{issuer.before, now + days{7}};
        const e::Validity status{issuer.before, now + hours{23}};
        const e::AlternativeName loopback{
            {std::byte{127}, std::byte{0}, std::byte{0}, std::byte{1}}, {}};
        root = e::root_certificate(*authority_.signer, serial(), issuer);
        const auto server = e::leaf_certificate(*authority_.signer, serial(),
            server_.signer->public_key(), e::Role::server, leaf, issuer,
            std::span{&loopback, 1});
        const auto client = e::leaf_certificate(*authority_.signer, serial(),
            client_.signer->public_key(), e::Role::client, leaf, issuer);
        crl = e::revocation_list(*authority_.signer, 1, status, issuer, {});
        // An unrelated authority for the exclusive-root negative case.
        other_root = e::root_certificate(*client_.signer, serial(), issuer);
        other_crl = e::revocation_list(*client_.signer, 1, status, issuer, {});
        server_sha256 = std::bit_cast<std::array<std::uint8_t, 32>>(
            rwn::core::sha256(server));
        client_sha256 = std::bit_cast<std::array<std::uint8_t, 32>>(
            rwn::core::sha256(client));
        installed_.reserve(2);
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

    std::array<std::uint8_t, 20> install(
        const std::vector<std::byte>& der, const Key& key) {
        if (store_ == nullptr) {
            store_ = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                CERT_SYSTEM_STORE_CURRENT_USER, L"MY");
            if (store_ == nullptr)
                throw std::runtime_error("label probe certificate store unavailable");
        }
        PCCERT_CONTEXT added{};
        if (!CertAddEncodedCertificateToStore(store_, X509_ASN_ENCODING,
                reinterpret_cast<const BYTE*>(der.data()),
                static_cast<DWORD>(der.size()), CERT_STORE_ADD_NEW, &added))
            throw std::runtime_error("label probe certificate install failed");
        installed_.push_back(added);
        const auto name = rwn::core::enrollment::key_reference_name(key.reference);
        std::wstring container(name.begin(), name.end());
        CRYPT_KEY_PROV_INFO info{};
        info.pwszContainerName = container.data();
        info.pwszProvName = const_cast<LPWSTR>(MS_KEY_STORAGE_PROVIDER);
        std::array<std::uint8_t, 20> thumbprint{};
        DWORD size = static_cast<DWORD>(thumbprint.size());
        if (!CertSetCertificateContextProperty(
                added, CERT_KEY_PROV_INFO_PROP_ID, 0, &info) ||
            !CertGetCertificateContextProperty(
                added, CERT_HASH_PROP_ID, thumbprint.data(), &size) ||
            size != thumbprint.size())
            throw std::runtime_error("label probe certificate binding failed");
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
        SchannelDesktopListener listener({pairing.server_sha1,
            pairing.client_sha256, pairing.root, pairing.crl}, "127.0.0.1", 0);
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
        const auto refused = [&](const SchannelFallbackClientOptions& credentials,
                                 const transport::TransportEndpoint& endpoint) {
            auto server = std::async(std::launch::async, [&] {
                try { static_cast<void>(listener.accept(10s)); }
                catch (const std::exception&) {
                    // The controller's verdict below is the authoritative result.
                }
            });
            std::string reason;
            try { static_cast<void>(connect_dedicated_tls_channel(credentials, endpoint)); }
            catch (const std::exception& error) { reason = error.what(); }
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
        if (refused(wrong_pin, by_name) != "Schannel peer certificate is not paired")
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

}  // namespace

int main(const int argc, const char* const argv[]) {
    if (argc == 2 && std::string_view(argv[1]) == "--label-mismatch")
        return label_address_probe();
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
            SchannelDesktopListener listener({
                parse_schannel_sha1_thumbprint(argv[3]),
                parse_schannel_sha256_fingerprint(argv[4]),
                viewer::TlsPreviewConnection::read_der(argv[5]),
                viewer::TlsPreviewConnection::read_der(argv[6]),
            }, "127.0.0.1", port(argv[2]));
            std::cerr << "LanPilot Windows host is listening on loopback\n";
            for (unsigned session = 0; session < 2; ++session) {
                static_cast<void>(preview::serve_windows_lan_session(
                    listener, pointer_preview && session == 0, {}, 15s, audio_first_session && session == 0));
                std::cerr << "desktop_session_closed=" << (session + 1) << '\n';
            }
            core::CancellationSource stop;
            std::jthread cancel([&] {
                std::this_thread::sleep_for(100ms);
                stop.request_stop();
            });
            bool stopped = false;
            try { static_cast<void>(preview::serve_windows_lan_session(listener, false, stop.token(), 10s)); }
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
            SchannelDesktopListener listener({
                parse_schannel_sha1_thumbprint(argv[2]),
                parse_schannel_sha256_fingerprint(argv[3]), root, crl},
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
                    parse_schannel_sha1_thumbprint(argv[8]),
                    parse_schannel_sha256_fingerprint(argv[9]), root, crl,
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

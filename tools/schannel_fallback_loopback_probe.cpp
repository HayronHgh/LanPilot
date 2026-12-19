#include "rwn/platform/windows/schannel_transport.hpp"
#include "rwn/transport/tls_stream_io.hpp"
#include "../viewer/tls_preview.hpp"
#include "../desktop-agent/windows_lan_host.hpp"

#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <future>
#include <stdexcept>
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

}  // namespace

int main(const int argc, const char* const argv[]) {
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

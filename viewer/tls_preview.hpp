#pragma once
#include "rwn/platform/windows/debug_log.hpp"
#include "rwn/platform/windows/schannel_transport.hpp"
#include "rwn/transport/channel_session.hpp"
#include "rwn/transport/tls_stream_io.hpp"
#include "rwn/desktop/text_clipboard.hpp"
#include "host_directory.hpp"
#include <algorithm>
#include <exception>
#include <filesystem>
#include <fstream>
#include <memory>
#include <iostream>
#include <string>
#include <thread>
#include <utility>
#include <vector>
#include "rwn/audio/pcm_stream.hpp"
#include "rwn/platform/windows/audio_runtime.hpp"

namespace rwn::viewer {
// One window over its connections. When it tries again by itself after its
// connection was lost, a host that reads it is told so
// (transport::encode_channel_return).
struct ReturningWindow {
    // This connection is the window's own idea, nobody asked for it.
    bool by_itself{};
    // The host's last offer said that it reads the mark. False once it closed
    // the channel on it: an earlier LanPilot was installed there since, which
    // refuses it, and the next attempt goes without. A network that breaks
    // there says nothing about the host.
    bool host_reads_it{};
};

class TlsPreviewConnection {
    std::array<std::unique_ptr<transport::TlsByteChannel>,3> channels_;
    std::array<std::unique_ptr<transport::TlsStreamIo>,3> io_;
    // Between the socket's thread and the speaker's.
    audio::PcmPlayoutQueue audio_queue_;
    std::jthread audio_player_;
    std::jthread audio_worker_;
    bool clipboard_allowed_{};
    bool clipboard_parts_{};
    std::optional<desktop::VisualCapabilityOffer> visual_offer_;
public:
    static std::string ascii(std::wstring_view value) {
        std::string result;
        for (auto ch : value) {
            if (ch < 33 || ch > 126) throw std::invalid_argument("TLS host/identity must be ASCII");
            result.push_back(static_cast<char>(ch));
        }
        return result;
    }
    static std::vector<std::byte> read_der(const std::filesystem::path& path) {
        if (!path.is_absolute() || !std::filesystem::is_regular_file(path))
            throw std::invalid_argument("TLS trust file must be absolute and regular");
        const auto size = std::filesystem::file_size(path);
        if (!size || size > 65536) throw std::invalid_argument("TLS trust file outside bounds");
        std::vector<std::byte> bytes(static_cast<std::size_t>(size));
        std::ifstream file(path,std::ios::binary);
        if (!file.read(reinterpret_cast<char*>(bytes.data()),static_cast<std::streamsize>(size)) ||
            file.peek() != std::char_traits<char>::eof()) throw std::runtime_error("TLS trust file read failed");
        return bytes;
    }
    TlsPreviewConnection(const platform::windows::SchannelFallbackClientOptions& options,
                         const transport::TransportEndpoint& endpoint, bool request_input = false,
                         bool* verified = nullptr, bool accept_visual_offer = false,
                         ReturningWindow* window = nullptr) {
        using namespace std::chrono_literals;
        auto check_stop=[&]{if(options.establishment_stop.stop_requested())throw transport::TlsTransportInterrupted(transport::TlsTransportInterrupted::Reason::cancelled,"TLS admission cancelled");};
        check_stop();channels_[0]=platform::windows::connect_dedicated_tls_channel(options,endpoint);
        // The handshake with the pins succeeded: this is the paired host.
        if(verified)*verified=true;
        core::CancellationCallback first(options.establishment_stop,[channel=channels_[0].get()]()noexcept{channel->cancel();});
        // A Windows host that has the first channel waits for the second:
        // what ends the attempt from here to its hello is told apart.
        const auto before_its_hello=[&](auto&& step){
            using Interrupted=transport::TlsTransportInterrupted;
            try{return step();}
            catch(const Interrupted& error){
                const bool windows_host=options.pairing_tag || accept_visual_offer;
                if(!windows_host || error.reason()==Interrupted::Reason::cancelled)throw;
                throw Interrupted(Interrupted::Reason::unanswered,error.what());
            }
        };
        check_stop();channels_[1]=before_its_hello([&]{return platform::windows::connect_dedicated_tls_channel(options,endpoint);});
        core::CancellationCallback second(options.establishment_stop,[channel=channels_[1].get()]()noexcept{channel->cancel();});
        for(std::size_t i=0;i<2;++i)io_[i]=std::make_unique<transport::TlsStreamIo>(*channels_[i]);
        std::array<std::byte,transport::channel_hello_bytes> wire{};
        before_its_hello([&]{io_[0]->read_exact(wire,10s);});
        const auto issued = transport::decode_channel_hello(wire);
        if (issued.channel != transport::TcpChannel::visual)
            throw std::runtime_error("unexpected TLS issue role");
        transport::TcpChannelSession session(issued.session_id,issued.generation,
            channels_[0]->peer().certificate_sha256,{true,true},
            transport::TcpChannelSession::Clock::now()+30s);
        for (std::size_t i=0;i<2;++i) {
            const auto role = i == 0 ? transport::TcpChannel::visual : transport::TcpChannel::control;
            const auto hello = transport::encode_channel_hello({role,issued.session_id,issued.generation});
            const bool marked = role == transport::TcpChannel::control && window && window->by_itself &&
                                window->host_reads_it;
            try {
                if (marked) {
                    const auto mark = transport::encode_channel_return();
                    std::array<std::byte,transport::channel_hello_bytes+transport::channel_return_bytes> both{};
                    std::ranges::copy(mark,std::ranges::copy(hello,both.begin()).out);
                    io_[i]->write_all(both,10s);
                } else io_[i]->write_all(hello,10s);
                io_[i]->read_exact(wire,10s);
            } catch (const transport::TlsTransportInterrupted& error) {
                if (marked && error.reason() == transport::TlsTransportInterrupted::Reason::closed)
                    window->host_reads_it = false;
                throw;
            }
            if (wire != hello || !session.attach(transport::decode_channel_hello(wire),
                    channels_[i]->peer(),i+1,transport::TcpChannelSession::Clock::now()))
                throw std::runtime_error("TLS desktop admission rejected");
        }
        std::array<std::byte,transport::channel_admission_bytes> admission{};
        // A Windows host chosen by selector sends the admission after its
        // policy decision, which can wait up to 30 s on a consent prompt:
        // wait up to 45 s for it to start. Other hosts keep the 10 s read.
        if (options.pairing_tag) {
            const auto until = std::chrono::steady_clock::now() + 45s;
            while (!io_[1]->wait_message_start(1s)) {
                if (std::chrono::steady_clock::now() >= until)
                    throw transport::TlsTransportInterrupted(transport::TlsTransportInterrupted::Reason::timeout,
                                                             "TLS desktop admission timed out");
            }
        }
        io_[1]->read_exact(admission,10s);
        const auto admitted = transport::decode_channel_admission(admission);
        transport::validate_channel_admission(admitted, issued, request_input);
        // A Windows host that can stream H.264 offers it in the admission's
        // TLS record, right after it. A host that does not leaves nothing.
        // The 16 bytes are taken whatever they hold; an offer this Viewer
        // cannot read (a later version) is no offer, so the stream stays on
        // exact pixels instead of failing. An older Viewer never reads them:
        // they stay buffered on this channel unread, which is harmless only
        // while nothing else is read from it before the visual stream (see
        // the host's offer write).
        if (accept_visual_offer && io_[1]->buffered_bytes() >= desktop::visual_capability_offer_bytes) {
            std::array<std::byte, desktop::visual_capability_offer_bytes> offer{};
            io_[1]->read_exact(offer, 1s);
            visual_offer_ = desktop::read_visual_capability_offer(offer);
            if (!visual_offer_) std::cerr << "LanPilot: unreadable visual offer ignored; exact pixels\n";
        }
        // A refusal comes without an offer and says nothing about it.
        if (window && visual_offer_)
            window->host_reads_it = (visual_offer_->capabilities & desktop::visual_capability_return) != 0;
        // A Mac host grants it in the admission, a Windows host offers it.
        clipboard_parts_ = visual_offer_ && (visual_offer_->capabilities & desktop::visual_capability_clipboard) != 0;
        clipboard_allowed_ = request_input && (admitted.grants.text_clipboard || clipboard_parts_);
        if (admitted.grants.system_audio) {
            try {
                check_stop();
                auto audio_options = options;
                audio_options.connect_timeout = 2s;
                channels_[2] = platform::windows::connect_dedicated_tls_channel(audio_options, endpoint);
                core::CancellationCallback interrupt_audio(options.establishment_stop,
                    [&] { channels_[2]->cancel(); });
                if (channels_[2]->peer().certificate_sha256 != channels_[0]->peer().certificate_sha256)
                    throw std::runtime_error("TLS audio peer mismatch");
                io_[2] = std::make_unique<transport::TlsStreamIo>(*channels_[2]);
                const auto hello = transport::encode_channel_hello(
                    {transport::TcpChannel::audio, issued.session_id, issued.generation});
                io_[2]->write_all(hello, 2s);
                io_[2]->read_exact(wire, 2s);
                if (wire != hello) throw std::runtime_error("TLS audio admission rejected");
            } catch (const std::exception& error) {
                io_[2].reset();
                channels_[2].reset();
                std::cerr << "LanPilot audio unavailable: " << error.what() << '\n';
            }
        }
        check_stop();
        if (io_[2]) {
            audio_player_ = std::jthread([this](std::stop_token stop) {
                const auto played = audio::play_desktop_pcm(
                    audio_queue_, [] { return std::make_unique<platform::windows::WindowsAudioPlayback>(); },
                    [&] { return stop.stop_requested(); },
                    [](const std::string_view reason) { std::cerr << "LanPilot audio paused: " << reason << '\n'; });
                std::cerr << "LanPilot audio frames_played=" << played
                          << " frames_skipped=" << audio_queue_.dropped() << '\n';
            });
            audio_worker_ = std::jthread([this](std::stop_token stop) {
                try {
                    std::array<std::byte, audio::desktop_pcm_bytes> pcm{};
                    while (!stop.stop_requested()) {
                        if (!io_[2]->wait_message_start(100ms)) continue;
                        io_[2]->read_exact(pcm, audio::desktop_pcm_io_timeout);
                        audio_queue_.push(audio::decode_desktop_pcm(pcm));
                    }
                } catch (const transport::TlsTransportInterrupted& error) {
                    if (!stop.stop_requested() &&
                        error.reason() != transport::TlsTransportInterrupted::Reason::cancelled &&
                        error.reason() != transport::TlsTransportInterrupted::Reason::closed)
                        std::cerr << "LanPilot audio stopped: " << error.what() << '\n';
                } catch (const std::exception& error) {
                    if (!stop.stop_requested()) std::cerr << "LanPilot audio stopped: " << error.what() << '\n';
                }
                channels_[2]->cancel();
                audio_player_.request_stop();
                audio_queue_.close();
            });
        }
    }
    bool clipboard_allowed()const noexcept{return clipboard_allowed_;}
    // Whether the host takes long texts in parts.
    bool clipboard_parts()const noexcept{return clipboard_parts_;}
    // The host's visual offer, when it made one (only read when asked for).
    std::optional<desktop::VisualCapabilityOffer> visual_offer()const noexcept{return visual_offer_;}
    std::optional<desktop::TextClipboardMessage> read_clipboard(){
        if(!clipboard_allowed_)throw std::logic_error("clipboard is not granted");
        if(!io_[1]->wait_message_start(std::chrono::milliseconds(500)))return {};
        std::array<std::byte,desktop::text_clipboard_header_size> header{};
        io_[1]->read_exact(header,transport::connection_stall_limit);
        const auto size=desktop::text_clipboard_payload_size(header);
        std::vector<std::byte> wire(header.begin(),header.end());
        wire.resize(header.size()+size);
        if(size)io_[1]->read_exact(std::span{wire}.subspan(header.size()),transport::connection_stall_limit);
        return desktop::decode_text_clipboard(wire);
    }
    // Whether a visual message start is already here, waiting at most 1 ms.
    bool visual_pending() {
        try { return io_[0]->wait_message_start(std::chrono::milliseconds(1)); }
        catch (...) { cancel(); throw; }
    }
    bool read(std::span<std::byte> bytes, bool message_start = false) {
        try {
            if (message_start) {
                while (!io_[0]->wait_message_start(std::chrono::milliseconds(500))) {}
            }
            io_[0]->read_exact(bytes,std::chrono::seconds(30)); return true;
        }
        catch (...) { cancel(); throw; }
    }
    void write(std::span<const std::byte> bytes) {
        try { io_[1]->write_all(bytes,transport::connection_stall_limit); }
        catch (...) { cancel(); throw; }
    }
    void cancel() noexcept { for (auto& channel : channels_) if (channel) channel->cancel(); }
    // The network under the picture (received) and under the control
    // channel, the only one this side sends on. Any thread.
    std::optional<transport::ConnectionHealth> picture_health() const noexcept { return channels_[0]->health(); }
    std::optional<transport::ConnectionHealth> control_health() const noexcept { return channels_[1]->health(); }
    bool sound() const noexcept { return channels_[2] != nullptr; }
    ~TlsPreviewConnection() { audio_worker_.request_stop(); cancel(); }
};

// Connect by device to a paired Windows host. Each candidate address is
// only a route: every attempt keeps that pairing's pinned server
// certificate, exclusive root and client identity, verifies the server by
// the paired label (expected_server_name) and, when set, sends the pairing
// selector. At most 8 attempts (maximum_connect_candidates), each with a
// 3 s connect timeout.
inline constexpr std::chrono::milliseconds route_connect_timeout{3000};

struct RoutedConnection {
    std::unique_ptr<TlsPreviewConnection> connection;
    std::string address;  // the candidate that connected
};

// `pinned` holds the pairing's pins and label; `paired` its paired address
// and desktop port. `refresh(options, route)` renews the credentials over
// `route` (the status port of that address) and returns them. A failure
// before the TLS handshake with the pins succeeds (refresh, connect, wrong
// host) moves on to the next candidate; once the host is verified, its
// answer (refused, view-only, ended) is final (connect_first_route, also
// for `more`).
template <typename More, typename Refresh>
RoutedConnection connect_paired_windows_host(const platform::windows::SchannelFallbackClientOptions& pinned,
                                             const transport::TransportEndpoint& paired,
                                             std::vector<std::string> candidates, More&& more, const bool request_input,
                                             Refresh&& refresh, ReturningWindow* const window = nullptr) {
    if (pinned.expected_server_name.empty() || pinned.allowed_server_certificate_sha256.size() != 1 ||
        pinned.exclusive_root_der.empty())
        throw std::invalid_argument("a paired Windows host needs its label and pins");
    return connect_first_route(
        std::move(candidates), std::forward<More>(more), [&] { return pinned.establishment_stop.stop_requested(); },
        [&](const std::string& address, bool& verified) -> RoutedConnection {
            if (pinned.establishment_stop.stop_requested())
                throw transport::TlsTransportInterrupted(transport::TlsTransportInterrupted::Reason::cancelled,
                                                         "TLS admission cancelled");
            const transport::TransportEndpoint route{address, paired.port, paired.path};
            // Each address with what it took and, when it failed, at which
            // step: the only trace of a connect that never got a picture.
            const auto began = std::chrono::steady_clock::now();
            const auto took = [&] {
                return std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(
                                          std::chrono::steady_clock::now() - began).count()) + " ms";
            };
            const char* step = "checking the pairing's status";
            try {
                auto active = refresh(pinned, route);
                platform::windows::debug_log("connect " + address + ": status checked after " + took());
                step = "opening the secure channels";
                // A renewal may move the server pin to the renewed certificate
                // (signed status, same root); nothing else of the pairing moves.
                if (active.exclusive_root_der != pinned.exclusive_root_der ||
                    active.allowed_server_certificate_sha256.size() != 1)
                    throw std::runtime_error("paired Windows host credentials changed");
                active.expected_server_name = pinned.expected_server_name;
                active.pairing_tag = pinned.pairing_tag;
                active.establishment_stop = pinned.establishment_stop;
                active.connect_timeout = std::min(pinned.connect_timeout, route_connect_timeout);
                // Every paired Windows host may offer H.264.
                RoutedConnection connected{
                    std::make_unique<TlsPreviewConnection>(active, route, request_input, &verified, true, window),
                    address};
                platform::windows::debug_log("connect " + address + ": admitted after " + took());
                return connected;
            } catch (const std::exception& error) {
                platform::windows::debug_log("connect " + address + " failed after " + took() + " while " +
                                             (verified ? "waiting for the host's answer" : step) + ": " + error.what());
                throw;
            }
        });
}
}

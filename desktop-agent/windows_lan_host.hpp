#pragma once

#include "rwn/core/content_hash.hpp"
#include "rwn/core/enrollment_credentials.hpp"
#include "rwn/core/enrollment_status.hpp"
#include "rwn/platform/enrollment_tcp.hpp"
#include "rwn/platform/windows/audio_runtime.hpp"
#include "rwn/platform/windows/desktop_runtime.hpp"
#include "rwn/platform/windows/enrollment_identity.hpp"
#include "rwn/platform/windows/enrollment_journal.hpp"
#include "rwn/platform/windows/enrollment_key.hpp"
#include "rwn/platform/windows/schannel_transport.hpp"
#include "rwn/transport/channel_session.hpp"
#include "rwn/transport/tls_stream_io.hpp"

#include <bcrypt.h>
#include <algorithm>
#include <condition_variable>
#include <cstring>
#include <fstream>
#include <iostream>
#include <mutex>
#include <thread>
#include <utility>

namespace rwn::preview {

struct WindowsDirtyRegion {
    std::uint32_t left, top, right, bottom;
    [[nodiscard]] bool empty() const { return left == right || top == bottom; }
};

inline WindowsDirtyRegion windows_dirty_region(const desktop::RawFrame& base,
                                                const desktop::RawFrame& source) {
    WindowsDirtyRegion region{source.width, source.height, source.width, source.height};
    bool changed = false;
    for (std::uint32_t y = 0; y < source.height; ++y) {
        const auto offset = static_cast<std::size_t>(y) * source.row_stride;
        const auto* previous = base.bgra.data() + offset;
        const auto* current = source.bgra.data() + offset;
        if (std::memcmp(previous, current, source.row_stride) == 0) continue;
        if (!changed) {
            region = {source.width, y, 0, y + 1};
            changed = true;
        }
        region.bottom = y + 1;
        std::uint32_t left = 0;
        while (std::memcmp(previous + 4U * left, current + 4U * left, 4) == 0) ++left;
        std::uint32_t right = source.width;
        while (std::memcmp(previous + 4U * (right - 1), current + 4U * (right - 1), 4) == 0) --right;
        region.left = std::min(region.left, left);
        region.right = std::max(region.right, right);
    }
    return region;
}

inline std::vector<std::byte> read_windows_host_der(const std::filesystem::path& path) {
    if (!path.is_absolute() || !std::filesystem::is_regular_file(path))
        throw std::invalid_argument("Windows host trust resource must be an absolute regular file");
    const auto size = std::filesystem::file_size(path);
    if (size == 0 || size > 65536)
        throw std::invalid_argument("Windows host trust resource exceeds bounds");
    std::vector<std::byte> bytes(static_cast<std::size_t>(size));
    std::ifstream file(path, std::ios::binary);
    if (!file.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(size)) ||
        file.peek() != std::char_traits<char>::eof())
        throw std::runtime_error("Windows host trust resource read failed");
    return bytes;
}

inline int serve_windows_lan_session(platform::windows::SchannelDesktopListener& listener,
                                    const bool interactive, core::CancellationToken host_stop,
                                    const std::chrono::milliseconds accept_timeout,
                                    const bool allow_audio = false) {
    using namespace std::chrono_literals;
    using namespace desktop;
    using Clock = std::chrono::steady_clock;
    auto visual = listener.accept(accept_timeout, host_stop);
    core::CancellationCallback stop_visual(host_stop, [&]() noexcept { visual->cancel(); });
    auto control = listener.accept(10s, host_stop);
    core::CancellationCallback stop_control(host_stop, [&]() noexcept { control->cancel(); });
    transport::TlsStreamIo visual_io(*visual);
    transport::TlsStreamIo control_io(*control);
    transport::ChannelSessionId id{};
    if (BCryptGenRandom(nullptr, id.data(), static_cast<ULONG>(id.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        throw std::runtime_error("desktop session random generation failed");
    constexpr std::uint64_t generation = 1;
    const auto expires = Clock::now() + 30min;
    const transport::ChannelGrants grants{
        .visual = true, .control = true, .desktop_input = interactive, .system_audio = allow_audio,
    };
    transport::TcpChannelSession admission(id, generation, visual->peer().certificate_sha256,
                                           grants, expires);
    visual_io.write_all(transport::encode_channel_hello(
        {transport::TcpChannel::visual, id, generation}), 5s);
    const auto admit = [&](transport::TlsStreamIo& io, transport::TlsByteChannel& channel,
                           const transport::TcpChannel role, const std::uint64_t socket_id,
                           const std::chrono::milliseconds timeout) {
        std::array<std::byte, transport::channel_hello_bytes> wire{};
        io.read_exact(wire, timeout);
        const auto hello = transport::decode_channel_hello(wire);
        if (hello.channel != role || io.buffered_bytes() != 0 ||
            !admission.attach(hello, channel.peer(), socket_id, Clock::now()))
            throw std::runtime_error("Windows desktop channel admission failed");
        io.write_all(wire, timeout);
    };
    admit(visual_io, *visual, transport::TcpChannel::visual, 1, 5s);
    admit(control_io, *control, transport::TcpChannel::control, 2, 5s);
    const auto primary = MonitorFromPoint({0, 0}, MONITOR_DEFAULTTOPRIMARY);
    platform::windows::WindowsDesktopCaptureBackend capture;
    control_io.write_all(transport::encode_channel_admission({id, generation, grants}), 5s);

    std::unique_ptr<transport::TlsByteChannel> audio_channel;
    std::jthread audio_worker;
    if (allow_audio) {
        try {
            audio_channel = listener.accept(3s, host_stop);
            core::CancellationCallback stop_audio(host_stop, [&] { audio_channel->cancel(); });
            transport::TlsStreamIo io(*audio_channel);
            admit(io, *audio_channel, transport::TcpChannel::audio, 3, 2s);
            audio_worker = std::jthread([&, channel = audio_channel.get()](std::stop_token stop) {
                std::uint64_t written{};
                try {
                    core::CancellationCallback cancel_audio(host_stop, [channel] { channel->cancel(); });
                    std::stop_callback interrupt(stop, [channel] { channel->cancel(); });
                    platform::windows::WindowsAudioLoopbackCapture audio_capture;
                    transport::TlsStreamIo audio_io(*channel);
                    while (!stop.stop_requested() && !host_stop.stop_requested()) {
                        if (const auto frame = audio_capture.capture(40ms)) {
                            audio_io.write_all(audio::encode_desktop_pcm(frame->frame), 100ms);
                            ++written;
                        }
                    }
                } catch (const std::exception& error) {
                    if (!stop.stop_requested() && !host_stop.stop_requested())
                        std::cerr << "Windows system audio stopped: " << error.what() << '\n';
                }
                channel->cancel();
                std::cerr << "Windows system audio frames_written=" << written << '\n';
            });
        } catch (const std::exception& error) {
            audio_channel.reset();
            if (host_stop.stop_requested()) throw;
            std::cerr << "Windows system audio unavailable: " << error.what() << '\n';
        }
    }

    std::mutex mutex;
    std::condition_variable changed;
    std::optional<FrameCommitAck> expected_ack;
    bool recover = true;
    bool closed = false;
    std::exception_ptr control_error;
    std::jthread reader([&](const std::stop_token stop) {
        platform::windows::WindowsInputBackend backend(false);
        InputReceiver input(backend);
        const core::AuthorizationResult authorization{
            .principal_matched = true, .workspace_allowed = true,
            .granted = interactive ? std::set{core::Capability::desktop_control}
                                   : std::set<core::Capability>{},
            .denied = {},
        };
        try {
            std::uint64_t sequence{};
            while (!stop.stop_requested() && !host_stop.stop_requested() && Clock::now() < expires) {
                if (!control_io.wait_message_start(100ms)) continue;
                std::array<std::byte, reverse_control_header_size> wire{};
                control_io.read_exact(wire, 2s);
                const auto header = decode_reverse_control_header(wire);
                if (header.sequence != ++sequence)
                    throw std::invalid_argument("Windows reverse control out of sequence");
                std::vector<std::byte> payload(header.payload_size);
                control_io.read_exact(payload, 2s);
                validate_reverse_control_payload(header, payload);
                if (stop.stop_requested() || host_stop.stop_requested() || Clock::now() >= expires) break;
                if (header.type == ReverseControlType::input_event ||
                    header.type == ReverseControlType::release_all_input) {
                    if (!interactive || MonitorFromPoint({0, 0}, MONITOR_DEFAULTTOPRIMARY) != primary)
                        throw std::invalid_argument("Windows desktop input unavailable");
                    const bool release = header.type == ReverseControlType::release_all_input;
                    if (!input.accept_input_epoch(header.input_epoch, release)) continue;
                    if (release) {
                        static_cast<void>(input.release_all_input());
                    } else {
                        const auto event = decode_input_event(payload);
                        static_cast<void>(input.receive(event, event.kind != InputKind::pointer_move,
                                                        authorization));
                    }
                    continue;
                }
                if (header.type == ReverseControlType::text_clipboard)
                    throw std::invalid_argument("Windows host clipboard was not granted");
                {
                    std::lock_guard lock(mutex);
                    if (header.type == ReverseControlType::request_full_snapshot) {
                        recover = true;
                        expected_ack.reset();
                    } else if (header.type == ReverseControlType::frame_commit_ack) {
                        const auto ack = decode_frame_commit_ack(payload);
                        if (ack.session_generation != generation)
                            throw std::invalid_argument("cross-session Windows framebuffer ACK");
                        if (expected_ack && ack.frame_id == expected_ack->frame_id &&
                            ack.representation_epoch == expected_ack->representation_epoch) {
                            recover |= (ack != *expected_ack);
                            expected_ack.reset();
                        }
                    }
                }
                changed.notify_one();
            }
        } catch (const transport::TlsTransportInterrupted& error) {
            if (!stop.stop_requested() &&
                error.reason() != transport::TlsTransportInterrupted::Reason::closed)
                control_error = std::current_exception();
        } catch (...) {
            if (!stop.stop_requested()) control_error = std::current_exception();
        }
        auto release = input.close();
        for (unsigned retry = 0; release.remaining != 0 && retry < 2; ++retry)
            release = input.close();
        if (release.remaining != 0)
            std::cerr << "Windows desktop input cleanup retained " << release.remaining << " held events\n";
        visual->cancel();
        {
            std::lock_guard lock(mutex);
            closed = true;
        }
        changed.notify_one();
    });
    const auto stop_reader = [&] {
        reader.request_stop();
        control->cancel();
        reader.join();
    };

    std::uint64_t sequence{}, epoch{}, frame_id{};
    std::uint64_t snapshots{}, rectangles{};
    std::optional<RawFrame> latest;
    std::array<std::byte, 32> digest{};
    bool rect_epoch = false;
    const auto send = [&](VisualMessageType type, std::uint8_t flags,
                          std::span<const std::byte> payload) {
        const auto header = encode_visual_message_header({
            type, flags, static_cast<std::uint32_t>(payload.size()), generation,
            epoch, ++sequence, frame_id, latest->captured_at_us,
        });
        visual_io.write_all(header, 2s);
        visual_io.write_all(payload, 2s);
    };
    try {
        while (!host_stop.stop_requested() && Clock::now() < expires) {
            bool send_recovery{};
            {
                std::unique_lock lock(mutex);
                if (!changed.wait_for(lock, 4s, [&] { return closed || !expected_ack; }))
                    throw std::runtime_error("Windows framebuffer ACK timed out");
                if (closed) break;
                send_recovery = std::exchange(recover, false);
            }
            auto source = capture.capture(50ms);
            std::optional<VisualRawRect> rectangle;
            if (source) {
                if (source->bgra.size() > maximum_snapshot_total_bytes)
                    throw std::runtime_error("Windows capture exceeds snapshot size limit");
                for (std::size_t i = 3; i < source->bgra.size(); i += 4)
                    source->bgra[i] = std::byte{255};
                if (!send_recovery && latest && latest->width == source->width &&
                    latest->height == source->height && latest->row_stride == source->row_stride) {
                    const auto region = windows_dirty_region(*latest, *source);
                    if (region.empty()) continue;
                    const auto width = region.right - region.left;
                    const auto height = region.bottom - region.top;
                    const auto stride = width * 4U;
                    const auto size = static_cast<std::size_t>(stride) * height;
                    if (size <= maximum_raw_rect_protocol_bytes) {
                        rectangle = VisualRawRect{
                            .base_frame_id = frame_id,
                            .surface_width = source->width,
                            .surface_height = source->height,
                            .x = region.left, .y = region.top, .width = width, .height = height,
                            .row_stride = stride,
                            .bgra = std::vector<std::byte>(size),
                        };
                        for (std::uint32_t y = 0; y < height; ++y) {
                            const auto offset = static_cast<std::size_t>(region.top + y) *
                                source->row_stride + region.left * 4U;
                            std::memcpy(rectangle->bgra.data() + static_cast<std::size_t>(y) * stride,
                                        source->bgra.data() + offset, stride);
                        }
                    }
                }
                latest = std::move(source);
            } else if (!latest) {
                std::lock_guard lock(mutex);
                recover |= send_recovery;
                continue;
            } else if (!send_recovery) {
                continue;
            }
            const bool send_reset = !rectangle || !rect_epoch;
            if (send_reset) ++epoch;
            rect_epoch = rectangle.has_value();
            ++frame_id;
            digest = rectangle
                ? advance_canonical_rect_digest(digest, frame_id, std::span(&*rectangle, 1))
                : core::sha256(latest->bgra);
            {
                std::lock_guard lock(mutex);
                if (closed) break;
                expected_ack = FrameCommitAck{generation, epoch, frame_id, digest};
            }
            if (send_reset)
                send(VisualMessageType::state_reset, 0, encode_visual_state_reset(
                    {rectangle ? VisualStateResetReason::representation_transition
                               : VisualStateResetReason::snapshot_required}));
            if (rectangle) {
                send(VisualMessageType::raw_rect, 0, encode_visual_raw_rect(*rectangle));
                send(VisualMessageType::frame_commit, visual_flag_frame_final,
                     encode_visual_frame_commit({rectangle->base_frame_id}));
                ++rectangles;
                continue;
            }
            const auto count = latest->bgra.size();
            for (std::size_t offset = 0; offset < count;) {
                const auto size = std::min(count - offset, maximum_snapshot_wire_chunk_bytes);
                const auto bytes = std::span(latest->bgra).subspan(offset, size);
                const auto chunk = encode_visual_full_snapshot_chunk({
                    .surface_width = latest->width,
                    .surface_height = latest->height,
                    .row_stride = latest->row_stride,
                    .total_bytes = static_cast<std::uint32_t>(count),
                    .chunk_offset = static_cast<std::uint32_t>(offset),
                    .chunk = {bytes.begin(), bytes.end()},
                });
                offset += size;
                send(VisualMessageType::full_snapshot, offset == count ? visual_flag_frame_final : 0, chunk);
            }
            send(VisualMessageType::frame_commit, visual_flag_frame_final, encode_visual_frame_commit({0}));
            ++snapshots;
        }
    } catch (...) {
        stop_reader();
        throw;
    }
    stop_reader();
    std::cerr << "Windows desktop session snapshots=" << snapshots << " rects=" << rectangles << '\n';
    if (control_error) std::rethrow_exception(control_error);
    return 0;
}

inline int stream_windows_lan(const platform::windows::SchannelDesktopServerOptions& credentials,
                              const std::string_view bind, const std::uint16_t port,
                              const bool interactive, const bool allow_audio) {
    platform::windows::SchannelDesktopListener listener(credentials, bind, port);
    std::cerr << "LanPilot Windows host is listening on " << bind << ':' << port << '\n';
    return serve_windows_lan_session(listener, interactive, {}, std::chrono::minutes{2}, allow_audio);
}

inline int stream_paired_windows_lan(const bool interactive, const bool allow_audio,
                                    core::CancellationToken host_stop = {},
                                    const std::function<void(std::string_view)>& ready = {}) {
    namespace win = platform::windows;
    namespace e = core::enrollment;
    namespace tcp = platform::enrollment;
    using namespace std::chrono_literals;
    constexpr auto slot = win::EnrollmentSlot::windows_host;
    const auto now = [] { return std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now()); };
    const auto saved = [&] {
        auto file = win::enrollment_journal(slot);
        auto verifier = win::enrollment_pairing_verifier();
        auto record = e::DurablePairing::inspect(*file, *verifier);
        if (!record || record->staged.role != e::PairRole::host ||
            record->receipts[4].empty() || !record->receipts[5].empty())
            throw std::runtime_error("Pair this Windows host first");
        return std::move(*record);
    }();
    const auto request = e::status_request(saved);
    const auto address = saved.transcript.host.desktop_ipv4;
    const auto port = saved.transcript.host.desktop_port;
    const auto renew = [&] {
        auto file = win::enrollment_journal(slot);
        auto keys = win::enrollment_key_store();
        auto identities = win::enrollment_identity_store();
        auto verifier = win::enrollment_pairing_verifier();
        const auto current = e::DurablePairing::inspect(*file, *verifier);
        if (!current || e::status_request(*current) != request)
            throw std::runtime_error("Windows host pairing changed");
        const auto time = now();
        auto status = e::EnrollmentStatus::issue(*file, *keys, *identities, *verifier, time, true);
        const auto local = e::CredentialInstaller::install(*file, *keys, *identities, *verifier, time);
        win::SchannelDesktopServerOptions credentials;
        if (local.native_reference.size() != credentials.server_certificate_sha1.size())
            throw std::runtime_error("Saved Windows host identity is unavailable");
        for (std::size_t i = 0; i < local.native_reference.size(); ++i)
            credentials.server_certificate_sha1[i] = std::to_integer<std::uint8_t>(local.native_reference[i]);
        const auto hash = core::sha256(status.bundle.client);
        for (std::size_t i = 0; i < hash.size(); ++i)
            credentials.paired_client_sha256[i] = std::to_integer<std::uint8_t>(hash[i]);
        credentials.root_der = std::move(status.bundle.root);
        credentials.crl_der = std::move(status.bundle.crl);
        return std::pair{std::move(credentials), std::move(status)};
    };
    auto [credentials, installed] = renew();
    std::string ip;
    for (const auto octet : address) {
        if (!ip.empty()) ip += '.';
        ip += std::to_string(std::to_integer<unsigned>(octet));
    }
    auto status_listener = tcp::listen(address, tcp::pairing_port);
    win::SchannelDesktopListener desktop_listener(credentials, ip, port);
    std::mutex status_mutex;
    std::atomic_bool cancelled{};
    std::jthread status_worker([&](const std::stop_token stop) {
        std::stop_callback on_stop(stop, [&] { cancelled = true; });
        while (!cancelled) {
            std::unique_ptr<e::EnrollmentChannel> channel;
            try {
                channel = status_listener->accept(50ms);
                if (!channel || cancelled) continue;
            } catch (const std::exception& error) {
                if (!cancelled) std::cerr << "Windows status listener stopped: " << error.what() << '\n';
                return;
            }
            try {
                e::serve_status(*channel, request, [&] {
                    std::lock_guard lock(status_mutex);
                    if (now() >= installed.expires)
                        throw std::runtime_error("Windows host status expired");
                    auto file = win::enrollment_journal(slot);
                    auto verifier = win::enrollment_pairing_verifier();
                    const auto current = e::DurablePairing::inspect(*file, *verifier);
                    if (!current || e::status_request(*current) != request)
                        throw std::runtime_error("Windows host pairing changed");
                    return installed.wire;
                }, cancelled);
            } catch (const std::exception&) {
                // A failed status request closes its own socket. The desktop
                // transport keeps its previously verified certificate policy.
                channel->close();
            }
        }
    });
    if (ready) ready(ip);
    std::cerr << "LanPilot Windows host is listening on " << ip << ':' << port << '\n';
    auto retry_after = std::chrono::steady_clock::time_point::min();
    while (!host_stop.stop_requested()) {
        const auto time = now();
        if (time >= installed.expires ||
            (time + 1h >= installed.expires && std::chrono::steady_clock::now() >= retry_after)) {
            try {
                std::lock_guard lock(status_mutex);
                auto [next_credentials, next] = renew();
                desktop_listener.update_credentials(next_credentials);
                installed = std::move(next);
            } catch (const std::exception& error) {
                if (now() >= installed.expires) throw;
                std::cerr << "Windows host credential refresh failed: " << error.what() << '\n';
            }
            retry_after = std::chrono::steady_clock::now() + 1min;
        }
        try {
            static_cast<void>(serve_windows_lan_session(desktop_listener, interactive, host_stop, 5s, allow_audio));
        } catch (const transport::TlsTransportInterrupted& error) {
            if (host_stop.stop_requested()) break;
            if (error.reason() != transport::TlsTransportInterrupted::Reason::timeout &&
                error.reason() != transport::TlsTransportInterrupted::Reason::closed)
                std::cerr << "Windows desktop session ended: " << error.what() << '\n';
        } catch (const std::exception& error) {
            if (host_stop.stop_requested()) break;
            std::cerr << "Windows desktop session ended: " << error.what() << '\n';
        }
    }
    return 0;
}

} // namespace rwn::preview

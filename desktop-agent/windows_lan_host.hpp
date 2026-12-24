#pragma once

#include "windows_lan_session_io.hpp"
#include "windows_lan_visual.hpp"
#include "rwn/core/content_hash.hpp"
#include "rwn/core/enrollment_credentials.hpp"
#include "rwn/core/enrollment_status.hpp"
#include "rwn/host/session_policy.hpp"
#include "rwn/platform/enrollment_tcp.hpp"
#include "rwn/audio/pcm_stream.hpp"
#include "rwn/desktop/text_clipboard.hpp"
#include "rwn/platform/windows/audio_runtime.hpp"
#include "rwn/platform/windows/debug_log.hpp"
#include "rwn/platform/windows/desktop_runtime.hpp"
#include "rwn/platform/windows/enrollment_identity.hpp"
#include "rwn/platform/windows/enrollment_journal.hpp"
#include "rwn/platform/windows/enrollment_key.hpp"
#include "rwn/platform/windows/schannel_transport.hpp"
#include "rwn/platform/windows/video_encoder.hpp"
#include "rwn/transport/channel_session.hpp"
#include "rwn/transport/tls_stream_io.hpp"

#include <bcrypt.h>
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <fstream>
#include <functional>
#include <iostream>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>
#include <variant>

namespace rwn::preview {

static_assert(desktop::visual_session_end_idle == static_cast<std::uint8_t>(host::EndReason::idle) &&
              desktop::visual_session_end_revoked == static_cast<std::uint8_t>(host::EndReason::revoked) &&
              desktop::visual_session_end_busy == static_cast<std::uint8_t>(host::EndReason::busy) &&
              desktop::visual_session_end_rejected == static_cast<std::uint8_t>(host::EndReason::rejected) &&
              desktop::visual_session_end_host_disconnect ==
                  static_cast<std::uint8_t>(host::EndReason::host_disconnect) &&
              desktop::visual_session_end_viewer_closed ==
                  static_cast<std::uint8_t>(host::EndReason::viewer_closed),
              "session_end wire bytes are host::EndReason values");

// What one session may use: the device's stored allow_input, allow_audio and
// allow_clipboard.
struct SessionGrants {
    bool input{};
    bool audio{};
    // Copied text, both ways. Only with input.
    bool clipboard{};
    // The unattended host (SYSTEM): capture and input follow the input
    // desktop (Default, Winlogon, UAC).
    bool follow_input_desktop{};
    // Ctrl+Alt+Del for an input session, empty otherwise: the service decides
    // and sends it (true) or refuses it (false). Without it, or without
    // input, secure_attention ends the session as not granted.
    std::function<bool()> secure_attention{};
};

// Admission of one connection: the grants to serve it with, or busy, rejected
// or revoked to refuse it.
using WindowsLanAdmission = std::variant<SessionGrants, host::EndReason>;
// Asked once for each connection. `returning`: its window lost the connection
// it had and is back by itself, so nobody may be there.
using DecideAdmission = std::function<WindowsLanAdmission(const transport::PairingTag& tag, bool returning)>;

// After a session_end the host keeps the channels open at most this long, so
// the Viewer reads the message before it sees the close. The Viewer closes as
// soon as it has read it.
inline constexpr std::chrono::seconds session_end_linger{2};
// How long the first picture waits for the Viewer's answer to the visual
// offer. Every released Viewer answers; a busy computer may need a while for
// its window and decoder.
inline constexpr std::chrono::seconds visual_answer_wait{3};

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

inline void send_windows_lan_session_end(transport::TlsStreamIo& visual_io,
                                         const std::uint64_t generation, const std::uint64_t epoch,
                                         const std::uint64_t sequence, const host::EndReason reason) {
    using namespace std::chrono_literals;
    const auto payload = desktop::encode_visual_session_end(static_cast<std::uint8_t>(reason));
    const auto now_us = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
    // Sent before any frame, epoch is still 0; the header needs a nonzero one.
    visual_io.write_all(desktop::encode_visual_message_header({
        desktop::VisualMessageType::session_end, 0, static_cast<std::uint32_t>(payload.size()),
        generation, std::max<std::uint64_t>(epoch, 1), sequence, 0, std::max<std::uint64_t>(now_us, 1),
    }), 2s);
    visual_io.write_all(payload, 2s);
}

// The encoder a Windows host session uses by default. H.264: the GPU's Media
// Foundation encoder when there is one, else Microsoft's software encoder.
// H.265: the GPU's encoder only.
inline std::unique_ptr<desktop::VideoEncoder> make_default_windows_video_encoder(
    const desktop::VideoSettings& settings, const desktop::VideoCodec codec = desktop::VideoCodec::h264) {
    return std::make_unique<platform::windows::WindowsMediaFoundationH264Encoder>(
        settings, platform::windows::WindowsH264EncoderOptions{.codec = codec});
}

// Where serve_windows_lan_connection takes one connection's channels from:
// visual first, then control, then audio when granted.
class DesktopChannelSource {
public:
    virtual ~DesktopChannelSource() = default;
    // The connection's next channel. Throws TlsTransportInterrupted (timeout
    // or cancelled) when none arrives in time, like the listener's accept.
    // `still_there` (may be empty) is asked some ten times a second while it
    // waits and throws when the connection is over: a channel that comes then
    // belongs to the next one.
    [[nodiscard]] virtual std::unique_ptr<platform::windows::SchannelDesktopChannel> next(
        std::chrono::milliseconds timeout, core::CancellationToken stop,
        const std::function<void()>& still_there) = 0;
    // Called once no further channel will be taken for this connection.
    virtual void complete() noexcept {}
};

// Every channel straight from one listener (the single-pairing paths). It
// waits in the listener's accept, where nobody asks whether the connection is
// still there.
class ListenerChannelSource final : public DesktopChannelSource {
public:
    explicit ListenerChannelSource(platform::windows::SchannelDesktopListener& listener) : listener_(listener) {}
    [[nodiscard]] std::unique_ptr<platform::windows::SchannelDesktopChannel> next(
        const std::chrono::milliseconds timeout, const core::CancellationToken stop,
        const std::function<void()>&) override {
        return listener_.accept(timeout, stop);
    }

private:
    platform::windows::SchannelDesktopListener& listener_;
};

// Serves one connection taken from `channel_source` and reports how it ended.
// Every channel must come from the same pairing as the visual one; a control
// channel of another pairing ends the attempt before any decision, an audio
// channel of another pairing ends the session.
//
// decide(tag) runs once, after TLS identified both channels' device and the
// channel hello and both echoes were exchanged, and before the admission
// message or any session data. It may block for a consent prompt (up to 30 s;
// the owner must also return when host_stop is requested). Grants serve the
// session. busy, rejected or revoked refuse it: the channels are admitted
// without capture, input backend or audio, the Viewer receives
// session_end(reason), and the host closes. Any other refusal reason is
// std::invalid_argument.
//
// on_activity runs for each granted control message that
// host::counts_as_activity accepts (input_event, release_all_input and
// a copied text of the Viewer's) and for nothing
// else, so keyboard_state reports, frame ACKs and snapshot requests never
// extend the session, and input refused for a view-only device is not
// activity. should_end is polled once before the first frame, then every
// 250 ms on a watcher thread, so it acts within about a second even while a
// visual write is blocked (the write is then cancelled). The
// owner returns idle once the activity deadline passed, revoked once the
// device left the trust list, host_disconnect once the person at this
// computer pressed Disconnect, or busy once the same device connected again
// and this session makes room; the host then sends session_end(reason) and
// closes. Any other returned reason is std::invalid_argument and ends the
// session as an error, as does a throw from should_end (an unexpected drop).
// This call runs the two under one mutex, so they never overlap each other;
// they must not block.
//
// Result, and how a drop is reported:
//  - idle, busy, rejected, revoked, and host_disconnect from should_end:
//    session_end(reason) was sent, then closed.
//  - viewer_closed: the Viewer sent session_close (its user closed the window
//    or ended the session). Only that message; a plain close of a channel,
//    an orderly TLS close included, is a drop and throws.
//  - host_disconnect without session_end: host_stop was requested after
//    decide() (the helper stopping: logon, logoff, service stop). Nothing is
//    sent, so the Viewer sees a drop and reconnects; the caller records
//    on_session_lost.
//  - Anything else throws, as before: transport timeout or error, a protocol
//    violation, input that was not granted, or a close
//    without session_close. A throw after decide() returned
//    grants is an unexpected drop (SessionPolicy::on_session_lost). A throw
//    before then, or from decide(), means no session started.
//
// The picture: the hybrid policy both hosts share (WindowsHybridVisualStream
// over desktop::HybridVisualController). A granted session offers H.264
// (VisualCapabilityOffer) right after the admission message, in the same
// write. A Viewer that understands it answers with visual_capabilities; an
// older Viewer never reads it and gets the exact-only stream (a snapshot,
// then RAW_RECT transactions), as does a Viewer that answers without H.264.
// The first picture waits for the answer (visual_answer_wait); without one it
// is exact-only, which every Viewer accepts. `encoder_factory` makes the
// encoder (empty: make_default_windows_video_encoder), on a thread of
// `encoder_threads` for a Viewer that takes patches, which carry the picture
// meanwhile; when it returns null or throws, the session continues
// exact-only. A caller that serves one session after another gives threads
// that outlive them; without, the end of the session waits for an encoder
// that is still being made. Exact frames are acknowledged by the
// Viewer; a missing or wrong ACK costs a resync (a new snapshot), never the
// session.
inline host::EndReason serve_windows_lan_connection(
    DesktopChannelSource& channel_source, const DecideAdmission& decide,
    core::CancellationToken host_stop, const std::chrono::milliseconds accept_timeout,
    const std::function<void()>& on_activity,
    const std::function<std::optional<host::EndReason>()>& should_end,
    const WindowsVideoEncoderFactory& encoder_factory = {}, EncoderThreads* const encoder_threads = nullptr) {
    using namespace std::chrono_literals;
    using namespace desktop;
    using Clock = std::chrono::steady_clock;
    if (!decide || !on_activity || !should_end)
        throw std::invalid_argument("Windows desktop session needs admission and idle hooks");
    EncoderThreads own_threads;
    auto visual = channel_source.next(accept_timeout, host_stop, {});
    core::CancellationCallback stop_visual(host_stop, [&]() noexcept { visual->cancel(); });
    transport::TlsStreamIo visual_io(*visual);
    // The Viewer writes nothing here but its hello, after this host's: what
    // there is to read while a channel is awaited is the end of this one. The
    // Viewer gave the attempt up (its other channel did not get through) and
    // makes a new one, whose channels must not be taken for this one's: every
    // later attempt would be one channel out of step.
    const std::function<void()> still_there = [&] {
        if (visual_io.wait_message_start(1ms))
            throw transport::TlsTransportInterrupted(transport::TlsTransportInterrupted::Reason::closed,
                                                     "the Viewer gave this connection up");
    };
    auto control = channel_source.next(10s, host_stop, still_there);
    core::CancellationCallback stop_control(host_stop, [&]() noexcept { control->cancel(); });
    const auto tag = visual->pairing_tag();
    if (control->pairing_tag() != tag)
        throw std::runtime_error("Windows desktop channels belong to different pairings");
    transport::TlsStreamIo control_io(*control);
    transport::ChannelSessionId id{};
    if (BCryptGenRandom(nullptr, id.data(), static_cast<ULONG>(id.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        throw std::runtime_error("desktop session random generation failed");
    constexpr std::uint64_t generation = 1;
    // The Viewer's window lost its connection and is back by itself.
    bool returning = false;
    const auto admit = [&](transport::TcpChannelSession& session, transport::TlsStreamIo& io,
                           transport::TlsByteChannel& channel, const transport::TcpChannel role,
                           const std::uint64_t socket_id, const std::chrono::milliseconds timeout) {
        std::array<std::byte, transport::channel_hello_bytes> wire{};
        io.read_exact(wire, timeout);
        const auto hello = transport::decode_channel_hello(wire);
        if (role == transport::TcpChannel::control && io.buffered_bytes() == transport::channel_return_bytes) {
            std::array<std::byte, transport::channel_return_bytes> mark{};
            io.read_exact(mark, timeout);
            returning = transport::is_channel_return(mark);
            if (!returning) throw std::runtime_error("Windows desktop channel admission failed");
        }
        if (hello.channel != role || io.buffered_bytes() != 0 ||
            !session.attach(hello, channel.peer(), socket_id, Clock::now()))
            throw std::runtime_error("Windows desktop channel admission failed");
        io.write_all(wire, timeout);
        return hello;
    };
    // The channel hello and both echoes come before the policy decision: the
    // Viewer waits only 10 s for them, while decide() may wait up to 30 s on a
    // consent prompt. A Viewer that sends a selector waits 45 s for the
    // admission message, which follows the decision. These two channels are
    // checked here against the visual and control grants only; they are bound
    // again below to the session that carries the decided grants.
    std::array<transport::ChannelHello, 2> desktop_hellos{};
    {
        transport::TcpChannelSession channels(id, generation, visual->peer().certificate_sha256,
                                              {.visual = true, .control = true}, Clock::now() + 1min);
        visual_io.write_all(transport::encode_channel_hello(
            {transport::TcpChannel::visual, id, generation}), 5s);
        desktop_hellos[0] = admit(channels, visual_io, *visual, transport::TcpChannel::visual, 1, 5s);
        desktop_hellos[1] = admit(channels, control_io, *control, transport::TcpChannel::control, 2, 5s);
    }
    const auto decision = decide(tag, returning);
    std::optional<host::EndReason> refused;
    SessionGrants session{};
    if (const auto* granted = std::get_if<SessionGrants>(&decision)) {
        session = *granted;
    } else {
        refused = std::get<host::EndReason>(decision);
        if (*refused != host::EndReason::busy && *refused != host::EndReason::rejected &&
            *refused != host::EndReason::revoked)
            throw std::invalid_argument("Windows desktop refusal must be busy, rejected or revoked");
    }
    const bool interactive = session.input;
    const bool allow_audio = session.audio;
    if (refused || !allow_audio) channel_source.complete();
    // Only bounds when the two or three channels may attach. How long the
    // session lasts is decided by `should_end`.
    const auto attach_until = Clock::now() + 1min;
    // A refused connection never reads a control message and never creates an
    // input backend. Its admission offers input only so that an interactive
    // Viewer passes admission and reads the session_end.
    const transport::ChannelGrants grants{
        .visual = true, .control = true, .desktop_input = refused || interactive,
        .system_audio = allow_audio,
    };
    transport::TcpChannelSession admission(id, generation, visual->peer().certificate_sha256,
                                           grants, attach_until);
    if (!admission.attach(desktop_hellos[0], visual->peer(), 1, Clock::now()) ||
        !admission.attach(desktop_hellos[1], control->peer(), 2, Clock::now()))
        throw std::runtime_error("Windows desktop channel admission failed");
    if (refused) {
        control_io.write_all(transport::encode_channel_admission({id, generation, grants}), 5s);
        send_windows_lan_session_end(visual_io, generation, 0, 1, *refused);
        try {
            // The Viewer sends nothing on the visual channel; this returns
            // when it closes, or after the linger.
            static_cast<void>(visual_io.wait_message_start(session_end_linger));
        } catch (const transport::TlsTransportInterrupted&) {
            // Closed or cancelled: the connection is being closed anyway.
        }
        return *refused;
    }
    // Watching a video over there is no input here: without this the display
    // goes dark, or the computer sleeps, in the middle of a session.
    const KeepAwake awake;
    platform::windows::WindowsDesktopCaptureBackend capture(session.follow_input_desktop);
    // The admission and, in the same TLS record, the visual offer: an older
    // Viewer reads the admission and never the rest of that record.
    // Caution: those 16 bytes then stay buffered, unread, on an older
    // Viewer's control channel, and it would read them as the start of the
    // next message there. The text clipboard is the only thing sent on it, and
    // only after the Viewer turned it on, which takes having read the offer.
    // An injected encoder (tests) is H.264, so H.265 is offered only with the
    // default encoder and a hardware H.265 encoder on this machine.
    const std::uint32_t offered_visual = windows_host_visual_offer(
        !encoder_factory &&
            platform::windows::windows_hardware_video_encoder_available(desktop::VideoCodec::hevc),
        interactive && session.clipboard);
    {
        const auto admitted = transport::encode_channel_admission({id, generation, grants});
        const auto offer = encode_visual_capability_offer({offered_visual});
        std::array<std::byte, transport::channel_admission_bytes + visual_capability_offer_bytes> wire{};
        std::ranges::copy(admitted, wire.begin());
        std::ranges::copy(offer, wire.begin() + transport::channel_admission_bytes);
        control_io.write_all(wire, 5s);
    }

    std::unique_ptr<platform::windows::SchannelDesktopChannel> audio_channel;
    std::jthread audio_worker;
    if (allow_audio) {
        bool foreign_audio = false;
        try {
            audio_channel = channel_source.next(3s, host_stop, still_there);
            channel_source.complete();
            core::CancellationCallback stop_audio(host_stop, [&] { audio_channel->cancel(); });
            if (audio_channel->pairing_tag() != tag) {
                foreign_audio = true;
                throw std::runtime_error("Windows desktop channels belong to different pairings");
            }
            transport::TlsStreamIo io(*audio_channel);
            static_cast<void>(admit(admission, io, *audio_channel, transport::TcpChannel::audio, 3, 2s));
            audio_worker = std::jthread([&, channel = audio_channel.get()](std::stop_token stop) {
                std::uint64_t written{};
                try {
                    core::CancellationCallback cancel_audio(host_stop, [channel] { channel->cancel(); });
                    std::stop_callback interrupt(stop, [channel] { channel->cancel(); });
                    transport::TlsStreamIo audio_io(*channel);
                    audio::stream_desktop_pcm(
                        [] { return std::make_unique<platform::windows::WindowsAudioLoopbackCapture>(); },
                        [&](const audio::PcmFrame& frame) {
                            audio_io.write_all(audio::encode_desktop_pcm(frame), audio::desktop_pcm_io_timeout);
                            ++written;
                        },
                        [&] { return stop.stop_requested() || host_stop.stop_requested(); },
                        [](const std::string_view reason) {
                            std::cerr << "Windows system audio paused: " << reason << '\n';
                        });
                } catch (const std::exception& error) {
                    if (!stop.stop_requested() && !host_stop.stop_requested())
                        std::cerr << "Windows system audio stopped: " << error.what() << '\n';
                }
                channel->cancel();
                std::cerr << "Windows system audio frames_written=" << written << '\n';
            });
        } catch (const std::exception& error) {
            channel_source.complete();
            audio_channel.reset();
            if (host_stop.stop_requested() || foreign_audio) throw;
            std::cerr << "Windows system audio unavailable: " << error.what() << '\n';
        }
    }

    std::mutex mutex;
    std::condition_variable changed;
    // What the reader hands the visual loop: the latest frame ACK and a
    // recovery request, taken at its next pass.
    std::optional<FrameCommitAck> received_ack;
    std::uint64_t received_acks{};
    // The latest visual_receipt (progressive patches): bytes received.
    std::optional<std::uint64_t> received_receipt;
    // Input the reader accepted, for the activity mode: (kind, pressed, at,
    // key or button)
    // (pointer moves are not input there and are left out), and when the
    // Viewer last released everything.
    std::vector<std::tuple<InputKind, bool, std::uint64_t, std::uint32_t>> received_inputs;
    std::optional<std::uint64_t> received_release_all;
    bool recover = false;
    bool closed = false;
    // The Viewer's answer to the visual offer (visual_capabilities).
    std::optional<std::uint32_t> visual_answer;
    bool viewer_left = false;
    std::exception_ptr control_error;
    // Set once the host has decided to end the session: the reader then
    // applies nothing more and only waits for the Viewer to close.
    std::atomic_bool ending{};
    std::mutex hooks_mutex;
    const auto note_activity = [&] {
        std::lock_guard lock(hooks_mutex);
        on_activity();
    };
    const auto owner_ends = [&]() -> std::optional<host::EndReason> {
        std::lock_guard lock(hooks_mutex);
        const auto reason = should_end();
        if (reason && *reason != host::EndReason::idle && *reason != host::EndReason::revoked &&
            *reason != host::EndReason::host_disconnect && *reason != host::EndReason::busy)
            throw std::invalid_argument("Windows desktop session can only end as idle, revoked, host_disconnect or busy");
        return reason;
    };
    // The text clipboard: its own thread reads and writes the Windows one, and
    // is the only writer of the control channel from here on.
    std::optional<platform::windows::WindowsClipboardOwner> clipboard_owner;
    std::optional<platform::windows::WindowsClipboardBackend> clipboard_backend;
    std::optional<desktop::TextClipboardPump> clipboard;
    if (interactive && session.clipboard) {
        clipboard_owner.emplace();
        clipboard_backend.emplace(clipboard_owner->window());
        clipboard.emplace(true, true, desktop::TextClipboardCallbacks{
            [&] { return clipboard_backend->change_token(); },
            [&] { return clipboard_backend->read_available_utf8_text(); },
            [&](const std::string_view text) { clipboard_backend->write_utf8_text(text); },
            [&](const desktop::TextClipboardMessage& message) {
                control_io.write_all(desktop::encode_text_clipboard(message), transport::connection_stall_limit);
            },
            [](const std::string_view why) {
                if (why.empty()) std::cerr << "Windows clipboard can be used again\n";
                else std::cerr << "Windows clipboard cannot be used, trying on: "
                               << platform::windows::windows_clipboard_refusal() << "; " << why << '\n';
            }}, true);
    }
    std::jthread reader([&](const std::stop_token stop) {
        platform::windows::WindowsInputBackend backend(false, session.follow_input_desktop);
        ShownMonitorInput shown(backend, [&capture] {
            return MonitorFromPoint({0, 0}, MONITOR_DEFAULTTOPRIMARY) == capture.captured_monitor();
        });
        InputReceiver input(shown);
        const core::AuthorizationResult authorization{
            .principal_matched = true, .workspace_allowed = true,
            .granted = interactive ? std::set{core::Capability::desktop_control}
                                   : std::set<core::Capability>{},
            .denied = {},
        };
        const auto local_now_us = [] {
            return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                Clock::now().time_since_epoch()).count());
        };
        // A Viewer that reports its held keys lets lost key-up events heal; the
        // backstop only applies once such reports are known to be flowing.
        const auto release_stuck_keys = [&] {
            if (interactive && input.keyboard_state_seen())
                static_cast<void>(input.release_stuck_keys(local_now_us(), 5s));
        };
        try {
            std::uint64_t sequence{};
            while (!stop.stop_requested() && !host_stop.stop_requested()) {
                release_stuck_keys();
                if (!control_io.wait_message_start(100ms)) continue;
                std::array<std::byte, reverse_control_header_size> wire{};
                control_io.read_exact(wire, transport::connection_stall_limit);
                const auto header = decode_reverse_control_header(wire);
                if (header.sequence != ++sequence)
                    throw std::invalid_argument("Windows reverse control out of sequence");
                std::vector<std::byte> payload(header.payload_size);
                control_io.read_exact(payload, transport::connection_stall_limit);
                validate_reverse_control_payload(header, payload);
                if (stop.stop_requested() || host_stop.stop_requested()) break;
                if (ending) continue;
                if (header.type == ReverseControlType::session_close) {
                    // The Viewer ended the session on purpose. Not activity.
                    viewer_left = true;
                    break;
                }
                if (header.type == ReverseControlType::visual_capabilities) {
                    // The answer to the visual offer, once. Not activity.
                    const auto answer = decode_visual_capabilities(payload);
                    std::lock_guard lock(mutex);
                    if (visual_answer) throw std::invalid_argument("Windows visual capabilities repeated");
                    visual_answer = answer;
                    continue;
                }
                if (header.type == ReverseControlType::input_event ||
                    header.type == ReverseControlType::release_all_input) {
                    if (!interactive) throw std::invalid_argument("Windows desktop input unavailable");
                    // The only place the idle deadline moves: granted input
                    // that counts_as_activity accepts, and a copied text
                    // below; nothing else counts.
                    if (host::counts_as_activity(header.type)) note_activity();
                    const bool release = header.type == ReverseControlType::release_all_input;
                    if (!input.accept_input_epoch(header.input_epoch, release)) continue;
                    if (release) {
                        static_cast<void>(input.release_all_input());
                        std::lock_guard lock(mutex);
                        received_release_all = local_now_us();
                    } else {
                        const auto event = decode_input_event(payload);
                        static_cast<void>(input.receive(event, event.kind != InputKind::pointer_move,
                                                        authorization, local_now_us()));
                        if (event.kind != InputKind::pointer_move) {
                            std::lock_guard lock(mutex);
                            received_inputs.emplace_back(event.kind, event.pressed, local_now_us(), event.value_a);
                        }
                    }
                    continue;
                }
                if (header.type == ReverseControlType::keyboard_state) {
                    if (!interactive)
                        throw std::invalid_argument("Windows desktop input unavailable");
                    static_cast<void>(input.reconcile_keys(decode_keyboard_state(payload), local_now_us()));
                    continue;
                }
                if (header.type == ReverseControlType::secure_attention) {
                    // Ctrl+Alt+Del: only in a session that was granted input,
                    // and only through the service (R9.3). Not activity.
                    if (!interactive || !session.secure_attention)
                        throw std::invalid_argument("Windows secure attention was not granted");
                    if (!session.secure_attention())
                        std::cerr << "Windows secure attention refused by the host service\n";
                    continue;
                }
                if (header.type == ReverseControlType::text_clipboard) {
                    if (!clipboard) throw std::invalid_argument("Windows host clipboard was not granted");
                    auto message = desktop::decode_text_clipboard(payload);
                    // A copy there is the user's; turning sharing on and the
                    // acknowledgements of this side's texts are not.
                    if ((message.kind == desktop::TextClipboardKind::text ||
                         message.kind == desktop::TextClipboardKind::part) &&
                        host::counts_as_activity(header.type))
                        note_activity();
                    clipboard->receive(std::move(message));
                    continue;
                }
                {
                    std::lock_guard lock(mutex);
                    if (header.type == ReverseControlType::request_full_snapshot) {
                        recover = true;
                    } else if (header.type == ReverseControlType::frame_commit_ack) {
                        const auto ack = decode_frame_commit_ack(payload);
                        if (ack.session_generation != generation)
                            throw std::invalid_argument("cross-session Windows framebuffer ACK");
                        // The hybrid controller matches it against the frame it
                        // waits for; a stale one is counted there and ignored.
                        received_ack = ack;
                        ++received_acks;
                    } else if (header.type == ReverseControlType::visual_receipt) {
                        // Only after an answer that took progressive patches.
                        received_receipt = windows_accept_visual_receipt(offered_visual, visual_answer, payload);
                    }
                }
                changed.notify_one();
            }
        } catch (...) {
            // Every close or reset that did not follow session_close, an
            // orderly TLS close or a plain FIN included, is an unexpected drop.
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

    // The visual channel: every message through here, so that cursor
    // messages and frames share one sequence. Each message within its own
    // deadline: a Viewer that drains slowly cannot hold the session
    // (write_windows_visual_message).
    struct TlsVisualWire final : HybridVisualWire {
        transport::TlsStreamIo& io;
        std::uint64_t generation;
        std::uint64_t sequence{};
        TlsVisualWire(transport::TlsStreamIo& io_, const std::uint64_t generation_)
            : io(io_), generation(generation_) {}
        void write(const VisualMessageType type, const std::uint8_t flags, const std::uint64_t epoch,
                   const std::uint64_t frame_id, const std::uint64_t captured_at_us,
                   const std::span<const std::byte> payload, bool) override {
            const auto header = encode_visual_message_header({
                type, flags, static_cast<std::uint32_t>(payload.size()), generation,
                epoch, ++sequence, frame_id, std::max<std::uint64_t>(captured_at_us, 1),
            });
            write_windows_visual_message(io, header, payload);
        }
        // Every message is written through at once.
        void flush() override {}
    } wire(visual_io, generation);
    const auto now_us = [] {
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
            Clock::now().time_since_epoch()).count());
    };
    // The representation events (quiescing, sending, exact, resyncs) go to
    // the host log; the once-a-second status lines do not.
    WindowsVideoTuning tuning;
    tuning.encoder_threads = encoder_threads != nullptr ? encoder_threads : &own_threads;
    WindowsHybridVisualStream stream(wire, generation, now_us,
                                     [](const HybridReportKind kind, const std::string_view line) {
                                         if (kind == HybridReportKind::snapshot_event) std::cerr << line;
                                         else if (line.starts_with("activity: ")) std::cerr << line << '\n';
                                     },
                                     tuning);
    bool visual_negotiated = false;
    // The first picture waits for the Viewer's answer, which comes once it has
    // its window and decoder: until then only a raw snapshot is sure to be
    // understood, and that takes seconds on most links (15 MB at 1440p).
    const auto answer_due = Clock::now() + visual_answer_wait;
    std::optional<RawFrame> first_capture;
    auto stats_from = Clock::now();
    auto stats_at = stats_from + 10s;
    std::uint64_t stats_video_frames{}, stats_bytes{}, stats_blocks{}, stats_commits{}, stats_whole{}, stats_unfinished{};
    transport::ConnectionHealth stats_health;
    std::uint64_t cursor_messages{};
    std::optional<VisualCursorPosition> previous_pointer;
    const auto send_pointer = [&] {
        if (!interactive || !stream.started()) return;
        const auto pointer = capture.separate_pointer();
        if (pointer && pointer != previous_pointer)
            stream.note_pointer(static_cast<std::int32_t>(pointer->x), static_cast<std::int32_t>(pointer->y));
        if (!pointer || pointer == previous_pointer) return;
        const auto cursor = encode_visual_cursor_position(*pointer);
        wire.write(VisualMessageType::cursor_position, 0, stream.epoch(), 0, std::max<std::uint64_t>(now_us(), 1),
                   cursor, true);
        stream.wrote_outside(visual_message_header_size + cursor.size());
        previous_pointer = pointer;
        ++cursor_messages;
    };
    std::optional<host::EndReason> ended;
    // The owner's end decision, watched on its own thread every 250 ms: the
    // loop takes it between frames, and a write that is blocked (a Viewer
    // that stopped reading) is interrupted after 750 ms, so idle, revoked and
    // the host's Disconnect act within about a second. From then on the
    // reader applies nothing more.
    SessionEndWatcher<host::EndReason> watcher(
        owner_ends,
        [&] {
            ending = true;
            { std::lock_guard lock(mutex); }
            changed.notify_all();
        },
        [&] { visual->cancel(); });
    // Takes the watcher's decision: a reason to end with, or its error.
    const auto take_end = [&] {
        if (!watcher.ended()) return false;
        watcher.acknowledge();
        if (const auto error = watcher.error()) std::rethrow_exception(error);
        ended = watcher.reason();
        return true;
    };
    try {
        // Once before the first frame, as before.
        ended = owner_ends();
        while (!ended && !host_stop.stop_requested()) {
            if (take_end()) break;
            if (!visual_negotiated && Clock::now() < answer_due) {
                // The first capture takes some 300 ms: meanwhile.
                if (!first_capture) first_capture = capture.capture(16ms);
                std::unique_lock lock(mutex);
                if (!changed.wait_for(lock, 50ms, [&] { return closed || visual_answer; })) continue;
            }
            bool recovery{};
            std::optional<FrameCommitAck> ack;
            std::optional<std::uint32_t> answer;
            std::optional<std::uint64_t> receipt;
            std::vector<std::tuple<InputKind, bool, std::uint64_t, std::uint32_t>> inputs;
            std::optional<std::uint64_t> release_all;
            {
                std::lock_guard lock(mutex);
                if (closed) break;
                recovery = std::exchange(recover, false);
                ack = std::exchange(received_ack, std::nullopt);
                receipt = std::exchange(received_receipt, std::nullopt);
                inputs = std::exchange(received_inputs, {});
                release_all = std::exchange(received_release_all, std::nullopt);
                answer = visual_answer;
            }
            if (!visual_negotiated && answer) {
                visual_negotiated = true;
                const auto negotiated = negotiate_visual_capabilities(VisualCapabilityOffer{offered_visual}, *answer);
                const auto codec = negotiated_video_codec(negotiated);
                if (codec)
                    stream.use_video(encoder_factory ? encoder_factory
                                                     : WindowsVideoEncoderFactory{[c = *codec](const desktop::VideoSettings& s) {
                                                           return make_default_windows_video_encoder(s, c);
                                                       }},
                                     *codec);
                const bool progressive = (negotiated & visual_capability_progressive) != 0U;
                const bool objects = (negotiated & visual_capability_objects) != 0U;
                const bool coded = (negotiated & visual_capability_coded) != 0U;
                const bool whole = (negotiated & visual_capability_whole_pictures) != 0U;
                if (objects) stream.use_objects();
                else if (progressive) stream.use_progressive();
                if (coded) stream.use_coded();
                if (whole) stream.use_whole_pictures();
                std::cerr << "Windows desktop picture: "
                          << (!codec ? "exact pixels"
                              : *codec == desktop::VideoCodec::hevc ? "hybrid (H.265 and exact pixels)"
                                                                     : "hybrid (H.264 and exact pixels)")
                          << (progressive ? ", progressive patches" : "")
                          << (objects ? ", moved blocks" : "")
                          << (coded ? ", coded batches" : "")
                          << (whole ? ", whole pictures" : "")
                          << '\n';
            }
            // One line every 10 s while pictures go out: how a complaint
            // about the picture is matched to what was sent then.
            if (const auto at = Clock::now(); at >= stats_at) {
                const auto& sent = stream.counters();
                const auto& hybrid = stream.controller().metrics();
                const auto elapsed_ms = std::max<std::int64_t>(1, std::chrono::duration_cast<std::chrono::milliseconds>(
                                                                      at - stats_from).count());
                const auto bytes = sent.video_bytes + sent.exact_bytes;
                platform::windows::debug_log(
                    "sent in " + std::to_string(elapsed_ms / 1000) + " s: video_frames=" +
                    std::to_string(sent.video_frames - stats_video_frames) + " kbps=" +
                    std::to_string((bytes - stats_bytes) * 8U / static_cast<std::uint64_t>(elapsed_ms)) +
                    " blocks=" + std::to_string(hybrid.patch_blocks - stats_blocks) +
                    " exact_pictures=" + std::to_string(hybrid.patch_commits - stats_commits) +
                    " whole=" + std::to_string(hybrid.whole_pictures - stats_whole) +
                    " unfinished=" + std::to_string(hybrid.unfinished_pictures - stats_unfinished) +
                    " mode=" + std::to_string(static_cast<unsigned>(stream.controller().mode())) +
                    " switches=" + std::to_string(hybrid.representation_switches) +
                    " link_kbps=" + std::to_string(hybrid.link_bytes_per_second * 8U / 1000U));
                if (const auto health = visual->health()) {
                    platform::windows::debug_log("picture channel: " + transport::describe(*health, stats_health));
                    stats_health = *health;
                }
                stats_video_frames = sent.video_frames;
                stats_bytes = bytes;
                stats_blocks = hybrid.patch_blocks;
                stats_commits = hybrid.patch_commits;
                stats_whole = hybrid.whole_pictures;
                stats_unfinished = hybrid.unfinished_pictures;
                stats_from = at;
                stats_at = at + 10s;
            }
            if (release_all) stream.note_release_all(*release_all);
            for (const auto& [kind, pressed, at, code] : inputs) stream.note_input(kind, pressed, at, code);
            auto source = capture.capture(first_capture ? 0ms : stream.capture_timeout());
            if (const auto first = std::exchange(first_capture, std::nullopt); !source) source = first;
            const bool first = !stream.started();
            stream.pass(std::move(source), recovery, ack, receipt);
            send_pointer();
            if (first && stream.started()) send_pointer();
        }
        if (ended) {
            // Taken here: the watcher must not cancel the session_end.
            watcher.stop();
            ending = true;
            send_windows_lan_session_end(visual_io, generation, stream.epoch(), ++wire.sequence, *ended);
            std::unique_lock lock(mutex);
            static_cast<void>(changed.wait_for(lock, session_end_linger, [&] { return closed; }));
        }
    } catch (...) {
        watcher.stop();
        stop_reader();
        // Ended by the watcher while a write was blocked.
        if (!ended) ended = watcher.reason();
        // The host had already ended the session (idle, revoked or the host
        // user's Disconnect); only delivering the session_end failed, and the
        // session is over either way.
        if (ended) return *ended;
        if (host_stop.stop_requested()) return host::EndReason::host_disconnect;
        // The reader read session_close and cancelled this side.
        if (viewer_left && !control_error) return host::EndReason::viewer_closed;
        // The reader's failure, such as the Viewer's channel closing, is the
        // cause; this side then only saw its own channel cancelled.
        if (control_error) std::rethrow_exception(control_error);
        // should_end threw while a write was blocked.
        if (const auto error = watcher.error()) std::rethrow_exception(error);
        throw;
    }
    watcher.stop();
    stop_reader();
    {
        const auto& counted = stream.counters();
        const auto& hybrid = stream.controller().metrics();
        std::cerr << "Windows desktop session snapshot_attempts=" << hybrid.snapshot_attempts
                  << " snapshot_cancels=" << hybrid.snapshot_cancels
                  << " rect_transactions=" << hybrid.rect_transactions << " rect_cancels=" << hybrid.rect_cancels
                  << " representation_switches=" << hybrid.representation_switches
                  << " stale_acks=" << hybrid.stale_snapshot_acks << " video_frames=" << counted.video_frames
                  << " keyframes=" << counted.keyframes << " tail_repeats=" << counted.tail_repeats
                  << " dropped_before_idr=" << counted.dropped_before_idr << " video_bytes=" << counted.video_bytes
                  << " exact_bytes=" << counted.exact_bytes << " encoder_restarts=" << counted.encoder_restarts
                  << " encoder_failed=" << counted.encoder_failed
                  << " cursor_messages=" << cursor_messages << " received_acks=" << received_acks;
        // Counts only, never the text.
        if (clipboard)
            std::cerr << " clipboard_sent=" << clipboard->sent << " clipboard_received=" << clipboard->received
                      << " clipboard_failed=" << clipboard->failed;
        std::cerr << '\n';
    }
    if (ended) {
        std::cerr << (*ended == host::EndReason::revoked ? "Windows desktop session ended: device no longer trusted\n"
                      : *ended == host::EndReason::host_disconnect
                          ? "Windows desktop session ended: disconnected on this computer\n"
                      : *ended == host::EndReason::busy
                          ? "Windows desktop session ended: the same device connected again\n"
                          : "Windows desktop session ended without activity\n");
        return *ended;
    }
    if (host_stop.stop_requested()) return host::EndReason::host_disconnect;
    if (control_error) std::rethrow_exception(control_error);
    if (viewer_left) return host::EndReason::viewer_closed;
    throw std::runtime_error("Windows desktop session closed without a reason");
}

// serve_windows_lan_connection with every channel accepted from `listener`.
inline host::EndReason serve_windows_lan_connection(
    platform::windows::SchannelDesktopListener& listener, const DecideAdmission& decide,
    core::CancellationToken host_stop, const std::chrono::milliseconds accept_timeout,
    const std::function<void()>& on_activity,
    const std::function<std::optional<host::EndReason>()>& should_end,
    const WindowsVideoEncoderFactory& encoder_factory = {}, EncoderThreads* const encoder_threads = nullptr) {
    ListenerChannelSource channels(listener);
    return serve_windows_lan_connection(channels, decide, host_stop, accept_timeout, on_activity, should_end,
                                        encoder_factory, encoder_threads);
}

// serve_windows_lan_connection with fixed grants: every connection is served.
inline host::EndReason serve_windows_lan_session(
    platform::windows::SchannelDesktopListener& listener, const SessionGrants grants,
    core::CancellationToken host_stop, const std::chrono::milliseconds accept_timeout,
    const std::function<void()>& on_activity,
    const std::function<std::optional<host::EndReason>()>& should_end) {
    return serve_windows_lan_connection(
        listener, [grants](const transport::PairingTag&, bool) -> WindowsLanAdmission { return grants; },
        host_stop, accept_timeout, on_activity, should_end);
}

// The --host-windows paths (one pairing, no consent): every connection is
// served with today's grants, and a session ends after 15 min without counted
// activity, kept by `policy` across the listener's sessions.
inline host::EndReason serve_paired_windows_lan_session(
    platform::windows::SchannelDesktopListener& listener, const SessionGrants grants,
    core::CancellationToken host_stop, const std::chrono::milliseconds accept_timeout,
    host::SessionPolicy& policy) {
    using Clock = std::chrono::steady_clock;
    bool started = false;
    try {
        const auto reason = serve_windows_lan_connection(
            listener,
            [&](const transport::PairingTag& tag, bool) -> WindowsLanAdmission {
                policy.on_session_start(tag, Clock::now());
                started = true;
                return grants;
            },
            host_stop, accept_timeout, [&] { policy.on_activity(Clock::now()); },
            [&]() -> std::optional<host::EndReason> {
                if (policy.expired(Clock::now())) return host::EndReason::idle;
                return std::nullopt;
            });
        policy.on_session_end(reason, Clock::now());
        return reason;
    } catch (...) {
        // A started session that ended without a reason is an unexpected drop.
        if (started) policy.on_session_lost(Clock::now());
        throw;
    }
}

inline int stream_windows_lan(const platform::windows::SchannelDesktopServerOptions& credentials,
                              const std::string_view bind, const std::uint16_t port,
                              const bool interactive, const bool allow_audio) {
    // One pairing and controllers that send no selector: legacy listener.
    auto legacy = credentials;
    legacy.legacy_no_selector = true;
    platform::windows::SchannelDesktopListener listener(legacy, bind, port);
    std::cerr << "LanPilot Windows host is listening on " << bind << ':' << port << '\n';
    host::SessionPolicy policy;
    static_cast<void>(serve_paired_windows_lan_session(
        listener, {.input = interactive, .audio = allow_audio}, {}, std::chrono::minutes{2}, policy));
    return 0;
}

// Serves one connection from the listener. Probes replace the default.
using ServeWindowsLanConnection = std::function<host::EndReason(
    platform::windows::SchannelDesktopListener&, core::CancellationToken)>;

template<class OpenJournal>
int stream_windows_lan_with_pairing(const bool interactive, const bool allow_audio,
    core::CancellationToken host_stop, OpenJournal open_journal,
    const std::uint16_t status_port,
    const std::function<void(std::string_view, std::uint16_t)>& ready,
    const ServeWindowsLanConnection& serve_one = {}) {
    namespace win = platform::windows;
    namespace e = core::enrollment;
    namespace tcp = platform::enrollment;
    using namespace std::chrono_literals;
    const auto now = [] { return std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now()); };
    const auto saved = [&] {
        auto file = open_journal();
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
        auto file = open_journal();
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
        // The --host-windows path serves its one pairing without a selector
        // until the host service replaces it.
        credentials.legacy_no_selector = true;
        return std::pair{std::move(credentials), std::move(status)};
    };
    auto [credentials, installed] = renew();
    std::string ip;
    for (const auto octet : address) {
        if (!ip.empty()) ip += '.';
        ip += std::to_string(std::to_integer<unsigned>(octet));
    }
    auto status_listener = tcp::listen(address, status_port);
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
                    auto file = open_journal();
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
    if (ready) ready(ip, status_listener->port());
    std::cerr << "LanPilot Windows host is listening on " << ip << ':' << port << '\n';
    auto retry_after = std::chrono::steady_clock::time_point::min();
    // Today's grants, and the 15 min activity expiry, across this listener.
    host::SessionPolicy policy;
    const SessionGrants grants{.input = interactive, .audio = allow_audio};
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
            if (serve_one)
                static_cast<void>(serve_one(desktop_listener, host_stop));
            else
                static_cast<void>(serve_paired_windows_lan_session(desktop_listener, grants, host_stop, 5s, policy));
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

inline int stream_paired_windows_lan(const bool interactive, const bool allow_audio,
                                    core::CancellationToken host_stop = {},
                                    const std::function<void(std::string_view)>& ready = {}) {
    return stream_windows_lan_with_pairing(interactive, allow_audio, host_stop, [] {
        return platform::windows::enrollment_journal(platform::windows::EnrollmentSlot::windows_host);
    }, platform::enrollment::pairing_port, [&](std::string_view ip, std::uint16_t) {
        if (ready) ready(ip);
    });
}

} // namespace rwn::preview

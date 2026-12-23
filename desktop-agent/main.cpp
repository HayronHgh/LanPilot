#include "agent_entry.hpp"
#include "shutdown.hpp"
#include "stdio_shutdown.hpp"
#include "run_audit.hpp"
#include "rwn/core/process_isolation.hpp"
#include "rwn/core/content_hash.hpp"
#include "rwn/desktop/hybrid_visual.hpp"

#if defined(__APPLE__)
#include "rwn/platform/macos/audio_runtime.hpp"
#include "rwn/platform/macos/desktop_runtime.hpp"
#include "rwn/platform/macos/process_identity.hpp"
#include <unistd.h>
#endif

#if defined(_WIN32)
// Winsock before any windows.h; it includes windows_lan_host.hpp.
#include "windows_host_session.hpp"
#include "rwn/platform/windows/audio_runtime.hpp"
#include "rwn/platform/windows/desktop_runtime.hpp"
#include "rwn/platform/windows/host_service.hpp"
#include "rwn/platform/windows/host_install.hpp"
#include <shellapi.h>
#endif

#include <chrono>
#include <algorithm>
#include <atomic>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>
#include <functional>
#include "tls_preview.hpp"

namespace {

#if defined(_WIN32)
// --host-session from a console (development): Ctrl+C or closing the console
// stops it cleanly.
rwn::core::CancellationSource& host_session_stop() {
    static rwn::core::CancellationSource source;
    return source;
}

BOOL WINAPI stop_host_session(DWORD) {
    host_session_stop().request_stop();
    return TRUE;
}
#endif

#if defined(__APPLE__)
rwn::platform::macos::MacosVideoToolboxMode parse_vt_mode(
    const std::string_view value) {
    using enum rwn::platform::macos::MacosVideoToolboxMode;
    if (value == "baseline") return baseline;
    if (value == "low-latency") return low_latency_rate_control;
    if (value == "delay-1") return max_frame_delay_1;
    if (value == "delay-0") return max_frame_delay_0;
    throw std::invalid_argument("invalid VideoToolbox latency mode");
}

std::string_view vt_mode_name(
    const rwn::platform::macos::MacosVideoToolboxMode mode) {
    using enum rwn::platform::macos::MacosVideoToolboxMode;
    switch (mode) {
        case baseline: return "baseline";
        case low_latency_rate_control: return "low-latency";
        case max_frame_delay_1: return "delay-1";
        case max_frame_delay_0: return "delay-0";
    }
    return "unknown";
}
#endif

std::uint32_t parse_u32(
    const std::string_view value, const std::uint32_t minimum,
    const std::uint32_t maximum, const char* field) {
    std::uint32_t parsed{};
    const auto [end, error] = std::from_chars(
        value.data(), value.data() + value.size(), parsed);
    if (error != std::errc{} || end != value.data() + value.size() ||
        parsed < minimum || parsed > maximum) {
        throw std::invalid_argument(std::string("invalid ") + field);
    }
    return parsed;
}

#if defined(__APPLE__)
double percentile_ms(std::vector<double> samples, const double quantile) {
    if (samples.empty()) return 0.0;
    std::ranges::sort(samples);
    const auto index = static_cast<std::size_t>(
        quantile * static_cast<double>(samples.size() - 1U));
    return samples[index];
}

double maximum_ms(const std::vector<double>& samples) {
    return samples.empty()
        ? 0.0
        : *std::ranges::max_element(samples);
}

bool read_stdin_exact(const std::span<std::byte> output,
                      rwn::core::CancellationToken stop, bool standard_input) {
    if (standard_input) return rwn::agent::read_control_fd(STDIN_FILENO, output, stop);
    if (stop.stop_requested()) return false;
    std::cin.read(
        reinterpret_cast<char*>(output.data()),
        static_cast<std::streamsize>(output.size()));
    return !stop.stop_requested() && std::cin.gcount() ==
        static_cast<std::streamsize>(output.size());
}

std::uint64_t monotonic_timestamp_us() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
}
#endif

int stream_preview_stdio(
    const std::uint32_t maximum_width,
    const std::uint32_t maximum_height,
    const std::uint32_t frames_per_second) {
#if defined(__APPLE__)
    rwn::platform::macos::MacosDesktopPermissionBackend permissions;
    if (permissions.status().capture != rwn::desktop::PermissionState::granted) {
        rwn::agent::request_cli_permission(permissions,false);
        std::cerr << "grant Screen Recording to rwn-desktop-agent and retry\n";
        return 2;
    }
    rwn::platform::macos::MacosScreenCaptureBackend capture(
        maximum_width, maximum_height, frames_per_second);
    const auto frame_interval =
        std::chrono::nanoseconds{1'000'000'000 / frames_per_second};
    while (std::cout.good()) {
        const auto started = std::chrono::steady_clock::now();
        const auto captured = capture.capture(std::chrono::seconds{2});
        if (!captured) {
            continue;
        }
        const auto frame = rwn::desktop::fit_preview_frame(
            *captured, maximum_width, maximum_height);
        const auto header = rwn::desktop::encode_preview_frame_header({
            .frame_id = frame.frame_id,
            .captured_at_us = frame.captured_at_us,
            .width = frame.width,
            .height = frame.height,
            .payload_size = static_cast<std::uint32_t>(frame.bgra.size()),
        });
        std::cout.write(
            reinterpret_cast<const char*>(header.data()),
            static_cast<std::streamsize>(header.size()));
        std::cout.write(
            reinterpret_cast<const char*>(frame.bgra.data()),
            static_cast<std::streamsize>(frame.bgra.size()));
        std::cout.flush();
        const auto elapsed = std::chrono::steady_clock::now() - started;
        if (elapsed < frame_interval) {
            std::this_thread::sleep_for(frame_interval - elapsed);
        }
    }
    return 0;
#else
    static_cast<void>(maximum_width);
    static_cast<void>(maximum_height);
    static_cast<void>(frames_per_second);
    std::cerr << "preview server is supported only on macOS\n";
    return 2;
#endif
}

int stream_h264_stdio(
    const std::uint32_t maximum_width,
    const std::uint32_t maximum_height,
    const std::uint32_t frames_per_second,
    const std::uint32_t bitrate_kbps,
    const std::string_view vt_mode_value,
    const bool visual_protocol,
    const bool dirty_analysis,
    const bool visual_trace,
    const bool interactive,
    const bool raw_rect_experimental,
    const bool h264_only_explicit,
    const bool exact_only,
    const std::function<void()>& cancel_network = {},
    const std::function<void(std::span<const std::byte>)>& receive_clipboard = {},
    const rwn::core::CancellationToken process_stop = {}) {
#if defined(__APPLE__)
    rwn::core::CancellationSource stream_stop;
    rwn::core::CancellationCallback process_cancel(process_stop, [&] { stream_stop.request_stop(); });
    const auto stop = stream_stop.token();
    rwn::core::CancellationCallback interrupt_network(stop, [&] { if (cancel_network) cancel_network(); });
    if (stop.stop_requested()) return 0;
    std::unique_ptr<rwn::agent::StoppableOutput> standard_output;
    std::streambuf* original_output{};
    if (!cancel_network) {
        standard_output = std::make_unique<rwn::agent::StoppableOutput>(STDOUT_FILENO, stop);
        original_output = std::cout.rdbuf(standard_output.get());
    }
    rwn::agent::OnExit restore_output([&] { if (original_output) std::cout.rdbuf(original_output); });
    const auto vt_mode = parse_vt_mode(vt_mode_value);
    rwn::agent::observe_stream_endpoint();
    rwn::platform::macos::MacosDesktopPermissionBackend permissions;
    if (permissions.status().capture != rwn::desktop::PermissionState::granted) {
        rwn::agent::request_cli_permission(permissions,false);
        std::cerr << "grant Screen Recording to rwn-desktop-agent and retry\n";
        return 2;
    }
    if (interactive &&
        permissions.status().input != rwn::desktop::PermissionState::granted) {
        rwn::agent::request_cli_permission(permissions,true);
        std::cerr << "grant Accessibility to rwn-desktop-agent and retry\n";
        return 2;
    }
    const rwn::platform::macos::MacosSessionActivity activity;
    const auto session_generation = std::max<std::uint64_t>(
        1U, static_cast<std::uint64_t>(
            std::chrono::steady_clock::now().time_since_epoch().count()));
    std::unique_ptr<rwn::desktop::VisualTraceQueue> trace_queue;
    std::unique_ptr<rwn::desktop::VisualLifecycleTracker> lifecycle;
    if (visual_trace) {
        trace_queue = std::make_unique<rwn::desktop::VisualTraceQueue>();
        lifecycle = std::make_unique<rwn::desktop::VisualLifecycleTracker>(
            rwn::desktop::VisualTraceHost::mac,
            session_generation, trace_queue.get());
    }
    std::unique_ptr<rwn::platform::macos::MacosCursorPositionSampler>
        cursor_sampler;
    std::optional<rwn::desktop::VisualCursorShape> initial_cursor_shape;
    if (interactive && visual_protocol) {
        try {
            cursor_sampler = std::make_unique<
                rwn::platform::macos::MacosCursorPositionSampler>(
                    maximum_width, maximum_height);
            initial_cursor_shape = cursor_sampler->sample_shape();
        } catch (const std::exception& error) {
            std::cerr << "RWN_CURSOR_FALLBACK reason="
                      << error.what() << '\n';
            cursor_sampler.reset();
        }
    }
    const auto independent_cursor = initial_cursor_shape.has_value();
    rwn::platform::macos::MacosScreenCaptureBackend capture(
        maximum_width, maximum_height, frames_per_second,
        lifecycle.get(), !independent_cursor,
        dirty_analysis || (visual_protocol && (interactive || cancel_network) && !h264_only_explicit));
    std::mutex diagnostics_mutex;
    std::atomic_bool stop_trace_writer{};
    std::thread trace_writer;
    rwn::agent::OnExit finish_trace([&] {
        if (trace_queue) trace_queue->close();
        stop_trace_writer.store(true);
        if (trace_writer.joinable()) trace_writer.join();
    });
    if (visual_trace) {
        trace_writer = std::thread([&] {
            while (!stop_trace_writer.load() || trace_queue->size() != 0) {
                auto event = trace_queue->wait_pop(
                    std::chrono::milliseconds{100});
                if (!event) continue;
                std::lock_guard lock(diagnostics_mutex);
                std::cerr << "RWN_VISUAL_TRACE "
                          << rwn::desktop::render_visual_trace_json(*event)
                          << '\n';
            }
        });
    }
    rwn::platform::macos::MacosVideoToolboxEncoder encoder(vt_mode);
    const auto encoder_queue_stats = [&] {
        return exact_only
            ? rwn::platform::macos::MacosEncoderQueueStats{}
            : encoder.queue_stats();
    };
    const rwn::desktop::VideoSettings settings{
        .width = maximum_width,
        .height = maximum_height,
        .frames_per_second = frames_per_second,
        .bitrate_kbps = bitrate_kbps,
        .keyframe_interval = frames_per_second,
    };
    auto metrics_started = std::chrono::steady_clock::now();
    std::mutex capture_metrics_mutex;
    std::vector<double> capture_wait_ms;
    std::vector<double> screen_capture_age_ms;
    std::vector<double> vt_callback_ms;
    std::vector<double> ssh_write_ms;
    std::uint64_t captured_frames{};
    std::uint64_t report_encoded_frames{};
    std::uint64_t report_bytes{};
    bool hardware_active{};
    std::int32_t hardware_query_status{};
    std::int32_t max_frame_delay_status{};
    std::atomic<std::uint64_t> submitted_sequence{};
    std::atomic<std::uint64_t> tail_refresh_submitted{};
    std::atomic<std::uint64_t> representation_epoch{1};
    std::atomic_bool video_submissions_enabled{!exact_only};
    std::atomic_bool video_liveness_enabled{!exact_only};
    std::atomic_bool force_next_idr{};
    std::mutex submission_gate;
    std::mutex snapshot_ack_mutex;
    struct ReceivedSnapshotAck {
        rwn::desktop::FrameCommitAck ack;
        std::uint64_t bytes_received_at_us{};
        std::uint64_t parsed_at_us{};
    };
    std::optional<ReceivedSnapshotAck> received_snapshot_ack;
    std::atomic_bool snapshot_recovery_requested{};
    std::mutex worker_error_mutex;
    std::exception_ptr worker_error;
    std::unique_ptr<rwn::platform::macos::MacosInputBackend> input_backend;
    std::unique_ptr<rwn::desktop::InputReceiver> input_receiver;
    std::atomic_bool control_disconnected{};
    std::atomic_bool input_release_ok{true};
    std::unique_ptr<rwn::agent::InputOwnerAudit> input_audit;
    std::thread input_worker;
    rwn::agent::OnExit finish_input([&] {
        stream_stop.request_stop();
        if (input_worker.joinable()) input_worker.join();
    });
    if (interactive || cancel_network) {
        input_backend =
            std::make_unique<rwn::platform::macos::MacosInputBackend>();
        input_receiver =
            std::make_unique<rwn::desktop::InputReceiver>(*input_backend);
        input_audit=std::make_unique<rwn::agent::InputOwnerAudit>();
        input_worker = std::thread([&] {
            rwn::agent::OnExit close_input_audit([&] {
                static_cast<void>(input_audit->finish_on_owner(*input_receiver));
            });
            try {
                const rwn::core::AuthorizationResult authorization{
                    .principal_matched = true,
                    .workspace_allowed = true,
                    .granted = interactive
                        ? std::set{rwn::core::Capability::desktop_control}
                        : std::set<rwn::core::Capability>{},
                    .denied = {},
                };
                std::uint64_t last_sequence{};
                while (!stop.stop_requested() && std::cin.good()) {
                    std::array<std::byte,
                        rwn::desktop::reverse_control_header_size> wire{};
                    if (!read_stdin_exact(wire, stop, !cancel_network)) break;
                    const auto header =
                        rwn::desktop::decode_reverse_control_header(wire);
                    // session_close, secure_attention and
                    // visual_capabilities are for Windows hosts only (this
                    // host never offers capabilities). It rejects them as it
                    // rejected every unknown type before.
                    if (header.type ==
                            rwn::desktop::ReverseControlType::session_close ||
                        header.type ==
                            rwn::desktop::ReverseControlType::secure_attention ||
                        header.type ==
                            rwn::desktop::ReverseControlType::visual_capabilities) {
                        throw std::invalid_argument(
                            "invalid reverse control header");
                    }
                    if (header.sequence != last_sequence + 1U) {
                        throw std::invalid_argument(
                            "reverse control sequence has a gap");
                    }
                    last_sequence = header.sequence;
                    std::vector<std::byte> payload(header.payload_size);
                    if (!read_stdin_exact(payload, stop, !cancel_network)) {
                        if (stop.stop_requested()) break;
                        throw std::invalid_argument(
                            "truncated reverse control payload");
                    }
                    const auto bytes_received_at_us = monotonic_timestamp_us();
                    rwn::desktop::validate_reverse_control_payload(
                        header, payload);
                    // No old buffered event can reopen input after stop. A stop
                    // racing an in-progress injection is drained by this owner.
                    if (stop.stop_requested()) break;
                    if (!interactive && (header.type == rwn::desktop::ReverseControlType::input_event ||
                        header.type == rwn::desktop::ReverseControlType::release_all_input ||
                        header.type == rwn::desktop::ReverseControlType::keyboard_state))
                        throw std::invalid_argument("view-only TLS session forbids input");
                    const auto release_all = header.type ==
                        rwn::desktop::ReverseControlType::release_all_input;
                    std::optional<rwn::desktop::InputEvent> input_event;
                    auto input_trace_class =
                        rwn::desktop::VisualInputTraceClass::none;
                    if (header.type ==
                        rwn::desktop::ReverseControlType::input_event) {
                        input_event = rwn::desktop::decode_input_event(payload);
                        input_trace_class = input_event->kind ==
                                rwn::desktop::InputKind::pointer_move
                            ? rwn::desktop::VisualInputTraceClass::pointer_latest
                            : rwn::desktop::VisualInputTraceClass::reliable;
                    } else if (release_all) {
                        input_trace_class =
                            rwn::desktop::VisualInputTraceClass::release_all;
                    }
                    const auto record_input = [&] (
                        const rwn::desktop::VisualLifecycleStage stage,
                        const std::uint64_t timestamp) {
                        if (!lifecycle || input_trace_class ==
                                rwn::desktop::VisualInputTraceClass::none) {
                            return;
                        }
                        lifecycle->record(stage, 0, timestamp,
                            rwn::desktop::VisualTraceEvent{
                                .input_correlation_id = header.occurred_at_us,
                                .input_epoch = header.input_epoch,
                                .input_sequence = input_event
                                    ? input_event->sequence : 0,
                                .input_trace_class = input_trace_class,
                            });
                    };
                    record_input(
                        rwn::desktop::VisualLifecycleStage::input_bytes_received,
                        bytes_received_at_us);
                    if (!input_receiver->accept_input_epoch(
                            header.input_epoch, release_all)) {
                        record_input(
                            rwn::desktop::VisualLifecycleStage::input_rejected,
                            monotonic_timestamp_us());
                        continue;
                    }
                    switch (header.type) {
                        case rwn::desktop::ReverseControlType::text_clipboard:
                            if(!interactive || !receive_clipboard)
                                throw std::invalid_argument("clipboard is not authorized for this session");
                            receive_clipboard(payload);
                            break;
                        case rwn::desktop::ReverseControlType::input_event: {
                            const auto reliable = input_event->kind !=
                                rwn::desktop::InputKind::pointer_move;
                            if (input_receiver->receive(
                                    *input_event, reliable, authorization,
                                    monotonic_timestamp_us())) {
                                record_input(
                                    rwn::desktop::VisualLifecycleStage::
                                        input_injected,
                                    monotonic_timestamp_us());
                            } else {
                                record_input(
                                    rwn::desktop::VisualLifecycleStage::
                                        input_rejected,
                                    monotonic_timestamp_us());
                            }
                            break;
                        }
                        case rwn::desktop::ReverseControlType::
                                release_all_input:
                            static_cast<void>(
                                input_receiver->release_all_input());
                            record_input(
                                rwn::desktop::VisualLifecycleStage::
                                    input_release_all,
                                monotonic_timestamp_us());
                            break;
                        case rwn::desktop::ReverseControlType::keyboard_state:
                            static_cast<void>(input_receiver->reconcile_keys(
                                rwn::desktop::decode_keyboard_state(payload),
                                monotonic_timestamp_us()));
                            break;
                        case rwn::desktop::ReverseControlType::session_close:
                        case rwn::desktop::ReverseControlType::secure_attention:
                        case rwn::desktop::ReverseControlType::visual_capabilities:
                            // Rejected right after decoding; never reached.
                            throw std::invalid_argument(
                                "invalid reverse control header");
                        case rwn::desktop::ReverseControlType::ping:
                            if (cancel_network) break; // TLS keepalive must not request a snapshot.
                            [[fallthrough]];
                        case rwn::desktop::ReverseControlType::
                                request_full_snapshot:
                            snapshot_recovery_requested.store(
                                true, std::memory_order_release);
                            break;
                        case rwn::desktop::ReverseControlType::
                                frame_commit_ack: {
                            const auto ack =
                                rwn::desktop::decode_frame_commit_ack(payload);
                            const auto parsed_at_us = monotonic_timestamp_us();
                            if (ack.session_generation != session_generation) {
                                throw std::invalid_argument(
                                    "cross-session framebuffer ACK");
                            }
                            if (lifecycle) {
                                const rwn::desktop::VisualTraceEvent metadata{
                                    .representation_epoch =
                                        ack.representation_epoch,
                                };
                                lifecycle->record(
                                    rwn::desktop::VisualLifecycleStage::
                                        ack_bytes_received,
                                    ack.frame_id, bytes_received_at_us,
                                    metadata);
                                lifecycle->record(
                                    rwn::desktop::VisualLifecycleStage::
                                        ack_parsed,
                                    ack.frame_id, parsed_at_us, metadata);
                            }
                            std::lock_guard lock(snapshot_ack_mutex);
                            received_snapshot_ack = ReceivedSnapshotAck{
                                .ack = ack,
                                .bytes_received_at_us = bytes_received_at_us,
                                .parsed_at_us = parsed_at_us,
                            };
                            break;
                        }
                    }
                    // Backstop for a Viewer that stops confirming held keys.
                    // Confirmed keys are refreshed every keyboard_state message.
                    if (interactive && input_receiver->keyboard_state_seen()) {
                        static_cast<void>(input_receiver->release_stuck_keys(
                            monotonic_timestamp_us(), std::chrono::seconds(5)));
                    }
                }
            } catch (...) {
                if (!stop.stop_requested()) {
                    std::lock_guard lock(worker_error_mutex);
                    worker_error = std::current_exception();
                }
            }
            // Terminal, not a reusable RELEASE_ALL epoch: no buffered input is
            // accepted after this point. Continue releasing after one failure.
            auto receipt = input_receiver->close();
            auto released = receipt.released;
            if (receipt.remaining != 0) {
                receipt = input_receiver->close();
                released += receipt.released;
            }
            input_release_ok.store(receipt.remaining == 0);
            {
                std::lock_guard lock(diagnostics_mutex);
                std::cerr << "RWN_INPUT_DRAIN terminal=1 released="
                    << released
                    << " remaining=" << receipt.remaining << '\n';
            }
            // EOF or failure ends a static session without waiting for video.
            control_disconnected.store(true, std::memory_order_release);
            stream_stop.request_stop();
        });
    }
    std::atomic_bool stop_encoder_worker{};
    std::thread encoder_worker;
    rwn::agent::OnExit finish_encoder([&] {
        stop_encoder_worker.store(true);
        if (!exact_only) encoder.stop_submissions();
        if (encoder_worker.joinable()) encoder_worker.join();
    });
    if (exact_only) {
        std::lock_guard lock(diagnostics_mutex);
        std::cerr << "RWN_EXACT_ONLY codec_encoder=not_started"
                  << " visual_transport=ssh-rwv2\n" << std::flush;
    }
    if (!exact_only) encoder_worker = std::thread([&] {
        try {
            rwn::desktop::VisualTailRefreshBudget tail_refresh;
            while (!stop_encoder_worker.load()) {
                if (!video_submissions_enabled.load(
                        std::memory_order_acquire)) {
                    std::this_thread::sleep_for(std::chrono::milliseconds{1});
                    continue;
                }
                if (!encoder.has_submission_capacity()) {
                    std::this_thread::sleep_for(std::chrono::milliseconds{1});
                    continue;
                }
                const auto started = std::chrono::steady_clock::now();
                const auto sequence = submitted_sequence.load();
                auto tail_repeat = false;
                bool submitted{};
                bool force_keyframe{};
                {
                    std::lock_guard gate(submission_gate);
                    if (!video_submissions_enabled.load(
                            std::memory_order_relaxed)) {
                        continue;
                    }
                    force_keyframe = force_next_idr.load(
                        std::memory_order_relaxed) || sequence == 0 ||
                        sequence % settings.keyframe_interval == 0;
                    submitted = capture.submit_latest(
                        encoder, settings, force_keyframe,
                        representation_epoch.load(std::memory_order_relaxed),
                        std::chrono::milliseconds{5});
                    if (submitted && force_next_idr.load(
                            std::memory_order_relaxed)) {
                        force_next_idr.store(false, std::memory_order_release);
                    }
                }
                if (submitted) {
                    const auto timing = capture.last_timing();
                    if (!timing) {
                        throw std::runtime_error(
                            "fresh capture submission has no timing");
                    }
                    tail_refresh.publish_visual(
                        timing->frame_id,
                        static_cast<std::uint64_t>(
                            std::chrono::duration_cast<std::chrono::microseconds>(
                                std::chrono::steady_clock::now()
                                    .time_since_epoch()).count()));
                } else if (tail_refresh.repeat_due(
                               static_cast<std::uint64_t>(
                                   std::chrono::duration_cast<
                                       std::chrono::microseconds>(
                                       std::chrono::steady_clock::now()
                                           .time_since_epoch()).count()))) {
                    std::lock_guard gate(submission_gate);
                    if (video_submissions_enabled.load(
                            std::memory_order_relaxed)) {
                        force_keyframe = force_next_idr.load(
                            std::memory_order_relaxed) || sequence == 0 ||
                            sequence % settings.keyframe_interval == 0;
                        submitted = capture.submit_tail_repeat(
                            encoder, settings, force_keyframe,
                            representation_epoch.load(
                                std::memory_order_relaxed));
                        if (submitted && force_next_idr.load(
                                std::memory_order_relaxed)) {
                            force_next_idr.store(
                                false, std::memory_order_release);
                        }
                    }
                    if (submitted) {
                        tail_repeat = true;
                        const auto timing = capture.last_timing();
                        if (!timing) {
                            throw std::runtime_error(
                                "tail refresh submission has no timing");
                        }
                        tail_refresh.repeat_completed(timing->frame_id);
                    }
                }
                if (!submitted) {
                    continue;
                }
                submitted_sequence.fetch_add(1);
                if (tail_repeat) {
                    tail_refresh_submitted.fetch_add(
                        1, std::memory_order_relaxed);
                }
                const auto finished = std::chrono::steady_clock::now();
                std::lock_guard lock(capture_metrics_mutex);
                capture_wait_ms.push_back(
                    std::chrono::duration<double, std::milli>(
                        finished - started).count());
                const auto timing = capture.last_timing();
                if (lifecycle && timing) {
                    lifecycle->record(
                        rwn::desktop::VisualLifecycleStage::vt_submit,
                        timing->frame_id,
                        static_cast<std::uint64_t>(
                            std::chrono::duration_cast<std::chrono::microseconds>(
                                std::chrono::steady_clock::now().time_since_epoch())
                                .count()));
                }
                screen_capture_age_ms.push_back(timing
                    ? static_cast<double>(timing->sample_age_us) / 1000.0
                    : 0.0);
                if (!tail_repeat) ++captured_frames;
            }
        } catch (...) {
            if (!stop_encoder_worker.load()) {
                std::lock_guard lock(worker_error_mutex);
                worker_error = std::current_exception();
            }
        }
    });
    std::mutex dirty_metrics_mutex;
    std::vector<double> dirty_analyzer_ms;
    std::vector<double> dirty_16_ratios;
    std::vector<double> dirty_32_ratios;
    std::vector<double> dirty_64_ratios;
    std::optional<rwn::platform::macos::MacosDirtyAnalysisResult>
        latest_dirty_result;
    std::uint64_t analyzed_frames{};
    std::atomic_bool stop_dirty_worker{};
    std::thread dirty_worker;
    const bool snapshot_enabled =
        visual_protocol && (interactive || cancel_network) && !h264_only_explicit;
    std::unique_ptr<
        rwn::platform::macos::MacosMetalDirtyTileAnalyzer> exact_analyzer;
    rwn::agent::OnExit finish_dirty([&] {
        stop_dirty_worker.store(true);
        capture.enable_dirty_analysis(false);
        if (dirty_worker.joinable()) dirty_worker.join();
    });
    if (dirty_analysis || snapshot_enabled) {
        exact_analyzer = std::make_unique<
            rwn::platform::macos::MacosMetalDirtyTileAnalyzer>();
        capture.enable_dirty_analysis(true);
        dirty_worker = std::thread([&] {
            try {
                while (!stop_dirty_worker.load()) {
                    auto result = capture.analyze_latest(
                        *exact_analyzer, std::chrono::milliseconds{100});
                    if (!result || result->baseline_frame || !dirty_analysis) {
                        continue;
                    }
                    std::lock_guard lock(dirty_metrics_mutex);
                    dirty_analyzer_ms.push_back(
                        static_cast<double>(result->analyzer_us) / 1000.0);
                    dirty_16_ratios.push_back(result->tile_16.dirty_ratio);
                    dirty_32_ratios.push_back(result->tile_32.dirty_ratio);
                    dirty_64_ratios.push_back(result->tile_64.dirty_ratio);
                    latest_dirty_result = *result;
                    ++analyzed_frames;
                    if (lifecycle) {
                        lifecycle->record(
                            rwn::desktop::VisualLifecycleStage::metal_analysis,
                            result->frame_id,
                            static_cast<std::uint64_t>(
                                std::chrono::duration_cast<
                                    std::chrono::microseconds>(
                                    std::chrono::steady_clock::now()
                                        .time_since_epoch()).count()),
                            rwn::desktop::VisualTraceEvent{
                                .metal_dirty_tiles =
                                    result->tile_16.dirty_tiles,
                                .metal_dirty_ratio_ppm =
                                    static_cast<std::uint32_t>(std::clamp(
                                        std::llround(
                                            result->tile_16.dirty_ratio *
                                            1'000'000.0),
                                        0LL, 1'000'000LL)),
                            });
                    }
                }
            } catch (...) {
                if (!stop_dirty_worker.load()) {
                    std::lock_guard lock(worker_error_mutex);
                    worker_error = std::current_exception();
                }
            }
        });
    }
    struct PendingCursor {
        rwn::desktop::VisualCursorPosition position;
        std::uint64_t captured_at_us{};
    };
    std::mutex cursor_mutex;
    std::optional<PendingCursor> pending_cursor;
    std::optional<rwn::desktop::VisualCursorShape> pending_cursor_shape =
        initial_cursor_shape;
    std::atomic_uint64_t cursor_produced{};
    std::atomic_uint64_t cursor_replaced{};
    std::atomic_bool stop_cursor_worker{};
    std::thread cursor_worker;
    rwn::agent::OnExit finish_cursor([&] {
        stop_cursor_worker.store(true);
        if (cursor_worker.joinable()) cursor_worker.join();
    });
    if (visual_protocol) {
        cursor_worker = std::thread([&] {
            try {
                if (!cursor_sampler) {
                    cursor_sampler = std::make_unique<
                        rwn::platform::macos::MacosCursorPositionSampler>(
                            maximum_width, maximum_height);
                }
                std::optional<rwn::desktop::VisualCursorPosition> previous;
                auto shape_id = initial_cursor_shape
                    ? initial_cursor_shape->shape_id : 0U;
                while (!stop_cursor_worker.load()) {
                    if (independent_cursor) {
                        if (auto shape = cursor_sampler->sample_shape();
                            shape && shape->shape_id != shape_id) {
                            shape_id = shape->shape_id;
                            std::lock_guard lock(cursor_mutex);
                            pending_cursor_shape = std::move(shape);
                        }
                    }
                    auto current = cursor_sampler->sample();
                    current.shape_id = shape_id;
                    if (!previous || current != *previous) {
                        const auto sampled_at_us = static_cast<std::uint64_t>(
                            std::chrono::duration_cast<std::chrono::microseconds>(
                                std::chrono::steady_clock::now().time_since_epoch())
                                .count());
                        std::lock_guard lock(cursor_mutex);
                        if (pending_cursor) cursor_replaced.fetch_add(1);
                        pending_cursor = PendingCursor{
                            .position = current,
                            .captured_at_us = sampled_at_us,
                        };
                        cursor_produced.fetch_add(1);
                        previous = current;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds{8});
                }
            } catch (...) {
                if (!stop_cursor_worker.load()) {
                    std::lock_guard lock(worker_error_mutex);
                    worker_error = std::current_exception();
                }
            }
        });
    }
    std::atomic_bool stop_visual_watchdog{};
    std::thread visual_watchdog;
    rwn::agent::OnExit finish_watchdog([&] {
        stop_visual_watchdog.store(true);
        if (visual_watchdog.joinable()) visual_watchdog.join();
    });
    if (visual_trace) {
        visual_watchdog = std::thread([&] {
            std::optional<rwn::desktop::VisualLivenessWatchdog> watchdog;
            while (!stop_visual_watchdog.load()) {
                if (!video_liveness_enabled.load(std::memory_order_acquire)) {
                    watchdog.reset();
                    std::this_thread::sleep_for(std::chrono::milliseconds{10});
                    continue;
                }
                if (!watchdog) {
                    watchdog.emplace(
                        rwn::desktop::VisualLifecycleDomain::mac);
                }
                const auto now_us = static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::microseconds>(
                        std::chrono::steady_clock::now().time_since_epoch())
                        .count());
                if (auto event = watchdog->poll(
                        lifecycle->snapshot(), now_us)) {
                    lifecycle->record(
                        event->recovered
                            ? rwn::desktop::VisualLifecycleStage::visual_recovered
                            : rwn::desktop::VisualLifecycleStage::visual_stall,
                        event->frame_id, now_us,
                        rwn::desktop::VisualTraceEvent{
                            .related_stage = event->related_stage,
                            .stalled_us = event->stalled_us,
                        });
                }
                std::this_thread::sleep_for(std::chrono::milliseconds{10});
            }
        });
    }
    std::uint64_t visual_sequence{};
    const auto monotonic_us = [] { return monotonic_timestamp_us(); };
    const auto write_visual_message = [&] (
        const rwn::desktop::VisualMessageType type,
        const std::uint8_t flags,
        const std::uint64_t epoch,
        const std::uint64_t frame_id,
        const std::uint64_t captured_at_us,
        const std::span<const std::byte> payload,
        const bool flush_output = true) {
        const auto header = rwn::desktop::encode_visual_message_header({
            .type = type,
            .flags = flags,
            .payload_size = static_cast<std::uint32_t>(payload.size()),
            .session_generation = session_generation,
            .representation_epoch = epoch,
            .visual_sequence = ++visual_sequence,
            .frame_id = frame_id,
            .captured_at_us = captured_at_us,
        });
        std::cout.write(
            reinterpret_cast<const char*>(header.data()),
            static_cast<std::streamsize>(header.size()));
        std::cout.write(
            reinterpret_cast<const char*>(payload.data()),
            static_cast<std::streamsize>(payload.size()));
        if (flush_output) std::cout.flush();
        report_bytes += header.size() + payload.size();
    };
    // The hybrid representation policy both hosts share
    // (rwn::desktop::HybridVisualController). Here the exact source is the
    // Metal tile analyzer and the video producer the VideoToolbox worker
    // behind the submission gate.
    class MacosHybridVideo final : public rwn::desktop::HybridVideoControl {
    public:
        MacosHybridVideo(
            std::mutex& gate,
            std::atomic_bool& submissions,
            std::atomic_bool& liveness,
            std::atomic_bool& idr,
            std::atomic<std::uint64_t>& epoch,
            rwn::platform::macos::MacosVideoToolboxEncoder& video_encoder,
            std::function<rwn::platform::macos::MacosEncoderQueueStats()> stats,
            const bool exact_only_stream)
            : gate_(gate), submissions_(submissions), liveness_(liveness),
              idr_(idr), epoch_(epoch), encoder_(video_encoder),
              stats_(std::move(stats)), exact_only_(exact_only_stream) {}
        void lock() override { gate_.lock(); }
        void unlock() override { gate_.unlock(); }
        void set_submissions_enabled(const bool enabled) override {
            submissions_.store(enabled, std::memory_order_release);
        }
        void set_liveness_enabled(const bool enabled) override {
            liveness_.store(enabled, std::memory_order_release);
        }
        void force_next_idr() override {
            idr_.store(true, std::memory_order_release);
        }
        void publish_epoch(const std::uint64_t epoch) override {
            epoch_.store(epoch, std::memory_order_release);
            if (!exact_only_) encoder_.discard_before_epoch(epoch);
        }
        [[nodiscard]] rwn::desktop::HybridEncoderQueue queue() const override {
            const auto stats = stats_();
            return {
                .in_flight_current =
                    static_cast<std::uint64_t>(stats.in_flight_current),
                .encoded_queue_current =
                    static_cast<std::uint64_t>(stats.encoded_queue_current),
                .stale_epoch_drops = stats.stale_epoch_drops,
            };
        }

    private:
        std::mutex& gate_;
        std::atomic_bool& submissions_;
        std::atomic_bool& liveness_;
        std::atomic_bool& idr_;
        std::atomic<std::uint64_t>& epoch_;
        rwn::platform::macos::MacosVideoToolboxEncoder& encoder_;
        std::function<rwn::platform::macos::MacosEncoderQueueStats()> stats_;
        bool exact_only_;
    } hybrid_video(
        submission_gate, video_submissions_enabled, video_liveness_enabled,
        force_next_idr, representation_epoch, encoder, encoder_queue_stats,
        exact_only);
    class MacosHybridWire final : public rwn::desktop::HybridVisualWire {
    public:
        explicit MacosHybridWire(std::function<void(
            rwn::desktop::VisualMessageType, std::uint8_t, std::uint64_t,
            std::uint64_t, std::uint64_t, std::span<const std::byte>, bool)>
                write_message)
            : write_message_(std::move(write_message)) {}
        void write(
            const rwn::desktop::VisualMessageType type,
            const std::uint8_t flags,
            const std::uint64_t epoch,
            const std::uint64_t frame_id,
            const std::uint64_t captured_at_us,
            const std::span<const std::byte> payload,
            const bool flush_output) override {
            write_message_(type, flags, epoch, frame_id, captured_at_us,
                           payload, flush_output);
        }
        void flush() override { std::cout.flush(); }

    private:
        std::function<void(
            rwn::desktop::VisualMessageType, std::uint8_t, std::uint64_t,
            std::uint64_t, std::uint64_t, std::span<const std::byte>, bool)>
            write_message_;
    } hybrid_wire(write_visual_message);
    rwn::desktop::HybridVisualController hybrid(
        rwn::desktop::HybridVisualPolicy::defaults(
            exact_only, raw_rect_experimental),
        session_generation, representation_epoch.load(),
        rwn::desktop::HybridVisualPorts{
            .source = exact_analyzer.get(),
            .video = &hybrid_video,
            .wire = &hybrid_wire,
            .now_us = [] { return monotonic_timestamp_us(); },
            .lifecycle = lifecycle.get(),
            .report = [&diagnostics_mutex](
                const rwn::desktop::HybridReportKind kind,
                const std::string_view line) {
                std::lock_guard lock(diagnostics_mutex);
                if (kind == rwn::desktop::HybridReportKind::snapshot_event) {
                    std::cerr << std::fixed << std::setprecision(3);
                }
                std::cerr << line << std::flush;
            },
        });
    std::uint64_t cursor_sent{};
    std::uint64_t report_cursor_sent{};
    hybrid.trace_state(
        rwn::desktop::VisualFallbackReason::none, 0,
        representation_epoch.load(), monotonic_us());
    auto last_replaced_frames = capture.replaced_frame_count();
    auto last_queue_stats = encoder_queue_stats();
    while (!stop.stop_requested() && std::cout.good() &&
           !control_disconnected.load(std::memory_order_acquire)) {
        {
            std::lock_guard lock(worker_error_mutex);
            if (worker_error) std::rethrow_exception(worker_error);
        }
        if (snapshot_enabled) {
            const auto recovery = snapshot_recovery_requested.exchange(
                false, std::memory_order_acq_rel);
            std::optional<ReceivedSnapshotAck> received_ack;
            {
                std::lock_guard lock(snapshot_ack_mutex);
                received_ack.swap(received_snapshot_ack);
            }
            if (!hybrid.step(recovery, received_ack
                    ? std::optional<rwn::desktop::FrameCommitAck>{
                          received_ack->ack}
                    : std::nullopt)) {
                continue;
            }
        }
        if (visual_protocol) {
            std::optional<PendingCursor> cursor;
            std::optional<rwn::desktop::VisualCursorShape> cursor_shape;
            {
                std::lock_guard lock(cursor_mutex);
                cursor.swap(pending_cursor);
                cursor_shape.swap(pending_cursor_shape);
            }
            if (cursor_shape) {
                const auto sampled_at_us = static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::microseconds>(
                        std::chrono::steady_clock::now().time_since_epoch())
                        .count());
                const auto payload =
                    rwn::desktop::encode_visual_cursor_shape(*cursor_shape);
                const auto header =
                    rwn::desktop::encode_visual_message_header({
                        .type = rwn::desktop::VisualMessageType::cursor_shape,
                        .payload_size =
                            static_cast<std::uint32_t>(payload.size()),
                        .session_generation = session_generation,
                        .representation_epoch = representation_epoch.load(),
                        .visual_sequence = ++visual_sequence,
                        .captured_at_us = sampled_at_us,
                    });
                std::cout.write(
                    reinterpret_cast<const char*>(header.data()),
                    static_cast<std::streamsize>(header.size()));
                std::cout.write(
                    reinterpret_cast<const char*>(payload.data()),
                    static_cast<std::streamsize>(payload.size()));
                std::cout.flush();
                report_bytes += header.size() + payload.size();
            }
            if (cursor) {
                const auto payload =
                    rwn::desktop::encode_visual_cursor_position(
                        cursor->position);
                const auto header =
                    rwn::desktop::encode_visual_message_header({
                        .type = rwn::desktop::VisualMessageType::cursor_position,
                        .payload_size =
                            static_cast<std::uint32_t>(payload.size()),
                        .session_generation = session_generation,
                        .representation_epoch = representation_epoch.load(),
                        .visual_sequence = ++visual_sequence,
                        .captured_at_us = cursor->captured_at_us,
                    });
                std::cout.write(
                    reinterpret_cast<const char*>(header.data()),
                    static_cast<std::streamsize>(header.size()));
                std::cout.write(
                    reinterpret_cast<const char*>(payload.data()),
                    static_cast<std::streamsize>(payload.size()));
                std::cout.flush();
                ++cursor_sent;
                ++report_cursor_sent;
                report_bytes += header.size() + payload.size();
            }
        }
        const auto encoded_wait = snapshot_enabled &&
                (hybrid.mode() == rwn::desktop::HybridVisualMode::sending ||
                 hybrid.mode() == rwn::desktop::HybridVisualMode::awaiting_ack ||
                 hybrid.mode() == rwn::desktop::HybridVisualMode::exact ||
                 hybrid.mode() ==
                     rwn::desktop::HybridVisualMode::awaiting_rect_ack)
            ? std::chrono::milliseconds{1}
            : visual_protocol ? std::chrono::milliseconds{5}
                              : std::chrono::milliseconds{200};
        auto frame = exact_only
            ? std::optional<rwn::desktop::VideoFrame>{}
            : encoder.next_encoded(encoded_wait);
        if (exact_only) {
            std::this_thread::sleep_for(std::chrono::milliseconds{1});
        }
        const auto encoded_at = std::chrono::steady_clock::now();
        if (!frame) {
            // While quiescing, the snapshot starts once the encoder drained.
            if (snapshot_enabled) hybrid.video_idle();
            continue;
        }
        if (frame->representation_epoch != representation_epoch.load()) {
            hybrid.note_stale_video_frame();
            continue;
        }
        if (lifecycle) {
            lifecycle->record(
                rwn::desktop::VisualLifecycleStage::vt_output,
                frame->frame_id,
                static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::microseconds>(
                        encoded_at.time_since_epoch()).count()));
        }
        if (const auto timing = encoder.last_timing()) {
            vt_callback_ms.push_back(
                static_cast<double>(timing->submit_to_callback_us) / 1000.0);
            hardware_active = timing->hardware_active;
            hardware_query_status = timing->hardware_query_status;
            max_frame_delay_status = timing->max_frame_delay_status;
        }
        ++report_encoded_frames;
        std::vector<std::byte> payload;
        std::vector<std::byte> header;
        if (visual_protocol) {
            payload = rwn::desktop::encode_visual_h264_access_unit({
                .width = frame->width,
                .height = frame->height,
                .encoded = frame->encoded,
            });
            header = rwn::desktop::encode_visual_message_header({
                .type = rwn::desktop::VisualMessageType::h264_access_unit,
                .flags = static_cast<std::uint8_t>(
                    rwn::desktop::visual_flag_frame_final |
                    (frame->keyframe
                        ? rwn::desktop::visual_flag_keyframe : 0U)),
                .payload_size = static_cast<std::uint32_t>(payload.size()),
                .session_generation = session_generation,
                .representation_epoch = frame->representation_epoch,
                .visual_sequence = ++visual_sequence,
                .frame_id = frame->frame_id,
                .captured_at_us = frame->captured_at_us,
            });
        } else {
            payload = frame->encoded;
            header = rwn::desktop::encode_encoded_preview_frame_header({
                .frame_id = frame->frame_id,
                .captured_at_us = frame->captured_at_us,
                .width = frame->width,
                .height = frame->height,
                .payload_size =
                    static_cast<std::uint32_t>(payload.size()),
                .keyframe = frame->keyframe,
            });
        }
        const auto ssh_write_started = std::chrono::steady_clock::now();
        std::cout.write(
            reinterpret_cast<const char*>(header.data()),
            static_cast<std::streamsize>(header.size()));
        std::cout.write(
            reinterpret_cast<const char*>(payload.data()),
            static_cast<std::streamsize>(payload.size()));
        std::cout.flush();
        const auto ssh_write_finished = std::chrono::steady_clock::now();
        if (lifecycle && std::cout.good()) {
            lifecycle->record(
                rwn::desktop::VisualLifecycleStage::wire_write_complete,
                frame->frame_id,
                static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::microseconds>(
                        ssh_write_finished.time_since_epoch()).count()),
                rwn::desktop::VisualTraceEvent{
                    .representation_epoch = frame->representation_epoch,
                    .stage_duration_us = static_cast<std::uint64_t>(
                        std::chrono::duration_cast<std::chrono::microseconds>(
                            ssh_write_finished - ssh_write_started).count()),
                    .payload_bytes = payload.size(),
                });
        }
        ssh_write_ms.push_back(
            std::chrono::duration<double, std::milli>(
                ssh_write_finished - ssh_write_started).count());
        report_bytes += header.size() + payload.size();
        const auto metrics_elapsed = encoded_at - metrics_started;
        if (metrics_elapsed >= std::chrono::seconds{1}) {
            const auto seconds =
                std::chrono::duration<double>(metrics_elapsed).count();
            std::vector<double> report_capture_wait_ms;
            std::vector<double> report_screen_capture_age_ms;
            std::uint64_t report_captured_frames{};
            {
                std::lock_guard lock(capture_metrics_mutex);
                report_capture_wait_ms.swap(capture_wait_ms);
                report_screen_capture_age_ms.swap(screen_capture_age_ms);
                report_captured_frames = std::exchange(captured_frames, 0);
            }
            std::vector<double> report_dirty_analyzer_ms;
            std::vector<double> report_dirty_16_ratios;
            std::vector<double> report_dirty_32_ratios;
            std::vector<double> report_dirty_64_ratios;
            std::optional<rwn::platform::macos::MacosDirtyAnalysisResult>
                report_latest_dirty;
            std::uint64_t report_analyzed_frames{};
            {
                std::lock_guard lock(dirty_metrics_mutex);
                report_dirty_analyzer_ms.swap(dirty_analyzer_ms);
                report_dirty_16_ratios.swap(dirty_16_ratios);
                report_dirty_32_ratios.swap(dirty_32_ratios);
                report_dirty_64_ratios.swap(dirty_64_ratios);
                report_latest_dirty = latest_dirty_result;
                report_analyzed_frames = std::exchange(analyzed_frames, 0);
            }
            const auto replaced_frames = capture.replaced_frame_count();
            const auto raw_replacements =
                replaced_frames - last_replaced_frames;
            last_replaced_frames = replaced_frames;
            const auto queue_stats = encoder_queue_stats();
            const auto submitted_since_report =
                queue_stats.submitted_frames - last_queue_stats.submitted_frames;
            const auto completed_since_report =
                queue_stats.completed_frames - last_queue_stats.completed_frames;
            const auto lifecycle_snapshot = lifecycle
                ? lifecycle->snapshot()
                : rwn::desktop::VisualLifecycleSnapshot{};
            const auto& hybrid_metrics = hybrid.metrics();
            const auto residency_now_us = monotonic_us();
            const auto total_rect_residency_us =
                hybrid_metrics.rect_residency_accumulated_us +
                (hybrid_metrics.rect_residency_started_at_us == 0 ? 0U :
                    residency_now_us - hybrid_metrics.rect_residency_started_at_us);
            const auto residency_elapsed_us =
                residency_now_us - hybrid_metrics.metrics_started_at_us;
            const auto exact_residency_ratio = residency_elapsed_us == 0
                ? 0.0
                : static_cast<double>(total_rect_residency_us) /
                    static_cast<double>(residency_elapsed_us);
            std::lock_guard diagnostics_lock(diagnostics_mutex);
            std::cerr
                << std::fixed << std::setprecision(3)
                << "RWN_METRICS host capture_fps="
                << static_cast<double>(
                       report_captured_frames + raw_replacements) / seconds
                << " submit_fps="
                << static_cast<double>(submitted_since_report) / seconds
                << " encode_fps="
                << static_cast<double>(completed_since_report) / seconds
                << " capture_wait_p50_ms="
                << percentile_ms(report_capture_wait_ms, 0.50)
                << " capture_wait_p95_ms="
                << percentile_ms(report_capture_wait_ms, 0.95)
                << " sc_age_p50_ms="
                << percentile_ms(report_screen_capture_age_ms, 0.50)
                << " sc_age_p95_ms="
                << percentile_ms(report_screen_capture_age_ms, 0.95)
                << " sc_age_max_ms="
                << maximum_ms(report_screen_capture_age_ms)
                << " bgra_copy_p50_ms=0.000"
                << " bgra_copy_p95_ms=0.000"
                << " bgra_copy_max_ms=0.000"
                << " bgra_copy_removed=1"
                << " vt_callback_p50_ms="
                << percentile_ms(vt_callback_ms, 0.50)
                << " vt_callback_p95_ms="
                << percentile_ms(vt_callback_ms, 0.95)
                << " vt_callback_max_ms=" << maximum_ms(vt_callback_ms)
                << " ssh_write_p50_ms="
                << percentile_ms(ssh_write_ms, 0.50)
                << " ssh_write_p95_ms="
                << percentile_ms(ssh_write_ms, 0.95)
                << " ssh_write_max_ms=" << maximum_ms(ssh_write_ms)
                << " bytes_per_write="
                << (report_encoded_frames == 0 ? 0 :
                    report_bytes / report_encoded_frames)
                << " vt_mode=" << vt_mode_name(vt_mode)
                << " vt_hardware=" << hardware_active
                << " vt_hardware_query_status=" << hardware_query_status
                << " max_delay_status=" << max_frame_delay_status
                << " raw_pending=0/1"
                << " vt_inflight=" << queue_stats.in_flight_current
                << " vt_inflight_max=" << queue_stats.in_flight_max
                << " encoded_queue=" << queue_stats.encoded_queue_current
                << " encoded_queue_max=" << queue_stats.encoded_queue_max
                << " encoded_queue_overruns="
                << queue_stats.encoded_queue_overruns
                << " vt_stale_epoch_drops="
                << queue_stats.stale_epoch_drops
                << " representation_epoch="
                << representation_epoch.load()
                << " hybrid_snapshot_mode="
                << static_cast<unsigned>(hybrid.mode())
                << " snapshot_source_frame=" << hybrid.snapshot_frame_id()
                << " snapshot_bytes=" << hybrid_metrics.snapshot_bytes
                << " snapshot_chunks=" << hybrid_metrics.snapshot_chunks
                << " snapshot_attempts=" << hybrid_metrics.snapshot_attempts
                << " snapshot_cancels=" << hybrid_metrics.snapshot_cancels
                << " snapshot_cooldown_entries="
                << hybrid_metrics.snapshot_cooldown_entries
                << " snapshot_cooldown_remaining_ms="
                << (residency_now_us >= hybrid_metrics.snapshot_reentry_not_before_us
                    ? 0.0
                    : static_cast<double>(
                        hybrid_metrics.snapshot_reentry_not_before_us - residency_now_us) /
                        1000.0)
                << " snapshot_attempts_per_min="
                << (residency_elapsed_us == 0 ? 0.0 :
                    static_cast<double>(hybrid_metrics.snapshot_attempts) * 60'000'000.0 /
                    static_cast<double>(residency_elapsed_us))
                << " snapshot_stale_acks=" << hybrid_metrics.stale_snapshot_acks
                << " snapshot_readback_p95_ms="
                << percentile_ms(hybrid_metrics.snapshot_readback_ms, 0.95)
                << " snapshot_wire_p95_ms="
                << percentile_ms(hybrid_metrics.snapshot_wire_ms, 0.95)
                << " snapshot_ack_p95_ms="
                << percentile_ms(hybrid_metrics.snapshot_ack_ms, 0.95)
                << " snapshot_quiet_exact_p95_ms="
                << percentile_ms(hybrid_metrics.snapshot_quiet_to_exact_ms, 0.95)
                << " raw_rect_experimental=" << raw_rect_experimental
                << " rect_transactions=" << hybrid_metrics.rect_transactions
                << " rect_cancels=" << hybrid_metrics.rect_cancels
                << " rect_bytes=" << hybrid_metrics.rect_bytes
                << " rect_superseded_sources=" << hybrid_metrics.rect_superseded_sources
                << " rect_compare_p95_ms="
                << percentile_ms(hybrid_metrics.rect_compare_ms, 0.95)
                << " rect_readback_p95_ms="
                << percentile_ms(hybrid_metrics.rect_readback_ms, 0.95)
                << " rect_wire_p95_ms="
                << percentile_ms(hybrid_metrics.rect_wire_ms, 0.95)
                << " rect_ack_p95_ms="
                << percentile_ms(hybrid_metrics.rect_ack_ms, 0.95)
                << " exact_residency_ratio=" << exact_residency_ratio
                << " representation_switches_per_min="
                << (residency_elapsed_us == 0 ? 0.0 :
                    static_cast<double>(hybrid_metrics.representation_switches) *
                    60'000'000.0 /
                    static_cast<double>(residency_elapsed_us))
                << " visual_protocol=" << visual_protocol
                << " cursor_produced=" << cursor_produced.load()
                << " cursor_sent=" << cursor_sent
                << " cursor_sent_fps="
                << static_cast<double>(report_cursor_sent) / seconds
                << " cursor_replaced=" << cursor_replaced.load()
                << " trace_enabled=" << visual_trace
                << " trace_dropped="
                << (lifecycle ? lifecycle->trace_dropped() : 0)
                << " tail_refresh_submitted="
                << tail_refresh_submitted.load(std::memory_order_relaxed)
                << " source_generation="
                << lifecycle_snapshot.source_generation
                << " published_generation="
                << lifecycle_snapshot.published_generation
                << " submitted_generation="
                << lifecycle_snapshot.submitted_generation
                << " encoded_generation="
                << lifecycle_snapshot.encoded_generation
                << " written_generation="
                << lifecycle_snapshot.written_generation
                << " dirty_analyzer=" << dirty_analysis
                << " dirty_analysis_fps="
                << static_cast<double>(report_analyzed_frames) / seconds
                << " dirty_analyzer_p50_ms="
                << percentile_ms(report_dirty_analyzer_ms, 0.50)
                << " dirty_analyzer_p95_ms="
                << percentile_ms(report_dirty_analyzer_ms, 0.95)
                << " dirty16_ratio_p50="
                << percentile_ms(report_dirty_16_ratios, 0.50)
                << " dirty16_ratio_p95="
                << percentile_ms(report_dirty_16_ratios, 0.95)
                << " dirty32_ratio_p50="
                << percentile_ms(report_dirty_32_ratios, 0.50)
                << " dirty32_ratio_p95="
                << percentile_ms(report_dirty_32_ratios, 0.95)
                << " dirty64_ratio_p50="
                << percentile_ms(report_dirty_64_ratios, 0.50)
                << " dirty64_ratio_p95="
                << percentile_ms(report_dirty_64_ratios, 0.95)
                << " dirty16_tiles="
                << (report_latest_dirty
                    ? report_latest_dirty->tile_16.dirty_tiles : 0)
                << " dirty16_rects="
                << (report_latest_dirty
                    ? report_latest_dirty->tile_16.merged_rectangles : 0)
                << " dirty32_tiles="
                << (report_latest_dirty
                    ? report_latest_dirty->tile_32.dirty_tiles : 0)
                << " dirty32_rects="
                << (report_latest_dirty
                    ? report_latest_dirty->tile_32.merged_rectangles : 0)
                << " dirty64_tiles="
                << (report_latest_dirty
                    ? report_latest_dirty->tile_64.dirty_tiles : 0)
                << " dirty64_rects="
                << (report_latest_dirty
                    ? report_latest_dirty->tile_64.merged_rectangles : 0)
                << " dirty_analysis_replaced="
                << capture.replaced_analysis_frame_count()
                << " sc_fps=" << frames_per_second
                << " sc_queue_depth=5"
                << " dropped_raw_stale=" << raw_replacements
                << " network_mbps="
                << static_cast<double>(report_bytes) * 8.0 /
                       seconds / 1'000'000.0
                << '\n' << std::flush;
            metrics_started = encoded_at;
            vt_callback_ms.clear();
            ssh_write_ms.clear();
            report_encoded_frames = 0;
            report_cursor_sent = 0;
            report_bytes = 0;
            hybrid.reset_interval_metrics();
            last_queue_stats = queue_stats;
        }
    }
    finish_input.run();
    finish_encoder.run();
    finish_dirty.run();
    finish_cursor.run();
    finish_watchdog.run();
    finish_trace.run();
    if (!input_release_ok.load()) return 74;
    if (worker_error) std::rethrow_exception(worker_error);
    return 0;
#else
    static_cast<void>(maximum_width);
    static_cast<void>(maximum_height);
    static_cast<void>(frames_per_second);
    static_cast<void>(bitrate_kbps);
    static_cast<void>(vt_mode_value);
    static_cast<void>(visual_protocol);
    static_cast<void>(dirty_analysis);
    static_cast<void>(visual_trace);
    static_cast<void>(interactive);
    static_cast<void>(raw_rect_experimental);
    static_cast<void>(h264_only_explicit);
    static_cast<void>(exact_only);
    static_cast<void>(cancel_network);
    static_cast<void>(receive_clipboard);
    static_cast<void>(process_stop);
    std::cerr << "H.264 preview server is supported only on macOS\n";
    return 2;
#endif
}

int probe_desktop_runtime() {
    using enum rwn::desktop::PermissionState;
#if defined(_WIN32)
    rwn::platform::windows::WindowsDesktopPermissionBackend permissions;
    const auto status = permissions.status();
    if (status.capture != granted || status.input != granted) {
        std::cerr << "desktop permissions are unavailable\n";
        return 2;
    }
    const auto h264 = rwn::platform::windows::probe_h264_capabilities();
    std::cout << "capture=DXGI h264_hw_encoder=" << h264.hardware_encoder
              << " h264_hw_decoder=" << h264.hardware_decoder << '\n';
    rwn::platform::windows::WindowsDesktopCaptureBackend capture;
    const auto frame = capture.capture(std::chrono::seconds{2});
    if (!frame) {
        std::cerr << "desktop capture timed out without a changed frame\n";
        return 3;
    }
    std::cout << "frame width=" << frame->width
              << " height=" << frame->height
              << " bgra_bytes=" << frame->bgra.size() << '\n';
    return h264.hardware_encoder && h264.hardware_decoder ? 0 : 4;
#elif defined(__APPLE__)
    rwn::platform::macos::MacosDesktopPermissionBackend permissions;
    const auto status = permissions.status();
    if (status.capture != granted || status.input != granted) {
        std::cerr << "grant Screen Recording and Accessibility to rwn-desktop-agent\n";
        return 2;
    }
    rwn::platform::macos::MacosScreenCaptureBackend capture;
    rwn::platform::macos::MacosVideoToolboxEncoder encoder;
    const auto raw = capture.capture(std::chrono::seconds{2});
    if (!raw) {
        std::cerr << "ScreenCaptureKit timed out\n";
        return 3;
    }
    const auto encoded = encoder.encode(*raw, {}, true);
    std::cout << "capture=ScreenCaptureKit encoder=VideoToolbox width="
              << encoded.width << " height=" << encoded.height
              << " h264_bytes=" << encoded.encoded.size()
              << " keyframe=" << encoded.keyframe << '\n';
    return encoded.keyframe ? 0 : 4;
#else
    std::cerr << "desktop probe is supported only on Windows and macOS\n";
    return 2;
#endif
}

int probe_cursor_shape_runtime() {
#if defined(__APPLE__)
    rwn::platform::macos::MacosCursorPositionSampler sampler(1920, 1080);
    const auto shape = sampler.sample_shape();
    if (!shape) {
        std::cerr << "cursor shape is unavailable; embedded fallback required\n";
        return 2;
    }
    std::uint64_t alpha_top{};
    std::uint64_t alpha_bottom{};
    std::uint64_t alpha_weight{};
    std::uint64_t alpha_weighted_y{};
    for (std::uint16_t y = 0; y < shape->height; ++y) {
        for (std::uint16_t x = 0; x < shape->width; ++x) {
            const auto offset =
                (static_cast<std::size_t>(y) * shape->width + x) * 4U;
            const auto alpha = std::to_integer<std::uint8_t>(
                shape->bgra[offset + 3U]);
            alpha_weight += alpha;
            alpha_weighted_y += static_cast<std::uint64_t>(alpha) * y;
            if (y < shape->height / 2U) {
                alpha_top += alpha;
            } else {
                alpha_bottom += alpha;
            }
        }
    }
    std::cout << "cursor_shape=public-sdk"
              << " shape_id=" << shape->shape_id
              << " width=" << shape->width
              << " height=" << shape->height
              << " hotspot=" << shape->hotspot_x << ',' << shape->hotspot_y
              << " bgra_bytes=" << shape->bgra.size()
              << " alpha_top=" << alpha_top
              << " alpha_bottom=" << alpha_bottom
              << " alpha_centroid_y="
              << (alpha_weight == 0 ? 0 : alpha_weighted_y / alpha_weight)
              << '\n';
    return 0;
#else
    std::cerr << "cursor shape probe is supported only on macOS\n";
    return 2;
#endif
}

int probe_audio_runtime(
    const std::optional<std::filesystem::path>& opus_library) {
#if defined(_WIN32)
    rwn::platform::windows::WindowsAudioLoopbackCapture capture;
    rwn::platform::windows::WindowsAudioPlayback playback;
    const rwn::audio::PcmFrame silence{
        .sample_rate = rwn::audio::opus_sample_rate,
        .channels = rwn::audio::opus_channels,
        .samples_per_channel = rwn::audio::opus_frame_samples,
        .interleaved_samples = std::vector<std::int16_t>(
            rwn::audio::opus_channels * rwn::audio::opus_frame_samples),
    };
    playback.play(silence, std::chrono::seconds{2});
    const auto captured = capture.capture(std::chrono::seconds{2});
    if (!captured) {
        std::cerr << "WASAPI loopback timed out\n";
        return 3;
    }
    std::cout << "capture=WASAPI-loopback playback=WASAPI-render"
              << " sample_rate=" << captured->frame.sample_rate
              << " channels=" << captured->frame.channels
              << " samples=" << captured->frame.samples_per_channel;
    if (opus_library) {
        rwn::audio::DynamicOpusCodec codec(*opus_library);
        const auto encoded = codec.encode(captured->frame);
        const auto decoded = codec.decode({
            .sequence = 1,
            .captured_at_us = captured->captured_at_us,
            .sample_rate = captured->frame.sample_rate,
            .channels = captured->frame.channels,
            .samples_per_channel = captured->frame.samples_per_channel,
            .opus = encoded,
        });
        const auto plc = codec.conceal_loss(
            captured->frame.samples_per_channel);
        std::cout << " opus_bytes=" << encoded.size()
                  << " decoded_samples=" << decoded.samples_per_channel
                  << " plc_samples=" << plc.samples_per_channel;
    }
    std::cout << '\n';
    return 0;
#elif defined(__APPLE__)
    rwn::platform::macos::MacosSystemAudioCapture capture;
    rwn::platform::macos::MacosAudioPlayback playback;
    const rwn::audio::PcmFrame silence{
        .sample_rate = rwn::audio::opus_sample_rate,
        .channels = rwn::audio::opus_channels,
        .samples_per_channel = rwn::audio::opus_frame_samples,
        .interleaved_samples = std::vector<std::int16_t>(
            rwn::audio::opus_channels * rwn::audio::opus_frame_samples),
    };
    playback.play(silence, std::chrono::seconds{2});
    const auto captured = capture.capture(std::chrono::seconds{2});
    if (!captured) {
        std::cerr << "ScreenCaptureKit system audio timed out\n";
        return 3;
    }
    std::cout << "capture=ScreenCaptureKit-audio playback=AudioQueue"
              << " sample_rate=" << captured->frame.sample_rate
              << " channels=" << captured->frame.channels
              << " samples=" << captured->frame.samples_per_channel;
    if (opus_library) {
        rwn::audio::DynamicOpusCodec codec(*opus_library);
        const auto encoded = codec.encode(captured->frame);
        const auto decoded = codec.decode({
            .sequence = 1,
            .captured_at_us = captured->captured_at_us,
            .sample_rate = captured->frame.sample_rate,
            .channels = captured->frame.channels,
            .samples_per_channel = captured->frame.samples_per_channel,
            .opus = encoded,
        });
        const auto plc = codec.conceal_loss(
            captured->frame.samples_per_channel);
        std::cout << " opus_bytes=" << encoded.size()
                  << " decoded_samples=" << decoded.samples_per_channel
                  << " plc_samples=" << plc.samples_per_channel;
    }
    std::cout << '\n';
    return 0;
#else
    static_cast<void>(opus_library);
    std::cerr << "audio runtime probe is currently implemented on Windows\n";
    return 2;
#endif
}

}  // namespace

int rwn::agent::run(const int argc, char** argv,const std::function<std::vector<std::byte>()>& native_client_status,
    const std::vector<std::byte>& native_root,rwn::core::CancellationToken credential_rollover) {
#if !defined(__APPLE__)
    (void)native_client_status;
    (void)native_root;(void)credential_rollover;
#endif
    try {
#if defined(__APPLE__)
        rwn::platform::macos::require_process_identity(
            rwn::core::ProcessRole::desktop_agent);
#endif
        if (argc == 3 && (std::string_view(argv[1]) == "--check-tls-identity" ||
                          std::string_view(argv[1]) == "--authorize-tls-identity")) {
#if defined(__APPLE__)
            const bool interactive = std::string_view(argv[1]) == "--authorize-tls-identity";
            if (interactive)
                std::cerr << "Approve this LanPilot agent in the native Keychain dialog, or cancel. No network listener is running.\n";
            rwn::platform::macos::verify_local_tls_identity(
                rwn::preview::TlsPreviewSession::identity(argv[2]), interactive);
            std::cout << "local_tls_identity_signing=ready private_export=0 peer_authenticated=0 listener_started=0\n";
            return 0;
#else
            throw std::invalid_argument("local TLS identity setup requires macOS");
#endif
        }
        if (argc >= 9 && argc <= 12 && std::string_view(argv[1]) == "--stream-visual-tls") {
#if defined(__APPLE__)
            const std::string_view control = argv[7];
            const std::string_view mode = argv[8];
            bool clipboard = false;
            bool system_audio = false;
            for (int i = 10; i < argc; ++i) {
                const std::string_view option = argv[i];
                if (option == "--clipboard-text" && !clipboard && control == "interactive")
                    clipboard = true;
                else if (option == "--system-audio" && !system_audio)
                    system_audio = true;
                else
                    throw std::invalid_argument("invalid or duplicate TLS desktop option");
            }
            if ((control != "view-only" && control != "interactive") ||
                (mode != "h264-only" && mode != "exact-only"))
                throw std::invalid_argument("invalid TLS desktop mode");
            rwn::transport::AppleNetworkServerOptions options;
            options.listen_port = static_cast<std::uint16_t>(parse_u32(argv[3],1,65535,"TLS port"));
            options.maximum_pending_connections = system_audio ? 3 : 2;
            options.identity.keychain_persistent_reference = rwn::preview::TlsPreviewSession::identity(argv[4]);
            options.identity.allowed_peer_certificate_sha256 = {
                rwn::transport::parse_apple_network_sha256_fingerprint(argv[5])};
            rwn::agent::ProcessShutdown shutdown;
            rwn::core::CancellationSource process_stop;
            rwn::core::CancellationCallback signal_stop(shutdown.token(),[&]{process_stop.request_stop();});
            rwn::core::CancellationCallback renewal_stop(credential_rollover,[&]{process_stop.request_stop();});
            bool stream_entered{};
            rwn::agent::observe_stream_endpoint();
            try {
            rwn::preview::TlsPreviewSession network(options,argv[2],
                native_root.empty()?rwn::preview::TlsPreviewSession::read_root(argv[6]):native_root,control == "interactive",
                argc >= 10 ? rwn::preview::TlsPreviewSession::read_root(argv[9])
                           : std::vector<std::byte>{},clipboard,process_stop.token(),native_client_status,system_audio);
            rwn::core::CancellationCallback interrupt(process_stop.token(), [&] { network.cancel(); });
            std::cerr << "RWN_TRANSPORT visual=tls control=tls agent=ssh session_ttl_s=1800 control_idle_timeout_s=30\n";
            stream_entered = true;
            return stream_h264_stdio(1920,1080,60,20000,"baseline",true,false,false,
                control == "interactive",mode == "exact-only",mode == "h264-only",mode == "exact-only",
                [&] { network.cancel(); },[&](std::span<const std::byte> payload){network.receive_clipboard(payload);},network.token());
            } catch (...) {
                if (!stream_entered && process_stop.token().stop_requested()) return 0;
                throw;
            }
#else
            throw std::invalid_argument("TLS desktop server requires macOS");
#endif
        }
#if defined(_WIN32)
        // The LanPilotHost service. --test-instance (after the verb) selects
        // the elevated probe's LanPilotHostTest; the SCM passes "test".
        if ((argc == 2 || argc == 3) && std::string_view(argv[1]) == "--service") {
            const auto names = rwn::platform::windows::detail::service_names_for_argument(
                argc == 3 && std::string_view(argv[2]) == "test" ? L"test" : L"");
            if (!names || (argc == 3 && std::string_view(argv[2]) != "test"))
                throw std::invalid_argument("unknown service instance");
            // It decides who is let in; the session itself runs in its helper.
            rwn::platform::windows::put_session_first();
            return rwn::platform::windows::detail::run_host_service(*names);
        }
        if ((argc == 2 || argc == 3) && (std::string_view(argv[1]) == "--install-service" ||
                                         std::string_view(argv[1]) == "--uninstall-service")) {
            if (argc == 3 && std::string_view(argv[2]) != "--test-instance")
                throw std::invalid_argument("unknown service option");
            const auto names = argc == 3 ? rwn::platform::windows::detail::test_service_names()
                                         : rwn::platform::windows::detail::production_service_names();
            if (std::string_view(argv[1]) == "--install-service") {
                std::wstring path(32768, L'\0');
                const auto length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
                if (length == 0 || length >= path.size()) throw std::runtime_error("agent path unavailable");
                path.resize(length);
                // Task 6 fix M5: this image, pinned share-read only before any
                // other step; Program Files receives these bytes, never a file
                // re-read by path after the service was stopped.
                const HANDLE image = rwn::platform::windows::detail::open_pinned_image(path);
                try {
                    rwn::platform::windows::detail::install_host_service(path, names, {}, image);
                } catch (...) {
                    CloseHandle(image);
                    throw;
                }
                CloseHandle(image);
                std::cout << "LanPilotHost service installed\n";
            } else {
                rwn::platform::windows::detail::uninstall_host_service(names);
                std::cout << "LanPilotHost service removed\n";
            }
            return 0;
        }
        if (argc >= 3 && std::string_view(argv[1]) == "--host-admin") {
            int first = 2;
            const bool test_instance = std::string_view(argv[2]) == "--test-instance";
            if (test_instance) ++first;
            if (first >= argc) throw std::invalid_argument("--host-admin needs a command");
            // The words as UTF-8 (a rename may hold any name), from the wide
            // command line rather than the ANSI argv.
            int wide_count{};
            const std::unique_ptr<LPWSTR, decltype(&LocalFree)> wide(
                CommandLineToArgvW(GetCommandLineW(), &wide_count), &LocalFree);
            if (!wide || wide_count != argc) throw std::runtime_error("command line unavailable");
            std::string command;
            for (int index = first; index < argc; ++index) {
                const std::wstring_view word(wide.get()[index]);
                const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, word.data(),
                                                     static_cast<int>(word.size()), nullptr, 0, nullptr, nullptr);
                if (size <= 0 && !word.empty()) throw std::invalid_argument("command is not valid Unicode");
                std::string utf8(static_cast<std::size_t>(size), '\0');
                WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, word.data(), static_cast<int>(word.size()),
                                    utf8.data(), size, nullptr, nullptr);
                if (!command.empty()) command.push_back(' ');
                command += utf8;
            }
            const auto reply = rwn::platform::windows::send_host_admin_command(command, test_instance);
            std::cout << reply << '\n';
            return reply.starts_with("error:") ? 1 : 0;
        }
        if (argc == 2 && std::string_view(argv[1]) == "--host-session") {
            static_cast<void>(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
            static_cast<void>(SetConsoleCtrlHandler(&stop_host_session, TRUE));
            rwn::platform::windows::put_session_first();
            return rwn::preview::run_host_session(host_session_stop().token());
        }
        if ((argc == 3 || argc == 4) && std::string_view(argv[1]) == "--host-windows") {
            std::cerr << "--host-windows is deprecated and will be removed in the next release; "
                         "the LanPilotHost service runs --host-session instead.\n";
            const std::string_view control = argv[2];
            if (control != "view-only" && control != "interactive")
                throw std::invalid_argument("invalid Windows LAN control policy");
            static_cast<void>(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
            if (argc == 4 && std::string_view(argv[3]) != "--system-audio")
                throw std::invalid_argument("unknown Windows LAN host option");
            rwn::platform::windows::put_session_first();
            return rwn::preview::stream_paired_windows_lan(control == "interactive", argc == 4);
        }
        if ((argc == 9 || argc == 10) && std::string_view(argv[1]) == "--stream-windows-lan") {
            static_cast<void>(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
            const std::string_view control = argv[8];
            if (control != "view-only" && control != "interactive")
                throw std::invalid_argument("invalid Windows LAN control policy");
            if (argc == 10 && std::string_view(argv[9]) != "--system-audio")
                throw std::invalid_argument("unknown Windows LAN host option");
            using namespace rwn::platform::windows;
            put_session_first();
            return rwn::preview::stream_windows_lan({
                .server_certificate_sha1 = parse_schannel_sha1_thumbprint(argv[4]),
                .paired_client_sha256 = parse_schannel_sha256_fingerprint(argv[5]),
                .root_der = rwn::preview::read_windows_host_der(argv[6]),
                .crl_der = rwn::preview::read_windows_host_der(argv[7]),
            }, argv[2], static_cast<std::uint16_t>(parse_u32(argv[3], 1, 65535, "TLS port")),
                control == "interactive", argc == 10);
        }
#endif
        if (argc == 2 && std::string_view(argv[1]) == "--probe-desktop") {
            return probe_desktop_runtime();
        }
        if (argc == 2 &&
            std::string_view(argv[1]) == "--probe-cursor-shape") {
            return probe_cursor_shape_runtime();
        }
        if (argc == 2 &&
            std::string_view(argv[1]) == "--probe-audio-runtime") {
            return probe_audio_runtime(std::nullopt);
        }
        if (argc == 3 && std::string_view(argv[1]) == "--probe-audio") {
            return probe_audio_runtime(std::filesystem::path(argv[2]));
        }
        if (argc == 5 &&
            std::string_view(argv[1]) == "--stream-preview-stdio") {
            return stream_preview_stdio(
                parse_u32(argv[2], 320, rwn::desktop::maximum_preview_width,
                          "preview width"),
                parse_u32(argv[3], 180, rwn::desktop::maximum_preview_height,
                          "preview height"),
                parse_u32(argv[4], 1, 120, "preview frame rate"));
        }
        if ((argc == 6 || argc == 7 || argc == 8) &&
            (std::string_view(argv[1]) == "--stream-h264-stdio" ||
             std::string_view(argv[1]) == "--stream-visual-stdio" ||
             std::string_view(argv[1]) ==
                 "--stream-visual-interactive-stdio" ||
             std::string_view(argv[1]) ==
                 "--stream-visual-interactive-trace-stdio" ||
             std::string_view(argv[1]) ==
                 "--stream-visual-analyze-stdio" ||
             std::string_view(argv[1]) ==
                  "--stream-visual-trace-stdio")) {
            const auto command = std::string_view(argv[1]);
            const auto hybrid_mode = argc == 8
                ? std::string_view(argv[7]) : std::string_view{};
            const auto raw_rect_experimental =
                hybrid_mode == "raw-rect-experimental";
            const auto h264_only_explicit = hybrid_mode == "h264-only";
            const auto snapshot_only_explicit = hybrid_mode == "snapshot-only";
            const auto exact_only = hybrid_mode == "exact-only";
            if (argc == 8 &&
                !raw_rect_experimental && !h264_only_explicit &&
                !snapshot_only_explicit && !exact_only) {
                throw std::invalid_argument("invalid hybrid stream mode");
            }
            if ((raw_rect_experimental || exact_only) &&
                command != "--stream-visual-interactive-stdio" &&
                command != "--stream-visual-interactive-trace-stdio") {
                throw std::invalid_argument(
                    "exact framebuffer updates require interactive stream");
            }
#if defined(__APPLE__)
            rwn::agent::ProcessShutdown shutdown;
            const auto process_stop = shutdown.token();
#else
            const rwn::core::CancellationToken process_stop;
#endif
            return stream_h264_stdio(
                parse_u32(argv[2], 320, rwn::desktop::maximum_preview_width,
                          "preview width"),
                parse_u32(argv[3], 180, rwn::desktop::maximum_preview_height,
                          "preview height"),
                parse_u32(argv[4], 1, 60, "preview frame rate"),
                parse_u32(argv[5], 1000, 50000, "preview bitrate"),
                argc >= 7 ? std::string_view(argv[6])
                          : std::string_view("baseline"),
                command != "--stream-h264-stdio",
                command == "--stream-visual-analyze-stdio" ||
                    command == "--stream-visual-trace-stdio" ||
                    command == "--stream-visual-interactive-trace-stdio",
                command == "--stream-visual-trace-stdio" ||
                    command == "--stream-visual-interactive-trace-stdio",
                command == "--stream-visual-interactive-stdio" ||
                    command == "--stream-visual-interactive-trace-stdio",
                raw_rect_experimental || exact_only, h264_only_explicit,
                exact_only, {}, {}, process_stop);
        }
        if (argc != 1) {
            std::cerr << "usage: rwn-desktop-agent [--probe-desktop | "
                         "--probe-cursor-shape | "
                         "--probe-audio-runtime | "
                         "--probe-audio <absolute-libopus-path> | "
                         "--stream-preview-stdio <max-width> <max-height> "
                         "<fps> | "
                         "--stream-h264-stdio <max-width> <max-height> "
                         "<fps> <bitrate-kbps> [baseline|low-latency|"
                         "delay-1|delay-0] | "
                         "--stream-visual-interactive-stdio <max-width> "
                         "<max-height> <fps> <bitrate-kbps> "
                         "[baseline|low-latency|delay-1|delay-0] | "
                         "--stream-visual-interactive-trace-stdio "
                         "<max-width> <max-height> <fps> <bitrate-kbps> "
                         "[baseline|low-latency|delay-1|delay-0] | "
                         "--stream-visual-stdio <max-width> <max-height> "
                         "<fps> <bitrate-kbps> [baseline|low-latency|"
                         "delay-1|delay-0] | "
                         "--stream-visual-analyze-stdio <max-width> "
                         "<max-height> <fps> <bitrate-kbps> "
                         "[baseline|low-latency|delay-1|delay-0] | "
                         "--stream-visual-trace-stdio <max-width> "
                         "<max-height> <fps> <bitrate-kbps> "
                         "[baseline|low-latency|delay-1|delay-0]]\n";
            return 64;
        }
        const auto policy = rwn::core::default_process_policy(
            rwn::core::ProcessRole::desktop_agent);
        std::cout << "Remote Workspace desktop agent ready; capabilities="
                  << policy.allowed_capabilities.size() << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "rwn-desktop-agent: " << error.what() << '\n';
        return 1;
    }
}

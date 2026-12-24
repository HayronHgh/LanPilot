// Intentionally compile the production receiver/compositor in this isolated
// runtime probe. This avoids a second implementation and changes no viewer CLI.
#include "main.cpp"
#include "../desktop-agent/windows_lan_damage.hpp"
#include "../desktop-agent/windows_lan_visual.hpp"
#include "rwn/desktop/lz4_block.hpp"
#include "rwn/platform/windows/video_encoder.hpp"
#include <algorithm>
#include <iostream>

namespace {

// The compositor needs a hardware Direct3D video device. CI runners have no
// GPU, so the link cases skip there (exit 77) instead of failing.
bool hardware_video_device_available() {
    Microsoft::WRL::ComPtr<ID3D11Device> device;
    if (FAILED(D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr,
                                 D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT, nullptr, 0,
                                 D3D11_SDK_VERSION, &device, nullptr, nullptr)))
        return false;
    Microsoft::WRL::ComPtr<ID3D11VideoDevice> video;
    return SUCCEEDED(device.As(&video));
}

// The Windows host cases need that device, and those that stream H.264 a
// Media Foundation H.264 encoder too (absent on some Windows Server images).
// Without them they skip (77) like the link cases.
std::optional<std::string> windows_case_skip_reason(const bool needs_h264) {
    if (!hardware_video_device_available()) return "no hardware Direct3D video device";
    if (!needs_h264) return std::nullopt;
    try {
        rwn::platform::windows::WindowsMediaFoundationH264Encoder encoder(
            {.width = 64, .height = 64, .frames_per_second = 30, .bitrate_kbps = 500, .keyframe_interval = 600},
            {.allow_hardware = false, .allow_software = true});
    } catch (const std::exception& error) {
        return std::string("no Media Foundation H.264 encoder: ") + error.what();
    }
    return std::nullopt;
}

using RawFrameForProbe = rwn::desktop::RawFrame;

// `slow`: one 1920x1080 snapshot (8 MB) trickled over ~2.5 s with no pause,
// as a Tailscale relay delivers it. It must commit, without a recovery
// request: a slow link is not a stalled one.
// `resume`: the same snapshot stalls past snapshot_stall_budget_us half-way,
// then its rest arrives, then the full snapshot the recovery request asked
// for. The expired leftovers are dropped, not treated as a fatal error, and
// the new snapshot commits.
int run_link_case(const bool resume) {
    using namespace rwn::desktop;
    if (!hardware_video_device_available()) {
        std::cout << "[SKIP] receiver link: no hardware Direct3D video device\n";
        return 77;
    }
    HWND window{};
    HANDLE write_pipe{};
    HANDLE unused_control_read{};
    try {
        ViewerState state;
        window = CreateWindowExW(0, L"STATIC", L"RWN receiver probe", WS_POPUP,
            0, 0, 320, 180, nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
        if (!window) throw std::runtime_error("hidden window failed");
        state.window = window;
        state.interactive = true; // ACK queue only; never install input hooks.
        state.visual_protocol = true;
        state.renderer = std::make_unique<rwn::viewer::D3D11Nv12Renderer>();
        state.renderer->initialize(window);
        if (!CreatePipe(&state.output_read, &write_pipe, nullptr, 0) ||
            !CreatePipe(&unused_control_read, &state.input_write, nullptr, 0))
            throw std::runtime_error("probe pipe creation failed");
        constexpr std::uint32_t width = 1920, height = 1080, stride = width * 4;
        std::vector<std::byte> pixels(static_cast<std::size_t>(stride) * height);
        for (std::size_t i = 0; i < pixels.size(); ++i)
            pixels[i] = i % 4 == 3 ? std::byte{255} : static_cast<std::byte>((i * 23U + i / stride) % 256U);
        std::vector<std::vector<std::byte>> messages;
        std::uint64_t sequence{};
        const auto message = [&](VisualMessageType type, std::uint64_t epoch, std::span<const std::byte> payload) {
            const auto header = encode_visual_message_header({
                .type = type, .payload_size = static_cast<std::uint32_t>(payload.size()),
                .session_generation = 77, .representation_epoch = epoch,
                .visual_sequence = ++sequence, .frame_id = epoch,
                .captured_at_us = steady_timestamp_us()});
            auto& wire = messages.emplace_back(header.begin(), header.end());
            wire.insert(wire.end(), payload.begin(), payload.end());
        };
        const auto snapshot = [&](std::uint64_t epoch) {
            message(VisualMessageType::state_reset, epoch, encode_visual_state_reset({}));
            for (std::size_t offset = 0; offset < pixels.size(); offset += 65536U) {
                const auto count = std::min<std::size_t>(65536U, pixels.size() - offset);
                message(VisualMessageType::full_snapshot, epoch, encode_visual_full_snapshot_chunk({
                    .surface_width = width, .surface_height = height, .row_stride = stride,
                    .total_bytes = static_cast<std::uint32_t>(pixels.size()),
                    .chunk_offset = static_cast<std::uint32_t>(offset),
                    .chunk = {pixels.begin() + offset, pixels.begin() + offset + count}}));
            }
            message(VisualMessageType::frame_commit, epoch, encode_visual_frame_commit({.base_frame_id = 0}));
        };
        snapshot(1);
        const auto first_digest = rwn::core::sha256(pixels);
        const auto stall_at = messages.size() / 2;
        const auto first_count = messages.size();
        if (resume) {
            for (std::size_t i = 0; i < pixels.size(); i += 4) pixels[i] ^= std::byte{127};
            snapshot(2);
        }
        const auto final_digest = rwn::core::sha256(pixels);
        state.compositor = std::jthread([&](std::stop_token stop) { compositor_loop(state, stop); });
        std::exception_ptr writer_error;
        // What the compositor showed before the pipe closes: EOF itself
        // cancels and sets "Desktop stream ended".
        std::wstring status;
        std::uint64_t cancels{};
        std::jthread writer([&] {
            try {
                // ~2.5 s for the first snapshot: 8 MB at ~26 Mbit/s.
                const auto pace = std::chrono::microseconds(2'500'000 / first_count);
                for (std::size_t index = 0; index < messages.size(); ++index) {
                    if (resume && index == stall_at)
                        std::this_thread::sleep_for(
                            std::chrono::microseconds(snapshot_stall_budget_us) + std::chrono::seconds(1));
                    if (index < first_count) std::this_thread::sleep_for(pace);
                    write_exact(write_pipe, std::span<const std::byte>(messages[index]));
                }
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                while (state.snapshot_commits.load() < 1 && std::chrono::steady_clock::now() < deadline)
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                // Let any queued leftovers reach the compositor.
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
                cancels = state.snapshot_cancels.load();
                std::lock_guard lock(state.mutex);
                status = state.status;
            } catch (...) { writer_error = std::current_exception(); }
            CloseHandle(write_pipe);
            write_pipe = nullptr;
        });
        frame_reader_loop(state, true, true, true);
        writer.join();
        if (writer_error) std::rethrow_exception(writer_error);
        state.compositor.request_stop();
        state.compositor_ready.notify_all();
        state.compositor.join();
        std::vector<FrameCommitAck> acks;
        std::size_t recovery_requests{};
        for (const auto& control : state.reliable_control) {
            if (control.type == ReverseControlType::frame_commit_ack)
                acks.push_back(decode_frame_commit_ack(control.payload));
            if (control.type == ReverseControlType::request_full_snapshot) ++recovery_requests;
        }
        const std::wstring expired_status = L"FULL_SNAPSHOT timed out; retained prior framebuffer";
        if (state.snapshot_commits.load() != 1 || acks.size() != 1 ||
            !frame_commit_ack_matches(acks[0], 77, resume ? 2 : 1, resume ? 2 : 1,
                                      resume ? final_digest : first_digest) ||
            state.renderer->committed_framebuffer_bgra() != pixels)
            throw std::runtime_error("the snapshot over a slow link did not commit exactly (commits=" +
                                     std::to_string(state.snapshot_commits.load()) + " cancels=" +
                                     std::to_string(cancels) + " status=" +
                                     std::string(status.begin(), status.end()) + ")");
        // Every STATE_RESET cancels the previous upload once (one per snapshot);
        // the expiry adds one. A leftover handled as an error would add more.
        if (resume ? (recovery_requests != 1 || cancels != 3 || status != expired_status)
                   : (recovery_requests != 0 || cancels != 1))
            throw std::runtime_error(std::string(resume ? "a stalled snapshot's leftovers were treated as an error"
                                                        : "a slow but moving snapshot was cancelled") +
                                     " (cancels=" + std::to_string(cancels) +
                                     " recovery_requests=" + std::to_string(recovery_requests) +
                                     " status=" + std::string(status.begin(), status.end()) + ")");
        std::cout << "receiver_link=PASS case=" << (resume ? "resume" : "slow")
                  << " commits=" << state.snapshot_commits.load() << " cancels=" << cancels
                  << " recovery_requests=" << recovery_requests << '\n';
        state.stop();
        CloseHandle(unused_control_read);
        DestroyWindow(window);
        return 0;
    } catch (const std::exception& error) {
        if (write_pipe) CloseHandle(write_pipe);
        if (unused_control_read) CloseHandle(unused_control_read);
        if (window) DestroyWindow(window);
        std::cerr << error.what() << '\n';
        return 1;
    }
}

// `windows-h264`: the Windows host's visual stream (the shared hybrid
// controller with the software H.264 encoder) feeds the production reader
// and compositor through a pipe, in real time, as a new Windows host does
// for a Viewer that took its offer. The first picture (an IDR, then a full
// snapshot once quiet), a window drag (video), the quiet after it (a new
// snapshot), typing (exact RAW_RECT), a second drag and its quiet. Every
// exact commit must be acknowledged with the digest the host expects,
// nothing may ask for recovery, video must be shown, and the final picture
// must equal the host's last capture bit for bit.
RawFrameForProbe probe_desktop(const std::uint32_t width, const std::uint32_t height, const std::uint32_t window_x,
                               const std::uint32_t window_y, const std::uint32_t glyphs) {
    RawFrameForProbe frame{.frame_id = 1, .captured_at_us = steady_timestamp_us(), .width = width,
                           .height = height, .row_stride = width * 4U, .bgra = {}};
    frame.bgra.resize(static_cast<std::size_t>(width) * height * 4U);
    for (std::uint32_t y = 0; y < height; ++y) {
        for (std::uint32_t x = 0; x < width; ++x) {
            auto* pixel = frame.bgra.data() + (static_cast<std::size_t>(y) * width + x) * 4U;
            std::uint8_t r = 30, g = 90, b = 150;
            const auto inside = x >= window_x && x < window_x + width / 2U && y >= window_y &&
                                y < window_y + height / 2U;
            if (inside) {
                r = g = b = 245;
                const auto lx = x - window_x, ly = y - window_y;
                if (ly > 24 && (ly % 18U) < 10U && ((lx * 7U + ly * 3U) % 11U) < 4U) r = g = b = 25;
            }
            if (y >= 20 && y < 34 && x >= 20 && x < 20U + glyphs * 10U && ((x - 20U) % 10U) < 8U &&
                ((x + y) % 3U) != 0U)
                r = g = b = 10;
            pixel[0] = static_cast<std::byte>(b);
            pixel[1] = static_cast<std::byte>(g);
            pixel[2] = static_cast<std::byte>(r);
            pixel[3] = std::byte{255};
        }
    }
    return frame;
}

// `windows-old-host`: the same session with no offer: the Viewer sends no
// answer and the stream stays exact-only (a snapshot, then RAW_RECT).
// `windows-h265`: the same session with H.265 offered and taken: the host's
// hardware H.265 encoder feeds the Viewer's H.265 decoder on the GPU.
// `windows-progressive`: the H.264 session with progressive patches offered
// and taken: exact pixels arrive as LZ4 blocks and restores against the
// Viewer's retained exact picture, paced by its receipts.
// `windows-current`: all that a current host offers (moves, batches, whole
// pictures) on top of it.
int run_windows_h264_case(const bool offered, const bool hevc = false, const bool progressive = false,
                          const bool current = false) {
    using namespace rwn::desktop;
    using namespace std::chrono_literals;
    HWND window{};
    HANDLE write_pipe{};
    HANDLE unused_control_read{};
    try {
        ViewerState state;
        window = CreateWindowExW(0, L"STATIC", L"RWN receiver probe", WS_POPUP,
            0, 0, 320, 180, nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
        if (!window) throw std::runtime_error("hidden window failed");
        state.window = window;
        state.interactive = true; // ACK queue only; never install input hooks.
        state.visual_protocol = true;
        state.windows_host = true;
        const auto offer = visual_capability_h264 | visual_capability_exact_restore | (hevc ? visual_capability_h265 : 0U) |
                           (progressive ? visual_capability_progressive : 0U) |
                           (current ? visual_capability_objects | visual_capability_coded |
                                          visual_capability_whole_pictures
                                    : 0U);
        if (offered) state.windows_visual_offer = VisualCapabilityOffer{offer};
        state.renderer = std::make_unique<rwn::viewer::D3D11Nv12Renderer>();
        state.renderer->initialize(window);
        if (!CreatePipe(&state.output_read, &write_pipe, nullptr, 0) ||
            !CreatePipe(&unused_control_read, &state.input_write, nullptr, 0))
            throw std::runtime_error("probe pipe creation failed");
        struct PipeWire final : HybridVisualWire {
            HANDLE pipe{};
            std::uint64_t sequence{};
            void write(const VisualMessageType type, const std::uint8_t flags, const std::uint64_t epoch,
                       const std::uint64_t frame_id, const std::uint64_t captured_at_us,
                       const std::span<const std::byte> payload, bool) override {
                const auto header = encode_visual_message_header({
                    .type = type, .flags = flags, .payload_size = static_cast<std::uint32_t>(payload.size()),
                    .session_generation = 77, .representation_epoch = epoch, .visual_sequence = ++sequence,
                    .frame_id = frame_id, .captured_at_us = captured_at_us});
                write_exact(pipe, std::span<const std::byte>(header));
                if (!payload.empty()) write_exact(pipe, payload);
            }
            void flush() override {}
        } wire;
        wire.pipe = write_pipe;
        rwn::preview::EncoderThreads encoder_threads;
        rwn::preview::WindowsVideoTuning tuning;
        if (current) tuning.encoder_threads = &encoder_threads;
        rwn::preview::WindowsHybridVisualStream stream(wire, 77, [] { return steady_timestamp_us(); }, {}, tuning);
        // H.264 at 1440p: above the preview bound, as a 1440p desktop streams.
        const std::uint32_t width = offered ? 2560 : 1280, height = offered ? 1440 : 720;
        RawFrameForProbe last;
        std::size_t acks_taken{};
        std::size_t recoveries_taken{};
        // The Viewer's control messages since the last pass: its latest ACK
        // and whether it asked for recovery, as the host's reader hands them.
        const auto from_viewer = [&] {
            std::optional<FrameCommitAck> ack;
            bool recovery{};
            std::lock_guard lock(state.control_mutex);
            std::optional<std::uint64_t> receipt;
            if (state.receipt_control) {
                receipt = decode_visual_receipt(state.receipt_control->payload);
                state.receipt_control.reset();
            }
            std::size_t acks_seen{}, recoveries_seen{};
            for (const auto& control : state.reliable_control) {
                if (control.type == ReverseControlType::frame_commit_ack && ++acks_seen > acks_taken)
                    ack = decode_frame_commit_ack(control.payload);
                if (control.type == ReverseControlType::request_full_snapshot && ++recoveries_seen > recoveries_taken)
                    recovery = true;
            }
            acks_taken = acks_seen;
            recoveries_taken = recoveries_seen;
            return std::tuple{ack, recovery, receipt};
        };
        state.compositor = std::jthread([&](std::stop_token stop) { compositor_loop(state, stop); });
        std::exception_ptr writer_error;
        std::jthread writer([&] {
            try {
                // The Viewer's answer comes first here (a real host starts
                // exact-only and takes it whenever it arrives).
                if (offered) {
                    const auto answer_deadline = std::chrono::steady_clock::now() + 5s;
                    std::optional<std::uint32_t> answer;
                    while (!answer && std::chrono::steady_clock::now() < answer_deadline) {
                        {
                            std::lock_guard lock(state.control_mutex);
                            for (const auto& control : state.reliable_control)
                                if (control.type == ReverseControlType::visual_capabilities)
                                    answer = decode_visual_capabilities(control.payload);
                        }
                        std::this_thread::sleep_for(1ms);
                    }
                    const auto needed = (hevc ? visual_capability_h265 : visual_capability_h264) |
                                        visual_capability_exact_restore;
                    if (!answer || (*answer & needed) != needed)
                        throw std::runtime_error(hevc ? "the Viewer did not take the H.265 offer"
                                                      : "the Viewer did not take the H.264 offer");
                    const auto codec = negotiated_video_codec(
                        negotiate_visual_capabilities(VisualCapabilityOffer{offer}, *answer));
                    if (codec != (hevc ? VideoCodec::hevc : VideoCodec::h264))
                        throw std::runtime_error("the offered codec was not negotiated");
                    stream.use_video([hevc](const VideoSettings& settings) -> std::unique_ptr<VideoEncoder> {
                        return std::make_unique<rwn::platform::windows::WindowsMediaFoundationH264Encoder>(
                            settings, rwn::platform::windows::WindowsH264EncoderOptions{
                                .allow_hardware = hevc, .allow_software = !hevc,
                                .codec = hevc ? VideoCodec::hevc : VideoCodec::h264});
                    }, *codec);
                    if (progressive) {
                        if ((negotiate_visual_capabilities(VisualCapabilityOffer{offer}, *answer) &
                             visual_capability_progressive) == 0)
                            throw std::runtime_error("the Viewer did not take progressive patches");
                        stream.use_progressive();
                    }
                    if (current) {
                        const auto taken = negotiate_visual_capabilities(VisualCapabilityOffer{offer}, *answer);
                        if ((taken & visual_capability_whole_pictures) == 0)
                            throw std::runtime_error("the Viewer did not take whole pictures");
                        stream.use_objects();
                        stream.use_coded();
                        stream.use_whole_pictures();
                    }
                }
                // The host loop: a pass per capture or per 5 ms without one.
                const auto pass = [&](std::optional<RawFrameForProbe> frame) {
                    if (frame) last = *frame;
                    const auto [ack, recovery, receipt] = from_viewer();
                    stream.pass(std::move(frame), recovery, ack, receipt);
                };
                const auto run_for = [&](const std::chrono::milliseconds duration) {
                    const auto until = std::chrono::steady_clock::now() + duration;
                    while (std::chrono::steady_clock::now() < until) {
                        pass(std::nullopt);
                        std::this_thread::sleep_for(5ms);
                    }
                };
                const auto capture = [&](RawFrameForProbe frame, const std::chrono::milliseconds then) {
                    pass(std::move(frame));
                    run_for(then);
                };
                capture(probe_desktop(width, height, 40, 40, 0), 1000ms);
                for (std::uint32_t i = 1; i <= 20; ++i)
                    capture(probe_desktop(width, height, 40 + i * 15, 40 + i * 6, 0), 33ms);
                run_for(1000ms);
                for (std::uint32_t glyph = 1; glyph <= 5; ++glyph)
                    capture(probe_desktop(width, height, 340, 160, glyph), 150ms);
                run_for(1000ms);
                for (std::uint32_t i = 1; i <= 15; ++i)
                    capture(probe_desktop(width, height, 340 - i * 18, 160 - i * 7, 5), 33ms);
                // Quiet until the last picture is exact and acknowledged.
                const auto deadline = std::chrono::steady_clock::now() + 10s;
                while (stream.controller().mode() != HybridVisualMode::exact ||
                       (progressive ? stream.controller().metrics().patch_commits
                                    : stream.controller().metrics().snapshot_attempts) == 0) {
                    if (std::chrono::steady_clock::now() >= deadline)
                        throw std::runtime_error("the last picture never became exact (mode=" +
                                                 std::to_string(static_cast<int>(stream.controller().mode())) + " patch_commits=" +
                                                 std::to_string(stream.controller().metrics().patch_commits) + " blocks=" +
                                                 std::to_string(stream.controller().metrics().patch_blocks) + " mismatches=" +
                                                 std::to_string(stream.controller().metrics().patch_digest_mismatches) + " viewer_patches=" +
                                                 std::to_string(state.progressive_patches.load()) + " viewer_commits=" +
                                                 std::to_string(state.progressive_commits.load()) + " cancels=" +
                                                 std::to_string(state.snapshot_cancels.load()) + " attempts=" +
                                                 std::to_string(stream.controller().metrics().snapshot_attempts) + " too_slow=" +
                                                 std::to_string(stream.controller().metrics().slow_link_snapshot_aborts) + " refines=" +
                                                 std::to_string(stream.controller().metrics().video_refines) + " link_KiB_per_second=" +
                                                 std::to_string(stream.controller().metrics().link_bytes_per_second / 1024U) + ")");
                    pass(std::nullopt);
                    std::this_thread::sleep_for(5ms);
                }
                run_for(100ms);
                // Let the last commit reach the screen before the stream ends.
                std::this_thread::sleep_for(200ms);
            } catch (...) { writer_error = std::current_exception(); }
            CloseHandle(write_pipe);
            write_pipe = nullptr;
        });
        frame_reader_loop(state, true, true, true);
        writer.join();
        if (writer_error) std::rethrow_exception(writer_error);
        state.compositor.request_stop();
        state.compositor_ready.notify_all();
        state.compositor.join();
        std::size_t recovery_requests{};
        for (const auto& control : state.reliable_control)
            if (control.type == ReverseControlType::request_full_snapshot) ++recovery_requests;
        const auto& counted = stream.counters();
        const auto& hybrid = stream.controller().metrics();
        if (recovery_requests != 0) throw std::runtime_error("the Viewer asked for recovery");
        // Every ACK matched the frame the host waited for. (rect_cancels
        // also counts each drag that ends exact mode, so it is not checked.)
        if (hybrid.stale_snapshot_acks != 0)
            throw std::runtime_error("an ACK did not match the committed frame (stale=" +
                                     std::to_string(hybrid.stale_snapshot_acks) + ")");
        bool answered{};
        for (const auto& control : state.reliable_control)
            answered |= control.type == ReverseControlType::visual_capabilities;
        if (!offered && (answered || counted.video_frames != 0 || state.rendered_frames.load() != 0 ||
                         hybrid.rect_transactions < 30))
            throw std::runtime_error("a Windows host without the offer did not get the exact stream");
        // A current host needs hardly any video for this: every picture exact.
        if (current && (hybrid.patch_commits < 20 || counted.encoder_failed))
            throw std::runtime_error("the host did not stream exact pictures (commits=" +
                                     std::to_string(hybrid.patch_commits) + ")");
        if (offered && !current && (counted.video_frames < 20 || (progressive ? hybrid.patch_commits < 3 || state.snapshot_commits.load() != 0 : hybrid.snapshot_attempts < 3) || hybrid.rect_transactions < 4 ||
                        counted.encoder_failed))
            throw std::runtime_error("the host did not stream the hybrid picture (video=" +
                                     std::to_string(counted.video_frames) + " snapshots=" +
                                     std::to_string(hybrid.snapshot_attempts) + " rects=" +
                                     std::to_string(hybrid.rect_transactions) + ")");
        if (offered && !current && state.rendered_frames.load() == 0) throw std::runtime_error("no video frame was shown");
        if (progressive && !current && (state.progressive_patches.load() == 0 || state.progressive_restores.load() == 0 ||
                            state.progressive_commits.load() < 3))
            throw std::runtime_error("the Viewer did not apply progressive patches (patches=" +
                                     std::to_string(state.progressive_patches.load()) + " restores=" +
                                     std::to_string(state.progressive_restores.load()) + " commits=" +
                                     std::to_string(state.progressive_commits.load()) + ")");
        if (current && (state.pictures_whole.load() == 0 || state.pictures_unfinished.load() != 0))
            throw std::runtime_error("the Viewer did not show whole pictures (whole=" +
                                     std::to_string(state.pictures_whole.load()) + " unfinished=" +
                                     std::to_string(state.pictures_unfinished.load()) + ")");
        if (state.renderer->committed_framebuffer_bgra() != last.bgra)
            throw std::runtime_error("the final picture is not the host's last capture");
        std::cout << (!offered ? "receiver_old_host=PASS" : hevc ? "receiver_h265=PASS" : current ? "receiver_current=PASS" : progressive ? "receiver_progressive=PASS" : "receiver_h264=PASS") << " video_frames=" << counted.video_frames
                  << " shown=" << state.rendered_frames.load() << " snapshot_attempts=" << hybrid.snapshot_attempts
                  << " snapshot_cancels=" << hybrid.snapshot_cancels << " snapshot_ack_ms="
                  << (hybrid.snapshot_ack_ms.empty() ? 0.0 : std::ranges::max(hybrid.snapshot_ack_ms))
                  << " rect_transactions=" << hybrid.rect_transactions << " acks=" << acks_taken
                  << " video_bytes=" << counted.video_bytes << " exact_bytes=" << counted.exact_bytes << '\n';
        state.stop();
        CloseHandle(unused_control_read);
        DestroyWindow(window);
        return 0;
    } catch (const std::exception& error) {
        if (write_pipe) CloseHandle(write_pipe);
        if (unused_control_read) CloseHandle(unused_control_read);
        if (window) DestroyWindow(window);
        std::cerr << error.what() << '\n';
        return 1;
    }
}

// `commit-after-resize`: the window grows (restore, maximise) while an exact
// picture is on its way, so its commit is the first present at the new size.
// The buffer must follow the window: a present past its edge is refused by
// the driver, which ended the session with a frozen picture.
int run_commit_after_resize_case() {
    using namespace rwn::desktop;
    HWND window{};
    try {
        window = CreateWindowExW(0, L"STATIC", L"RWN receiver probe", WS_POPUP,
            0, 0, 320, 180, nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
        if (!window) throw std::runtime_error("hidden window failed");
        const auto resize = [&](const int width, const int height) {
            if (!SetWindowPos(window, nullptr, 0, 0, width, height, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE))
                throw std::runtime_error("hidden window resize failed");
        };
        rwn::viewer::D3D11Nv12Renderer renderer;
        renderer.initialize(window);
        constexpr std::uint32_t width = 640, height = 360;
        const auto snapshot = [&](const std::uint32_t glyphs, const std::uint64_t frame_id, const auto& before_commit) {
            const auto picture = probe_desktop(width, height, 40, 40, glyphs);
            renderer.begin_full_snapshot(width, height);
            constexpr std::size_t batch = width * 4U * 24U;
            for (std::size_t offset = 0; offset < picture.bgra.size(); offset += batch)
                renderer.write_full_snapshot_chunk(static_cast<std::uint32_t>(offset),
                    std::span(picture.bgra).subspan(offset, std::min(batch, picture.bgra.size() - offset)));
            before_commit();
            static_cast<void>(renderer.commit_full_snapshot(window, frame_id));
            if (renderer.committed_framebuffer_bgra() != picture.bgra)
                throw std::runtime_error("the committed snapshot is not the picture sent");
        };
        snapshot(1, 1, [&] { resize(1280, 700); });
        snapshot(2, 2, [&] { resize(200, 120); });
        snapshot(3, 3, [&] { resize(1500, 800); });
        // The same for a rectangle update.
        renderer.begin_framebuffer_update();
        resize(1700, 900);
        static_cast<void>(renderer.commit_framebuffer(window, 4));
        std::cout << "receiver_commit_after_resize=PASS\n";
        DestroyWindow(window);
        return 0;
    } catch (const std::exception& error) {
        if (window) DestroyWindow(window);
        std::cerr << error.what() << '\n';
        return 1;
    }
}

// `windows-restore-resize`: video changes the surface size A -> B -> A with
// no exact commit between, then a RAW_RECT restore against the exact frame
// kept from before the video. The surface change dropped that frame, so the
// restore must be refused gracefully (a recovery request), never fail the
// session in the compositor.
int run_restore_after_resize_case() {
    using namespace rwn::desktop;
    using namespace std::chrono_literals;
    HWND window{};
    HANDLE write_pipe{};
    HANDLE unused_control_read{};
    try {
        ViewerState state;
        window = CreateWindowExW(0, L"STATIC", L"RWN receiver probe", WS_POPUP,
            0, 0, 320, 180, nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
        if (!window) throw std::runtime_error("hidden window failed");
        state.window = window;
        state.interactive = true;
        state.visual_protocol = true;
        state.windows_host = true;
        state.windows_visual_offer = VisualCapabilityOffer{visual_capability_h264 | visual_capability_exact_restore};
        state.renderer = std::make_unique<rwn::viewer::D3D11Nv12Renderer>();
        state.renderer->initialize(window);
        if (!CreatePipe(&state.output_read, &write_pipe, nullptr, 0) ||
            !CreatePipe(&unused_control_read, &state.input_write, nullptr, 0))
            throw std::runtime_error("probe pipe creation failed");
        std::uint64_t sequence{};
        const auto send = [&](VisualMessageType type, std::uint8_t flags, std::uint64_t epoch, std::uint64_t frame_id,
                              std::span<const std::byte> payload) {
            const auto header = encode_visual_message_header({
                .type = type, .flags = flags, .payload_size = static_cast<std::uint32_t>(payload.size()),
                .session_generation = 77, .representation_epoch = epoch, .visual_sequence = ++sequence,
                .frame_id = frame_id, .captured_at_us = steady_timestamp_us()});
            write_exact(write_pipe, std::span<const std::byte>(header));
            if (!payload.empty()) write_exact(write_pipe, payload);
        };
        const auto reset = [&](std::uint64_t epoch, std::uint64_t frame_id, VisualStateResetReason reason) {
            send(VisualMessageType::state_reset, 0, epoch, frame_id, encode_visual_state_reset({.reason = reason}));
        };
        const auto idr = [&](std::uint32_t width, std::uint32_t height, std::uint64_t epoch, std::uint64_t frame_id) {
            const VideoSettings settings{.width = width, .height = height, .frames_per_second = 30,
                                         .bitrate_kbps = 2000, .keyframe_interval = 600};
            rwn::platform::windows::WindowsMediaFoundationH264Encoder encoder(
                settings, {.allow_hardware = false, .allow_software = true});
            auto picture = probe_desktop(width, height, 10, 10, 3);
            picture.frame_id = frame_id;
            const auto frame = encoder.encode(picture, settings, true);
            if (!frame.keyframe) throw std::runtime_error("the encoder gave no IDR");
            send(VisualMessageType::h264_access_unit,
                 static_cast<std::uint8_t>(visual_flag_frame_final | visual_flag_keyframe), epoch, frame_id,
                 encode_visual_h264_access_unit({.width = width, .height = height, .encoded = frame.encoded}));
        };
        const auto acks_from_viewer = [&] {
            std::vector<FrameCommitAck> acks;
            std::lock_guard lock(state.control_mutex);
            for (const auto& control : state.reliable_control)
                if (control.type == ReverseControlType::frame_commit_ack)
                    acks.push_back(decode_frame_commit_ack(control.payload));
            return acks;
        };
        const auto wait_for = [&](const auto& done, const char* what) {
            const auto deadline = std::chrono::steady_clock::now() + 10s;
            while (!done()) {
                if (std::chrono::steady_clock::now() >= deadline) throw std::runtime_error(what);
                std::this_thread::sleep_for(1ms);
            }
        };
        state.compositor = std::jthread([&](std::stop_token stop) { compositor_loop(state, stop); });
        std::exception_ptr writer_error;
        std::jthread writer([&] {
            try {
                // The Viewer takes the offer (exact_restore included).
                wait_for([&] {
                    std::lock_guard lock(state.control_mutex);
                    return std::ranges::any_of(state.reliable_control, [](const auto& control) {
                        return control.type == ReverseControlType::visual_capabilities;
                    });
                }, "the Viewer did not answer the offer");
                constexpr std::uint32_t width = 640, height = 360;
                const auto exact = probe_desktop(width, height, 40, 40, 0);
                reset(1, 1, VisualStateResetReason::snapshot_required);
                for (std::size_t offset = 0; offset < exact.bgra.size(); offset += 65536U) {
                    const auto count = std::min<std::size_t>(65536U, exact.bgra.size() - offset);
                    send(VisualMessageType::full_snapshot,
                         offset + count == exact.bgra.size() ? visual_flag_frame_final : 0, 1, 1,
                         encode_visual_full_snapshot_chunk({.surface_width = width, .surface_height = height,
                             .row_stride = width * 4U, .total_bytes = static_cast<std::uint32_t>(exact.bgra.size()),
                             .chunk_offset = static_cast<std::uint32_t>(offset),
                             .chunk = {exact.bgra.begin() + static_cast<std::ptrdiff_t>(offset),
                                       exact.bgra.begin() + static_cast<std::ptrdiff_t>(offset + count)}}));
                }
                send(VisualMessageType::frame_commit, visual_flag_frame_final, 1, 1,
                     encode_visual_frame_commit({.base_frame_id = 0}));
                wait_for([&] { return acks_from_viewer().size() == 1U; }, "the snapshot was not acknowledged");
                reset(2, 2, VisualStateResetReason::representation_transition);
                idr(320, 240, 2, 2);
                wait_for([&] { return state.rendered_frames.load() >= 1U; }, "the first IDR was not shown");
                reset(3, 3, VisualStateResetReason::representation_transition);
                idr(width, height, 3, 3);
                wait_for([&] { return state.rendered_frames.load() >= 2U; }, "the second IDR was not shown");
                // The restore: RAW_RECT against exact frame 1, kept from
                // before the video at another size.
                reset(4, 4, VisualStateResetReason::representation_transition);
                const VisualRawRect rectangle{
                    .base_frame_id = 1, .surface_width = width, .surface_height = height,
                    .x = 0, .y = 0, .width = 1, .height = 1, .row_stride = 4,
                    .bgra = {exact.bgra.begin(), exact.bgra.begin() + 4}};
                send(VisualMessageType::raw_rect, 0, 4, 4, encode_visual_raw_rect(rectangle));
                send(VisualMessageType::frame_commit, visual_flag_frame_final, 4, 4,
                     encode_visual_frame_commit({.base_frame_id = 1}));
                std::this_thread::sleep_for(500ms);
            } catch (...) { writer_error = std::current_exception(); }
            CloseHandle(write_pipe);
            write_pipe = nullptr;
        });
        frame_reader_loop(state, true, true, true);
        writer.join();
        if (writer_error) std::rethrow_exception(writer_error);
        // Without TLS the compositor's failure shows only as a cancelled
        // rect transaction; in a TLS session it ends the session.
        const bool failed = state.tls_runtime_failed.load() || state.rect_cancels.load() != 0;
        state.compositor.request_stop();
        state.compositor_ready.notify_all();
        state.compositor.join();
        std::size_t recovery_requests{};
        for (const auto& control : state.reliable_control)
            if (control.type == ReverseControlType::request_full_snapshot) ++recovery_requests;
        const auto acks = acks_from_viewer();
        if (failed) throw std::runtime_error("the restore after a size change failed the session");
        if (acks.size() != 1U) throw std::runtime_error("the restore against a dropped frame was acknowledged");
        if (recovery_requests == 0) throw std::runtime_error("the refused restore did not ask for recovery");
        std::cout << "receiver_restore_resize=PASS recovery_requests=" << recovery_requests << '\n';
        state.stop();
        CloseHandle(unused_control_read);
        DestroyWindow(window);
        return 0;
    } catch (const std::exception& error) {
        if (write_pipe) CloseHandle(write_pipe);
        if (unused_control_read) CloseHandle(unused_control_read);
        if (window) DestroyWindow(window);
        std::cerr << error.what() << '\n';
        return 1;
    }
}

// `windows-progressive-keeps-picture`: the first progressive patch after
// another picture (video, here a snapshot) patches its block and leaves the
// rest of what is shown alone, instead of blanking it until patched.
int run_progressive_keeps_picture_case() {
    if (!hardware_video_device_available()) {
        std::cout << "[SKIP] windows-progressive-keeps-picture: no hardware Direct3D video device\n";
        return 77;
    }
    HWND window{};
    try {
        window = CreateWindowExW(0, L"STATIC", L"RWN receiver probe", WS_POPUP, 0, 0, 320, 180, nullptr, nullptr,
                                 GetModuleHandleW(nullptr), nullptr);
        if (!window) throw std::runtime_error("hidden window failed");
        rwn::viewer::D3D11Nv12Renderer renderer;
        renderer.initialize(window);
        constexpr std::uint32_t w = 256, h = 128;
        std::vector<std::byte> shown(static_cast<std::size_t>(w) * h * 4U, std::byte{0x40});
        renderer.begin_full_snapshot(w, h);
        renderer.write_full_snapshot_chunk(0, shown);
        static_cast<void>(renderer.commit_full_snapshot(window, 1));
        if (!renderer.ensure_exact(w, h)) throw std::runtime_error("a new retained picture was not reported");
        const std::vector<std::byte> block(64U * 64U * 4U, std::byte{0xC0});
        renderer.patch_exact(64, 0, 64, 64, block);
        static_cast<void>(renderer.present_progress(window, 2));
        auto expected = shown;
        for (std::uint32_t y = 0; y < 64; ++y)
            std::fill_n(expected.begin() + static_cast<std::ptrdiff_t>((static_cast<std::size_t>(y) * w + 64U) * 4U),
                        64U * 4U, std::byte{0xC0});
        if (renderer.committed_framebuffer_bgra() != expected)
            throw std::runtime_error("the shown picture outside the patched block changed");
        std::cout << "receiver_progressive_keeps_picture=PASS\n";
        DestroyWindow(window);
        return 0;
    } catch (const std::exception& error) {
        if (window) DestroyWindow(window);
        std::cerr << error.what() << '\n';
        return 1;
    }
}

// `windows-whole-pictures`: what the Viewer shows while a patched picture is
// still arriving. The screen is read after the stream ended, which drops an
// unfinished update: what is left is what was shown.
struct PatchedScreen {
    std::vector<std::byte> bgra;
    std::uint64_t whole{};
    std::uint64_t unfinished{};
    std::uint64_t video{};
    // Where a click in the middle of the window goes.
    std::optional<std::pair<std::uint16_t, std::uint16_t>> pointer;
};

class PatchedStream {
public:
    static constexpr std::uint32_t width = 640, height = 384, block = rwn::desktop::visual_lz4_rect_maximum_side;

    PatchedStream(ViewerState& state, const HANDLE pipe) : state_(state), pipe_(pipe) {}

    void send(const rwn::desktop::VisualMessageType type, const std::uint8_t flags,
              const std::span<const std::byte> payload) {
        const auto header = rwn::desktop::encode_visual_message_header({
            .type = type, .flags = flags, .payload_size = static_cast<std::uint32_t>(payload.size()),
            .session_generation = 77, .representation_epoch = epoch_, .visual_sequence = ++sequence_,
            .frame_id = frame_id_, .captured_at_us = steady_timestamp_us()});
        write_exact(pipe_, std::span<const std::byte>(header));
        write_exact(pipe_, payload);
    }
    void reset() {
        ++epoch_;
        ++frame_id_;
        send(rwn::desktop::VisualMessageType::state_reset, 0, rwn::desktop::encode_visual_state_reset({}));
    }
    // The blocks [from, to) of a picture, one message each, in rows; the last
    // one makes it whole when `whole`.
    void blocks(const RawFrameForProbe& picture, const std::uint32_t from, const std::uint32_t to, const bool whole) {
        for (std::uint32_t i = from; i < to; ++i) {
            const auto x = i % (width / block) * block, y = i / (width / block) * block;
            std::vector<std::byte> pixels;
            for (std::uint32_t row = 0; row < block; ++row) {
                const auto at = picture.bgra.begin() +
                                static_cast<std::ptrdiff_t>((static_cast<std::size_t>(y + row) * width + x) * 4U);
                pixels.insert(pixels.end(), at, at + block * 4U);
            }
            send(rwn::desktop::VisualMessageType::lz4_rect,
                 whole && i + 1U == to ? rwn::desktop::visual_flag_frame_final : std::uint8_t{},
                 rwn::desktop::encode_visual_lz4_rect({.surface_width = width, .surface_height = height, .x = x, .y = y,
                                                       .width = block, .height = block,
                                                       .lz4 = rwn::desktop::lz4_compress_block(pixels)}));
        }
    }
    static constexpr std::uint32_t all = (width / block) * (height / block);
    void next_picture() { ++frame_id_; }
    void commit() {
        send(rwn::desktop::VisualMessageType::frame_commit, rwn::desktop::visual_flag_frame_final,
             rwn::desktop::encode_visual_frame_commit({.base_frame_id = frame_id_}));
    }
    void video(rwn::desktop::VideoEncoder& encoder, const RawFrameForProbe& picture, const bool key) {
        const rwn::desktop::VideoSettings settings{.width = width, .height = height, .frames_per_second = 30,
                                                   .bitrate_kbps = 4000, .keyframe_interval = 600};
        ++frame_id_;
        auto source = picture;
        source.frame_id = frame_id_;
        const auto unit = encoder.encode(source, settings, key);
        send(rwn::desktop::VisualMessageType::h264_access_unit,
             static_cast<std::uint8_t>(rwn::desktop::visual_flag_frame_final |
                                       (unit.keyframe ? rwn::desktop::visual_flag_keyframe : 0U)),
             rwn::desktop::encode_visual_h264_access_unit({.width = width, .height = height, .encoded = unit.encoded}));
    }
    void wait_for_video(const std::uint64_t pictures) const {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (state_.rendered_frames.load() < pictures) {
            if (std::chrono::steady_clock::now() >= deadline) throw std::runtime_error("a video picture was not shown");
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }

private:
    ViewerState& state_;
    HANDLE pipe_;
    std::uint64_t sequence_{};
    std::uint64_t epoch_{};
    std::uint64_t frame_id_{};
};

// Runs `write` against the real reader and compositor. `late`: the compositor
// starts only once everything has arrived.
template <typename Write>
PatchedScreen shown_after(const std::uint32_t offer, const bool late, const Write& write) {
    struct Window {
        HWND handle{CreateWindowExW(0, L"STATIC", L"RWN receiver probe", WS_POPUP, 0, 0, 320, 180, nullptr, nullptr,
                                    GetModuleHandleW(nullptr), nullptr)};
        ~Window() { if (handle) DestroyWindow(handle); }
    } window;
    if (!window.handle) throw std::runtime_error("hidden window failed");
    ViewerState state;
    state.window = window.handle;
    state.interactive = true;
    state.visual_protocol = true;
    state.windows_host = true;
    state.windows_visual_offer = rwn::desktop::VisualCapabilityOffer{offer};
    state.renderer = std::make_unique<rwn::viewer::D3D11Nv12Renderer>();
    state.renderer->initialize(window.handle);
    HANDLE write_pipe{}, unused_control_read{};
    if (!CreatePipe(&state.output_read, &write_pipe, nullptr, 0) ||
        !CreatePipe(&unused_control_read, &state.input_write, nullptr, 0))
        throw std::runtime_error("probe pipe creation failed");
    const auto compose = [&] {
        state.compositor = std::jthread([&](std::stop_token stop) { compositor_loop(state, stop); });
    };
    if (!late) compose();
    std::exception_ptr writer_error;
    std::jthread writer([&] {
        try {
            PatchedStream stream(state, write_pipe);
            write(stream);
        } catch (...) { writer_error = std::current_exception(); }
        CloseHandle(write_pipe);
    });
    frame_reader_loop(state, true, true, true);
    writer.join();
    if (late) compose();
    // The end of the stream is its last command.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    const auto queued = [&] {
        std::lock_guard lock(state.mutex);
        return !state.snapshot_commands.empty();
    };
    while (queued() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    state.compositor.request_stop();
    state.compositor_ready.notify_all();
    state.compositor.join();
    if (writer_error) std::rethrow_exception(writer_error);
    PatchedScreen screen{.bgra = state.renderer->committed_framebuffer_bgra(), .whole = state.pictures_whole.load(),
                         .unfinished = state.pictures_unfinished.load(), .video = state.rendered_frames.load(),
                         .pointer = map_client_pointer_to_surface(state, window.handle, 160, 90)};
    std::size_t recovery_requests{};
    for (const auto& control : state.reliable_control)
        if (control.type == rwn::desktop::ReverseControlType::request_full_snapshot) ++recovery_requests;
    const auto status = state.status;
    state.stop();
    CloseHandle(unused_control_read);
    if (recovery_requests != 0)
        throw std::runtime_error("the Viewer asked for recovery: " + std::string(status.begin(), status.end()));
    return screen;
}

int run_whole_pictures_case() {
    using namespace rwn::desktop;
    using namespace std::chrono_literals;
    if (const auto reason = windows_case_skip_reason(true)) {
        std::cout << "[SKIP] windows-whole-pictures: " << *reason << "\n";
        return 77;
    }
    try {
        constexpr auto w = PatchedStream::width, h = PatchedStream::height, all = PatchedStream::all;
        const auto older = visual_capability_h264 | visual_capability_exact_restore | visual_capability_progressive |
                           visual_capability_objects | visual_capability_coded;
        const auto marks = older | visual_capability_whole_pictures;
        const auto first = probe_desktop(w, h, 40, 40, 0), second = probe_desktop(w, h, 90, 70, 9);
        const auto check = [](const bool condition, const char* what) {
            if (!condition) throw std::runtime_error(what);
        };
        // The upper rows of one picture over another.
        const auto mixed = [&](const RawFrameForProbe& upper, const RawFrameForProbe& lower) {
            auto picture = lower.bgra;
            std::copy_n(upper.bgra.begin(), static_cast<std::size_t>(PatchedStream::block) * w * 4U, picture.begin());
            return picture;
        };
        constexpr auto one_row = w / PatchedStream::block;
        const auto start = [&](PatchedStream& stream) {
            stream.reset();
            stream.blocks(first, 0, all, true);
            stream.next_picture();
        };
        auto screen = shown_after(marks, false, [&](PatchedStream& stream) {
            start(stream);
            stream.blocks(second, 0, one_row, false);
            std::this_thread::sleep_for(100ms);
        });
        check(screen.bgra == first.bgra && screen.whole == 1U && screen.unfinished == 0U,
              "a picture was shown before it was whole");
        screen = shown_after(marks, false, [&](PatchedStream& stream) {
            start(stream);
            stream.blocks(second, 0, one_row, false);
            std::this_thread::sleep_for(50ms);
            stream.blocks(second, one_row, all, true);
            // What refines it, or the next one, does not hold it back.
            stream.blocks(first, 0, one_row, false);
        });
        check(screen.bgra == second.bgra && screen.whole == 2U && screen.unfinished == 0U,
              "a whole picture was not shown");
        screen = shown_after(marks, false, [&](PatchedStream& stream) {
            start(stream);
            stream.blocks(second, 0, one_row, false);
            std::this_thread::sleep_for(500ms);
        });
        check(screen.bgra == mixed(second, first) && screen.unfinished == 1U,
              "a picture that takes long was not shown as far as it got");
        // A click goes by what is on the screen, also when no picture was ever
        // committed: while a film runs in a session without video none is.
        const std::pair<std::uint16_t, std::uint16_t> middle{32'818, 32'853};
        const auto parts = [&](const std::uint32_t offer, const bool late, const std::uint32_t to, const auto& then) {
            return shown_after(offer, late, [&](PatchedStream& stream) {
                stream.reset();
                stream.blocks(first, 0, to, false);
                then(stream);
            });
        };
        screen = parts(marks, false, one_row, [&](PatchedStream&) { std::this_thread::sleep_for(500ms); });
        check(screen.unfinished == 1U && screen.pointer == middle, "a click had no place on a picture never whole");
        screen = parts(marks, false, one_row, [&](PatchedStream& stream) { stream.blocks(first, one_row, all, true); });
        check(screen.whole == 1U && screen.pointer == middle, "a click had no place on a picture not committed");
        screen = parts(older, true, all, [&](PatchedStream& stream) { stream.reset(); });
        // (Shown twice on a computer that is too busy for the 30 ms.)
        check(screen.bgra == first.bgra && screen.unfinished >= 1U && screen.pointer == middle,
              "a click had no place on a picture that was started over");
        screen = parts(marks, true, one_row, [](PatchedStream&) {});
        check(screen.unfinished == 0U && !screen.pointer, "a click went to a picture that is not shown");
        // A host from before the mark commits; without a commit its parts
        // wait only briefly.
        screen = shown_after(older, false, [&](PatchedStream& stream) {
            stream.reset();
            stream.blocks(first, 0, all, false);
            stream.commit();
            std::this_thread::sleep_for(100ms);
            stream.next_picture();
            stream.blocks(second, 0, one_row, false);
            std::this_thread::sleep_for(150ms);
        });
        check(screen.bgra == mixed(second, first) && screen.unfinished >= 1U,
              "parts from an older host waited too long");
        // Its connection ends right after some of them: what stays on the
        // screen while the Viewer connects again is the last whole picture.
        screen = shown_after(older, true, [&](PatchedStream& stream) {
            stream.reset();
            stream.blocks(first, 0, all, false);
            stream.commit();
            stream.next_picture();
            stream.blocks(second, 0, one_row, false);
        });
        check(screen.bgra == first.bgra && screen.unfinished == 0U, "half a picture stayed when the connection ended");
        // Video, its last picture right before the patches: they build on it
        // also when the Viewer had not shown it yet.
        const auto after_video = [&](const bool wait) {
            return shown_after(marks, !wait, [&](PatchedStream& stream) {
                rwn::platform::windows::WindowsMediaFoundationH264Encoder encoder(
                    {.width = w, .height = h, .frames_per_second = 30, .bitrate_kbps = 4000, .keyframe_interval = 600},
                    {.allow_hardware = false, .allow_software = true});
                stream.reset();
                stream.video(encoder, first, true);
                if (wait) stream.wait_for_video(1);
                stream.video(encoder, second, false);
                if (wait) stream.wait_for_video(2);
                stream.reset();
                stream.blocks(second, 0, one_row, true);
            });
        };
        const auto shown = after_video(true), unseen = after_video(false);
        check(shown.video == 2U && shown.whole == 1U, "video, then patches");
        check(unseen.bgra == shown.bgra && unseen.video == 1U, "patches landed on an older video picture");
        std::cout << "receiver_whole_pictures=PASS\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}

// `windows-receipt-order`: a visual_receipt never overtakes what the Viewer
// queued before it: the answer to the visual offer goes out first (a host
// ends the session on a receipt before the answer).
int run_receipt_order_case() {
    using namespace rwn::desktop;
    HANDLE control_read{};
    try {
        ViewerState state;
        state.interactive = true;
        if (!CreatePipe(&control_read, &state.input_write, nullptr, 0)) throw std::runtime_error("probe pipe failed");
        state.enqueue_control({.type = ReverseControlType::visual_capabilities,
                               .payload = encode_visual_capabilities(visual_capability_progressive),
                               .occurred_at_us = steady_timestamp_us()}, false);
        state.enqueue_control({.type = ReverseControlType::visual_receipt,
                               .payload = encode_visual_receipt(4096),
                               .occurred_at_us = steady_timestamp_us()}, false);
        state.control_writer = std::jthread([&] { control_writer_loop(state); });
        std::vector<ReverseControlType> order;
        for (int i = 0; i < 2; ++i) {
            std::array<std::byte, reverse_control_header_size> header{};
            read_exact(control_read, header);
            const auto decoded = decode_reverse_control_header(header);
            std::vector<std::byte> payload(decoded.payload_size);
            if (!payload.empty()) read_exact(control_read, payload);
            order.push_back(decoded.type);
        }
        {
            std::lock_guard lock(state.control_mutex);
            state.control_closing = true;
        }
        state.control_ready.notify_all();
        state.control_writer.join();
        CloseHandle(control_read);
        if (order != std::vector{ReverseControlType::visual_capabilities, ReverseControlType::visual_receipt})
            throw std::runtime_error("a receipt overtook the answer to the visual offer");
        std::cout << "receiver_receipt_order=PASS\n";
        return 0;
    } catch (const std::exception& error) {
        if (control_read) CloseHandle(control_read);
        std::cerr << error.what() << '\n';
        return 1;
    }
}

}  // namespace

int main(int argc, char** argv) {
    using namespace rwn::desktop;
    // As the host and the Viewer do.
    rwn::platform::windows::put_session_first();
    if (argc == 2 && (std::string_view(argv[1]) == "slow" || std::string_view(argv[1]) == "resume"))
        return run_link_case(std::string_view(argv[1]) == "resume");
    if (argc == 2 && (std::string_view(argv[1]) == "windows-h264" || std::string_view(argv[1]) == "windows-old-host" ||
                      std::string_view(argv[1]) == "windows-progressive" ||
                      std::string_view(argv[1]) == "windows-current" ||
                      std::string_view(argv[1]) == "commit-after-resize" ||
                      std::string_view(argv[1]) == "windows-restore-resize")) {
        if (const auto reason = windows_case_skip_reason(std::string_view(argv[1]) != "windows-old-host" &&
                                                         std::string_view(argv[1]) != "commit-after-resize")) {
            std::cout << "[SKIP] " << argv[1] << ": " << *reason << "\n";
            return 77;
        }
    }
    if (argc == 2 && std::string_view(argv[1]) == "windows-h265") {
        if (auto reason = windows_case_skip_reason(false)) {
            std::cout << "[SKIP] windows-h265: " << *reason << "\n";
            return 77;
        }
        if (!rwn::platform::windows::windows_hardware_video_encoder_available(VideoCodec::hevc) ||
            !rwn::platform::windows::windows_video_decoder_available(VideoCodec::hevc)) {
            std::cout << "[SKIP] windows-h265: no hardware H.265 encoder or no H.265 decoder\n";
            return 77;
        }
        return run_windows_h264_case(true, true);
    }
    if (argc == 2 && std::string_view(argv[1]) == "windows-h264") return run_windows_h264_case(true);
    if (argc == 2 && std::string_view(argv[1]) == "windows-old-host") return run_windows_h264_case(false);
    if (argc == 2 && std::string_view(argv[1]) == "windows-progressive") return run_windows_h264_case(true, false, true);
    if (argc == 2 && std::string_view(argv[1]) == "windows-current") return run_windows_h264_case(true, false, true, true);
    if (argc == 2 && std::string_view(argv[1]) == "windows-progressive-keeps-picture") return run_progressive_keeps_picture_case();
    if (argc == 2 && std::string_view(argv[1]) == "windows-whole-pictures") return run_whole_pictures_case();
    if (argc == 2 && std::string_view(argv[1]) == "windows-receipt-order") return run_receipt_order_case();
    if (argc == 2 && std::string_view(argv[1]) == "windows-restore-resize") return run_restore_after_resize_case();
    if (argc == 2 && std::string_view(argv[1]) == "commit-after-resize") return run_commit_after_resize_case();
    const bool timeout_case = argc == 2 && std::string_view(argv[1]) == "timeout";
    const bool malformed = argc == 2 && std::string_view(argv[1]) == "malformed";
    const bool uhd = argc == 2 && std::string_view(argv[1]) == "uhd";
    const bool eof_case = malformed || (argc == 2 && std::string_view(argv[1]) == "eof");
    const bool concurrent = timeout_case ||
        (argc == 2 && std::string_view(argv[1]) == "concurrent");
    if (argc > 2 || (argc == 2 && !concurrent && !eof_case && !uhd)) return 64;
    HWND window{};
    HANDLE write_pipe{};
    HANDLE unused_control_read{};
    try {
        ViewerState state;
        window = CreateWindowExW(0, L"STATIC", L"RWN receiver probe", WS_POPUP,
            0, 0, 320, 180, nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
        if (!window) throw std::runtime_error("hidden window failed");
        state.window = window;
        state.interactive = true; // ACK queue only; never install input hooks.
        state.visual_protocol = true;
        state.renderer = std::make_unique<rwn::viewer::D3D11Nv12Renderer>();
        state.renderer->initialize(window);
        if (!CreatePipe(&state.output_read, &write_pipe, nullptr, 0) ||
            !CreatePipe(&unused_control_read, &state.input_write, nullptr, 0))
            throw std::runtime_error("probe pipe creation failed");
        const std::uint32_t width = uhd ? 3840 : 1920;
        const std::uint32_t height = uhd ? 2160 : 1080;
        const std::uint32_t stride = width * 4;
        std::vector<std::byte> pixels(stride * height);
        for (std::size_t i = 0; i < pixels.size(); ++i)
            pixels[i] = i % 4 == 3 ? std::byte{255} : static_cast<std::byte>((i * 19U + i / stride) % 256U);
        const auto first_digest = rwn::core::sha256(pixels);
        std::vector<std::byte> wire;
        std::uint64_t sequence{};
        std::size_t last_header_offset{};
        const auto message = [&](VisualMessageType type, std::uint64_t epoch,
                                 std::span<const std::byte> payload) {
            const auto header = encode_visual_message_header({
                .type = type, .payload_size = static_cast<std::uint32_t>(payload.size()),
                .session_generation = 77, .representation_epoch = epoch,
                .visual_sequence = ++sequence, .frame_id = epoch,
                .captured_at_us = steady_timestamp_us()});
            last_header_offset = wire.size();
            wire.insert(wire.end(), header.begin(), header.end());
            wire.insert(wire.end(), payload.begin(), payload.end());
        };
        const auto snapshot = [&](std::uint64_t epoch, std::size_t bytes, bool commit) {
            message(VisualMessageType::state_reset, epoch, encode_visual_state_reset({}));
            for (std::size_t offset = 0; offset < bytes; offset += 65536U) {
                const auto count = std::min<std::size_t>(65536U, bytes - offset);
                message(VisualMessageType::full_snapshot, epoch, encode_visual_full_snapshot_chunk({
                    .surface_width = width, .surface_height = height, .row_stride = stride,
                    .total_bytes = static_cast<std::uint32_t>(pixels.size()),
                    .chunk_offset = static_cast<std::uint32_t>(offset),
                    .chunk = {pixels.begin() + offset, pixels.begin() + offset + count}}));
            }
            if (commit) message(VisualMessageType::frame_commit, epoch,
                encode_visual_frame_commit({.base_frame_id = 0}));
        };
        snapshot(1, pixels.size(), true);
        for (std::size_t i = 0; i < pixels.size(); i += 4) pixels[i] ^= std::byte{127};
        snapshot(2, 2U * 1024U * 1024U, true); // Invalid incomplete commit.
        snapshot(3, 2U * 1024U * 1024U, false); // Abort by newer STATE_RESET.
        const auto pause_offset = wire.size();
        const auto damaged_header_offset = last_header_offset;
        snapshot(4, pixels.size(), true);
        std::optional<FrameCommitAck> expected_rect_ack;
        std::size_t patch_count{}, patch_bytes{};
        auto final_snapshot_digest = rwn::core::sha256(pixels);
        if (uhd) {
            RawFrame base{.width = width, .height = height, .row_stride = stride,
                          .bgra = std::move(pixels)};
            auto target = base;
            const auto unchanged = rwn::preview::pack_windows_lan_damage(base, target, 4);
            if (!unchanged || !unchanged->empty())
                throw std::runtime_error("unchanged Windows surface sent a patch");
            target.bgra[0] ^= std::byte{15};
            const auto single = rwn::preview::pack_windows_lan_damage(base, target, 4);
            if (!single || single->size() != 1 || single->front().bgra.size() != 4)
                throw std::runtime_error("one changed Windows pixel lost the tight update");
            target.bgra[target.bgra.size() - 2] ^= std::byte{63};
            const auto patches = rwn::preview::pack_windows_lan_damage(base, target, 4);
            if (!patches || patches->size() != 2)
                throw std::runtime_error("sparse UHD Windows update did not split");
            message(VisualMessageType::state_reset, 5, encode_visual_state_reset({}));
            for (const auto& rect : *patches) {
                const auto payload = encode_visual_raw_rect(rect);
                patch_bytes += payload.size();
                message(VisualMessageType::raw_rect, 5, payload);
            }
            if (patch_bytes > default_raw_rect_selector_bytes)
                throw std::runtime_error("sparse UHD Windows update exceeded its test budget");
            patch_count = patches->size();
            message(VisualMessageType::frame_commit, 5, encode_visual_frame_commit({4}));
            expected_rect_ack = FrameCommitAck{77, 5, 5,
                advance_canonical_rect_digest(final_snapshot_digest, 5, *patches)};
            pixels = std::move(target.bgra);
            std::fill(base.bgra.begin(), base.bgra.end(), std::byte{});
            if (rwn::preview::pack_windows_lan_damage(base,
                    RawFrame{.width = width, .height = height, .row_stride = stride, .bgra = pixels}, 5))
                throw std::runtime_error("dense UHD Windows update exceeded the rectangle budget");
        }
        if (eof_case) {
            if (malformed) {
                wire.resize(damaged_header_offset + visual_message_header_size);
                wire[damaged_header_offset] = std::byte{0}; // Invalid RWV2 magic.
            } else wire.resize(pause_offset - 100U); // EOF inside epoch3 chunk payload.
            for (std::size_t i = 0; i < pixels.size(); i += 4) pixels[i] ^= std::byte{127};
        }
        if (concurrent)
            state.compositor = std::jthread([&](std::stop_token stop) { compositor_loop(state, stop); });
        std::exception_ptr writer_error;
        std::jthread writer([&] {
            try {
                if (timeout_case) {
                    write_exact(write_pipe, std::span<const std::byte>(wire).first(pause_offset));
                    const auto until = std::chrono::steady_clock::now() + std::chrono::microseconds(snapshot_stall_budget_us) +
                        std::chrono::seconds(3);
                    bool requested = false;
                    while (std::chrono::steady_clock::now() < until) {
                        {
                            std::lock_guard lock(state.control_mutex);
                            requested = std::count_if(state.reliable_control.begin(), state.reliable_control.end(),
                                [](const auto& c) { return c.type == ReverseControlType::request_full_snapshot; }) >= 2;
                        }
                        if (requested) break;
                        std::this_thread::sleep_for(std::chrono::milliseconds(1));
                    }
                    if (!requested) throw std::runtime_error("timeout did not request snapshot recovery");
                    write_exact(write_pipe, std::span<const std::byte>(wire).subspan(pause_offset));
                } else write_exact(write_pipe, std::span<const std::byte>(wire));
            }
            catch (...) { writer_error = std::current_exception(); }
            CloseHandle(write_pipe);
            write_pipe = nullptr;
        });
        // Reader drains a real byte pipe through production framing/validation.
        // Process its bounded commands afterward to make ordering deterministic.
        frame_reader_loop(state, true, uhd, true);
        writer.join();
        if (writer_error) std::rethrow_exception(writer_error);
        if (eof_case && (state.snapshot_commands.empty() ||
            state.snapshot_commands.back().kind != SnapshotCommandKind::cancel))
            throw std::runtime_error("EOF left a pending snapshot instead of cancelling it");
        if (!concurrent)
            state.compositor = std::jthread([&](std::stop_token stop) { compositor_loop(state, stop); });
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while ((eof_case ? state.snapshot_cancels.load() < 5 :
                   (state.snapshot_commits.load() < 2 || (uhd && state.rect_commits.load() < 1))) &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        state.compositor.request_stop();
        state.compositor_ready.notify_all();
        state.compositor.join();
        if (state.snapshot_commits != (eof_case ? 1U : 2U) ||
            (eof_case && state.snapshot_started_at_us != 0) ||
            state.renderer->committed_framebuffer_bgra() != pixels)
            throw std::runtime_error("receiver recovery did not produce exact final surface");
        std::vector<FrameCommitAck> acks;
        // Exact-only has no decoded H.264 frame to supply pointer dimensions.
        // Exercise the production coordinate mapper without injecting input.
        if (state.exact_surface_width.load() != width ||
            state.exact_surface_height.load() != height)
            throw std::runtime_error("snapshot commit lost pointer surface dimensions");
        const auto left = map_client_pointer_to_surface(state, window, 80, 90);
        const auto right = map_client_pointer_to_surface(state, window, 240, 90);
        if (!left || !right || left->first >= right->first ||
            left->second != right->second ||
            map_client_pointer_to_surface(state, window, -1, 90))
            throw std::runtime_error("exact-only pointer mapping failed");
        std::size_t recovery_requests{};
        for (const auto& control : state.reliable_control) {
            if (control.type == ReverseControlType::frame_commit_ack)
                acks.push_back(decode_frame_commit_ack(control.payload));
            if (control.type == ReverseControlType::request_full_snapshot) ++recovery_requests;
        }
        if (acks.size() != (eof_case ? 1U : uhd ? 3U : 2U) ||
            recovery_requests != (timeout_case ? 2U : 1U) ||
            !frame_commit_ack_matches(acks[0], 77, 1, 1, first_digest) ||
            (!eof_case && !frame_commit_ack_matches(acks[1], 77, 4, 4, final_snapshot_digest)) ||
            (expected_rect_ack && acks.back() != *expected_rect_ack))
            throw std::runtime_error("invalid or missing recovery ACK");
        std::cout << "receiver_recovery=PASS commits=" << state.snapshot_commits.load()
                  << " valid_acks=" << acks.size() << " aborted_acks=0 eof=" << eof_case
                  << " malformed=" << malformed
                  << " recovery_requests=" << recovery_requests
                  << " concurrent=" << concurrent << " timeout=" << timeout_case
                  << " surface=" << width << 'x' << height
                  << " patches=" << patch_count << " patch_payload_bytes=" << patch_bytes
                  << " gpu_mismatch_bytes=0 input_events=0\n";
        state.stop();
        CloseHandle(unused_control_read); unused_control_read = nullptr;
        DestroyWindow(window); window = nullptr;
        return 0;
    } catch (const std::exception& error) {
        if (write_pipe) CloseHandle(write_pipe);
        if (unused_control_read) CloseHandle(unused_control_read);
        if (window) DestroyWindow(window);
        std::cerr << error.what() << '\n';
        return 1;
    }
}

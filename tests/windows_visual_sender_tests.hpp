#pragma once
// The Windows host's visual sender against a model of the Viewer: every
// message is validated as the Viewer validates it, exact frames are applied
// to the Viewer's canvas (and its retained exact frame while video shows),
// every commit is checked against the ACK the host expects, and video is
// decoded with the Viewer's Media Foundation decoder.
#include "../desktop-agent/windows_lan_visual.hpp"
#include "rwn/core/content_hash.hpp"
#include "rwn/desktop/desktop.hpp"
#include "rwn/platform/windows/desktop_runtime.hpp"
#include "rwn/platform/windows/video_encoder.hpp"
#include "test_support.hpp"

#include <chrono>
#include <cstring>
#include <iostream>
#include <memory>
#include <optional>
#include <vector>

namespace windows_visual_sender_tests {

using namespace std::chrono_literals;
namespace win = rwn::platform::windows;
using rwn::desktop::RawFrame;
using rwn::desktop::VisualMessageType;
using rwn::preview::VisualClock;
using rwn::preview::WindowsLanVisualSender;
using rwn::preview::WindowsVisualTuning;

class ModelViewer final : public rwn::preview::WindowsVisualSink {
public:
    explicit ModelViewer(const bool decode_video) {
        if (decode_video) decoder_ = std::make_unique<win::WindowsMediaFoundationH264Decoder>();
    }

    void expect_ack(const std::optional<rwn::desktop::FrameCommitAck> ack) override { expected_ = ack; }

    void send(const VisualMessageType type, const std::uint8_t flags, const std::uint64_t epoch,
              const std::uint64_t frame_id, const std::uint64_t captured_at_us,
              const std::span<const std::byte> payload) override {
        using namespace rwn::desktop;
        const VisualMessageHeader header{type, flags, static_cast<std::uint32_t>(payload.size()), 1,
                                         epoch, ++sequence_, frame_id, captured_at_us};
        // As on the wire: the header round-trips and the payload validates.
        const auto decoded = decode_visual_message_header(encode_visual_message_header(header));
        validate_visual_message_payload(decoded, payload);
        messages.push_back(type);
        bytes += payload.size() + visual_message_header_size;
        switch (type) {
        case VisualMessageType::state_reset:
            rwn::test::require(epoch > epoch_, "STATE_RESET advances the epoch");
            epoch_ = epoch;
            reset_epoch_ = epoch;
            snapshot_.clear();
            rects_.clear();
            if (decoder_) decoder_->flush_representation();
            return;
        case VisualMessageType::full_snapshot: {
            rwn::test::require(reset_epoch_ == epoch, "snapshot follows its STATE_RESET");
            const auto chunk = decode_visual_full_snapshot_chunk(payload);
            rwn::test::require(chunk.chunk_offset == snapshot_.size(), "contiguous snapshot");
            snapshot_.insert(snapshot_.end(), chunk.chunk.begin(), chunk.chunk.end());
            width_ = chunk.surface_width;
            height_ = chunk.surface_height;
            return;
        }
        case VisualMessageType::raw_rect: {
            auto rectangle = decode_visual_raw_rect(payload);
            rwn::test::require(exact_frame_id_ != 0 && rectangle.base_frame_id == exact_frame_id_,
                               "RAW_RECT is based on the exact frame the Viewer holds");
            // A new rect representation needs its STATE_RESET first.
            if (rects_.empty() && (showing_video || last_exact_epoch_ != epoch))
                rwn::test::require(reset_epoch_ == epoch, "RAW_RECT transition follows its STATE_RESET");
            rects_.push_back(std::move(rectangle));
            return;
        }
        case VisualMessageType::frame_commit: {
            std::array<std::byte, 32> digest{};
            if (!rects_.empty()) {
                for (const auto& rectangle : rects_) {
                    for (std::uint32_t row = 0; row < rectangle.height; ++row)
                        std::memcpy(exact_.data() + (static_cast<std::size_t>(rectangle.y + row) * width_ +
                                                     rectangle.x) * 4U,
                                    rectangle.bgra.data() + static_cast<std::size_t>(row) * rectangle.row_stride,
                                    rectangle.width * 4U);
                }
                digest = advance_canonical_rect_digest(digest_, frame_id, rects_);
                ++rect_commits;
                rects_.clear();
            } else {
                rwn::test::require(!snapshot_.empty() &&
                                       snapshot_.size() == static_cast<std::size_t>(width_) * height_ * 4U,
                                   "complete snapshot");
                exact_ = std::move(snapshot_);
                snapshot_.clear();
                digest = rwn::core::sha256(exact_);
                ++snapshot_commits;
            }
            rwn::test::require(expected_ && expected_->representation_epoch == epoch &&
                                   expected_->frame_id == frame_id && expected_->canonical_sha256 == digest,
                               "the commit is the frame the host waits to have acknowledged");
            expected_.reset();
            digest_ = digest;
            exact_frame_id_ = frame_id;
            last_exact_epoch_ = epoch;
            reset_epoch_.reset();
            showing_video = false;
            return;
        }
        case VisualMessageType::h264_access_unit: {
            const bool keyframe = (flags & visual_flag_keyframe) != 0;
            if (!showing_video || video_epoch_ != epoch) {
                rwn::test::require(reset_epoch_ == epoch, "video transition follows its STATE_RESET");
                rwn::test::require(keyframe, "video transition begins with an IDR");
                video_epoch_ = epoch;
            }
            showing_video = true;
            reset_epoch_.reset();
            ++video_frames;
            if (decoder_) {
                auto unit = decode_visual_h264_access_unit(payload);
                const VideoFrame frame{.frame_id = frame_id, .representation_epoch = epoch,
                                       .captured_at_us = captured_at_us, .width = unit.width,
                                       .height = unit.height, .codec = VideoCodec::h264, .keyframe = keyframe,
                                       .encoded = std::move(unit.encoded)};
                if (auto picture = decoder_->submit_nv12(frame)) {
                    ++decoded_frames;
                    rwn::test::require(picture->width == unit.width && picture->height == unit.height,
                                       "decoded video size");
                }
            }
            return;
        }
        default:
            return;
        }
    }

    // The picture the Viewer shows is exact and equal to `frame`.
    void require_exact(const RawFrame& frame) const {
        rwn::test::require(!showing_video, "the Viewer shows exact pixels");
        rwn::test::require(!expected_, "no exact frame waits for its ACK");
        rwn::test::require(width_ == frame.width && height_ == frame.height, "exact surface size");
        rwn::test::require(exact_ == frame.bgra, "the Viewer's pixels equal the host's, bit for bit");
    }

    [[nodiscard]] bool waiting_for_ack() const noexcept { return expected_.has_value(); }

    std::vector<VisualMessageType> messages;
    std::uint64_t bytes{};
    std::uint64_t rect_commits{};
    std::uint64_t snapshot_commits{};
    std::uint64_t video_frames{};
    std::uint64_t decoded_frames{};
    bool showing_video{};

private:
    std::unique_ptr<win::WindowsMediaFoundationH264Decoder> decoder_;
    std::optional<rwn::desktop::FrameCommitAck> expected_;
    std::uint64_t sequence_{};
    std::uint64_t epoch_{};
    std::optional<std::uint64_t> reset_epoch_;
    std::uint64_t video_epoch_{};
    std::uint64_t last_exact_epoch_{};
    std::vector<std::byte> snapshot_;
    std::vector<rwn::desktop::VisualRawRect> rects_;
    std::vector<std::byte> exact_;
    std::uint32_t width_{};
    std::uint32_t height_{};
    std::uint64_t exact_frame_id_{};
    std::array<std::byte, 32> digest_{};
};

// A flat desktop with a window at (x, y) and, optionally, typed glyphs.
inline RawFrame desktop_frame(const std::uint32_t width, const std::uint32_t height, const std::uint32_t window_x,
                              const std::uint32_t window_y, const std::uint32_t glyphs, const std::uint64_t time_us) {
    RawFrame frame{.frame_id = 1, .captured_at_us = time_us, .width = width, .height = height,
                   .row_stride = width * 4U, .bgra = {}};
    frame.bgra.resize(static_cast<std::size_t>(width) * height * 4U);
    const auto window_w = width / 2U, window_h = height / 2U;
    for (std::uint32_t y = 0; y < height; ++y) {
        for (std::uint32_t x = 0; x < width; ++x) {
            auto* p = frame.bgra.data() + (static_cast<std::size_t>(y) * width + x) * 4U;
            std::uint8_t r = 30, g = 90, b = 150;  // wallpaper
            if (x >= window_x && x < window_x + window_w && y >= window_y && y < window_y + window_h) {
                r = g = b = 245;
                const auto lx = x - window_x, ly = y - window_y;
                if (ly >= 8 && ly < 24) r = g = b = 200;  // title bar
                // Lines of "text" inside the window.
                if (ly > 32 && (ly % 18U) < 10U && ((lx * 7U + ly * 3U) % 11U) < 4U && lx > 8 && lx < window_w - 8)
                    r = g = b = 25;
            }
            // Typed glyphs: 8x14 dark cells in a line at the top left.
            if (y >= 20 && y < 34 && x >= 20 && x < 20U + glyphs * 10U && ((x - 20U) % 10U) < 8U &&
                ((x + y) % 3U) != 0U)
                r = g = b = 10;
            p[0] = static_cast<std::byte>(b);
            p[1] = static_cast<std::byte>(g);
            p[2] = static_cast<std::byte>(r);
            p[3] = std::byte{255};
        }
    }
    return frame;
}

inline rwn::preview::WindowsVideoEncoderFactory software_encoder() {
    return [](const rwn::desktop::VideoSettings& settings) -> std::unique_ptr<rwn::desktop::VideoEncoder> {
        return std::make_unique<win::WindowsMediaFoundationH264Encoder>(
            settings, win::WindowsH264EncoderOptions{.allow_hardware = false, .allow_software = true});
    };
}

constexpr auto both = rwn::desktop::visual_capability_h264 | rwn::desktop::visual_capability_exact_restore;

// Drives the sender like serve_windows_lan_connection: a step only once the
// previous exact frame was acknowledged (the model acknowledges at once).
struct Session {
    ModelViewer viewer;
    WindowsLanVisualSender sender;
    VisualClock::time_point start = VisualClock::now();
    explicit Session(const bool decode, WindowsVisualTuning tuning = {}) : viewer(decode), sender(viewer, 1, tuning) {}
    void at(const std::chrono::milliseconds when, std::optional<RawFrame> frame, const bool recover = false,
            const std::function<std::optional<RawFrame>()>& newer = {}) {
        rwn::test::require(!viewer.waiting_for_ack(), "host steps only after the ACK");
        sender.step(std::move(frame), recover, start + when, newer);
    }
};

inline std::uint64_t us(const std::chrono::milliseconds when) {
    return 1000U + static_cast<std::uint64_t>(when.count()) * 1000U;
}

// The final picture after the screen goes quiet is bit-exact, and while it
// moved the Viewer received H.264 that its decoder accepts.
inline void exact_on_idle_final_frame_is_bit_exact() {
    Session session(true);
    session.sender.use_capabilities(both, software_encoder());
    constexpr std::uint32_t w = 640, h = 360;
    auto t = 0ms;
    // A window drag: every frame changes far more than the exact selector.
    RawFrame last;
    for (std::uint32_t i = 0; i < 12; ++i, t += 33ms) {
        last = desktop_frame(w, h, 20U + i * 12U, 30U + i * 5U, 0, us(t));
        session.at(t, last);
    }
    rwn::test::require(session.viewer.showing_video && session.viewer.video_frames >= 10, "video while moving");
    rwn::test::require(session.viewer.decoded_frames + 2U >= session.viewer.video_frames,
                       "the Viewer's decoder takes the stream");
    // Quiet: nothing new from capture until after the refresh delay.
    for (; t < 1200ms; t += 50ms) session.at(t, std::nullopt);
    session.viewer.require_exact(last);
    rwn::test::require(session.viewer.snapshot_commits == 1U, "first refresh is a snapshot (no exact base yet)");
    // A second drag, then quiet: this refresh restores from the retained
    // exact frame with RAW_RECT, not a snapshot.
    for (std::uint32_t i = 0; i < 8; ++i, t += 33ms) {
        last = desktop_frame(w, h, 160U - i * 10U, 90U - i * 4U, 0, us(t));
        session.at(t, last);
    }
    rwn::test::require(session.viewer.showing_video, "video again while moving");
    const auto snapshots = session.viewer.snapshot_commits;
    for (auto quiet = t; t < quiet + 600ms; t += 50ms) session.at(t, std::nullopt);
    session.viewer.require_exact(last);
    rwn::test::require(session.viewer.snapshot_commits == snapshots && session.viewer.rect_commits == 1U,
                       "the refresh is a RAW_RECT restore");
    // Unchanged captures (the cursor moved, DXGI reported a frame) change nothing.
    const auto sent = session.viewer.messages.size();
    session.at(t, last);
    rwn::test::require(session.viewer.messages.size() == sent, "an identical capture sends nothing");
}

// While exact, typing stays exact: tiny RAW_RECT transactions, no video.
inline void small_changes_stay_exact() {
    Session session(false);
    session.sender.use_capabilities(both, software_encoder());
    constexpr std::uint32_t w = 640, h = 360;
    auto t = 0ms;
    session.at(t, desktop_frame(w, h, 40, 40, 0, us(t)));
    for (t = 50ms; t < 700ms; t += 50ms) session.at(t, std::nullopt);
    session.viewer.require_exact(desktop_frame(w, h, 40, 40, 0, us(0ms)));
    const auto video = session.viewer.video_frames;
    RawFrame typed;
    for (std::uint32_t glyph = 1; glyph <= 6; ++glyph, t += 150ms) {
        typed = desktop_frame(w, h, 40, 40, glyph, us(t));
        session.at(t, typed);
        session.viewer.require_exact(typed);
    }
    rwn::test::require(session.viewer.video_frames == video, "typing sent no video");
}

// No encoder (it cannot start, or the factory has none): exact pixels as
// before, and the session goes on.
inline void no_encoder_falls_back_to_exact_pixels() {
    for (const bool throws : {false, true}) {
        Session session(false);
        unsigned attempts{};
        session.sender.use_capabilities(both, [&](const rwn::desktop::VideoSettings&)
                                                  -> std::unique_ptr<rwn::desktop::VideoEncoder> {
            ++attempts;
            if (throws) throw std::runtime_error("no Media Foundation here");
            return nullptr;
        });
        auto t = 0ms;
        RawFrame last;
        for (std::uint32_t i = 0; i < 6; ++i, t += 33ms) {
            last = desktop_frame(320, 240, 10U + i * 9U, 10U + i * 7U, 0, us(t));
            session.at(t, last);
            session.viewer.require_exact(last);
        }
        rwn::test::require(attempts == 1U && session.sender.counters().encoder_failed, "one failed attempt");
        rwn::test::require(session.viewer.video_frames == 0U, "no video");
        rwn::test::require(!session.sender.h264_active(), "exact pixels for the rest of the session");
    }
}

// A Viewer that did not take H.264 (or an older one that never answered)
// receives only exact pixels; the encoder is never even made.
inline void viewer_without_h264_gets_exact_pixels() {
    for (const std::uint32_t answer : {0U, static_cast<std::uint32_t>(rwn::desktop::visual_capability_exact_restore)}) {
        Session session(false);
        bool made = false;
        session.sender.use_capabilities(
            rwn::desktop::negotiate_visual_capabilities(rwn::desktop::VisualCapabilityOffer{both}, answer),
            [&](const rwn::desktop::VideoSettings&) -> std::unique_ptr<rwn::desktop::VideoEncoder> {
                made = true;
                return nullptr;
            });
        auto t = 0ms;
        for (std::uint32_t i = 0; i < 4; ++i, t += 33ms) {
            const auto frame = desktop_frame(320, 240, 10U + i * 30U, 10, 0, us(t));
            session.at(t, frame);
            session.viewer.require_exact(frame);
        }
        rwn::test::require(!made && session.viewer.video_frames == 0U, "exact pixels only");
    }
    // The same, by the default: no use_capabilities call at all.
    Session session(false);
    const auto frame = desktop_frame(320, 240, 10, 10, 0, us(0ms));
    session.at(0ms, frame);
    session.viewer.require_exact(frame);
}

// A refresh on the wire gives way when the screen changes again: no commit,
// video resumes at once, and the next quiet period finishes exact.
inline void refresh_gives_way_to_new_changes() {
    WindowsVisualTuning tuning;
    tuning.exact_piece_bytes = 16U * 1024U;
    tuning.abort_probe_interval = 0ms;
    Session session(true, tuning);
    session.sender.use_capabilities(both, software_encoder());
    constexpr std::uint32_t w = 640, h = 360;
    auto t = 0ms;
    for (std::uint32_t i = 0; i < 4; ++i, t += 33ms) session.at(t, desktop_frame(w, h, 20U + i * 20U, 30, 0, us(t)));
    const auto moved = desktop_frame(w, h, 300, 120, 0, us(t + 500ms));
    unsigned probes{};
    for (t += 400ms; !session.sender.counters().abandoned_refreshes && t < 1000ms; t += 50ms) {
        session.at(t, std::nullopt, false, [&]() -> std::optional<RawFrame> {
            // The first probe sees nothing new, the second the moved window.
            return ++probes < 2 ? std::nullopt : std::optional<RawFrame>{moved};
        });
    }
    rwn::test::require(session.sender.counters().abandoned_refreshes == 1U, "the refresh was abandoned");
    rwn::test::require(session.viewer.showing_video && session.viewer.snapshot_commits == 0U,
                       "video resumed with no commit of the abandoned refresh");
    rwn::test::require(session.viewer.messages.back() == VisualMessageType::h264_access_unit, "the new picture is video");
    for (auto quiet = t; t < quiet + 600ms; t += 50ms) session.at(t, std::nullopt);
    session.viewer.require_exact(moved);
}

// A recovery request (the Viewer lost its picture) while exact resends a
// full snapshot; while video it makes the next refresh a snapshot.
inline void recovery_request_resends_exactly() {
    Session session(false);
    session.sender.use_capabilities(both, software_encoder());
    auto t = 0ms;
    const auto frame = desktop_frame(640, 360, 30, 30, 0, us(t));
    session.at(t, frame);
    for (t = 50ms; t < 600ms; t += 50ms) session.at(t, std::nullopt);
    session.viewer.require_exact(frame);
    const auto snapshots = session.viewer.snapshot_commits;
    session.at(t, std::nullopt, true);
    session.viewer.require_exact(frame);
    rwn::test::require(session.viewer.snapshot_commits == snapshots + 1U, "recovery is a snapshot");
    // While video plays: a snapshot at once, without waiting for quiet.
    RawFrame moving;
    for (std::uint32_t i = 1; i <= 4; ++i) {
        t += 33ms;
        moving = desktop_frame(640, 360, 10U + i * 45U, 10U + i * 25U, 0, us(t));
        session.at(t, moving);
    }
    rwn::test::require(session.viewer.showing_video, "video before the recovery");
    t += 33ms;
    session.at(t, std::nullopt, true);
    session.viewer.require_exact(moving);
    rwn::test::require(session.viewer.snapshot_commits == snapshots + 2U, "recovery during video is a snapshot");
    // A recovery that meets a change restarts video with an IDR (the model
    // checks the STATE_RESET and the keyframe).
    for (std::uint32_t i = 1; i <= 3; ++i) {
        t += 33ms;
        session.at(t, desktop_frame(640, 360, 190U - i * 60U, 110U - i * 30U, 0, us(t)), i == 2);
    }
    rwn::test::require(session.viewer.showing_video, "video resumed after the recovery");
}

inline void rate_controller_follows_the_link() {
    using rwn::preview::VideoRateController;
    auto now = VisualClock::now();
    VideoRateController rate(4000, 500, 8000, now);
    const auto interval = std::chrono::microseconds{33'333};
    // Writes that block for 80 ms per 20 KB frame: the link takes ~2 Mbps.
    for (int i = 0; i < 20; ++i, now += 100ms) rate.on_frame(20'000, 80ms, interval, false, now);
    rwn::test::require(rate.bitrate_kbps() < 2000U && rate.bitrate_kbps() >= 500U, "drops to what the link takes");
    // Keyframes alone never count as congestion.
    const auto low = rate.bitrate_kbps();
    rate.on_frame(200'000, 300ms, interval, true, now);
    rwn::test::require(rate.bitrate_kbps() == low, "an IDR is not congestion");
    // Calm writes: it climbs back, at most to the cap.
    for (int i = 0; i < 400; ++i, now += 100ms) rate.on_frame(10'000, 1ms, interval, false, now);
    rwn::test::require(rate.bitrate_kbps() == 8000U, "climbs back to the cap");
    // Never under the floor.
    for (int i = 0; i < 100; ++i, now += 300ms) rate.on_frame(1'000, 900ms, interval, false, now);
    rwn::test::require(rate.bitrate_kbps() == 500U, "the floor holds");
}

// Bytes on the wire for one desktop scenario at 1080p, H.264 with exact
// refresh against exact pixels only, per phase: 2 s of window drag at 30 fps,
// the quiet second after it (the exact refresh), then 2 s of typing (a glyph
// every 150 ms) and its quiet second.
inline void typical_activity_bandwidth() {
    constexpr std::uint32_t w = 1920, h = 1080;
    struct Phases {
        double drag{}, drag_refresh{}, typing{}, typing_refresh{};
    };
    const auto run = [&](const bool h264) {
        Session session(false);
        if (h264) session.sender.use_capabilities(both, software_encoder());
        auto t = 0ms;
        const auto initial = desktop_frame(w, h, 100, 100, 0, us(t));
        session.at(t, initial);
        for (t = 50ms; t < 1000ms; t += 50ms) session.at(t, std::nullopt);
        Phases phases;
        auto mark = session.viewer.bytes;
        const auto take = [&] {
            const auto bytes = static_cast<double>(session.viewer.bytes - mark);
            mark = session.viewer.bytes;
            return bytes;
        };
        const auto started = std::chrono::steady_clock::now();
        RawFrame last = initial;
        std::uint32_t x = 100, y = 100;
        for (std::uint32_t i = 0; i < 60; ++i, t += 33ms) {
            x = 100U + i * 12U;
            y = 100U + i * 5U;
            last = desktop_frame(w, h, x, y, 0, us(t));
            session.at(t, last);
        }
        phases.drag = take() / 2.0;
        for (auto quiet = t; t < quiet + 1000ms; t += 50ms) session.at(t, std::nullopt);
        session.viewer.require_exact(last);
        phases.drag_refresh = take();
        const auto drag_wall = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
        for (std::uint32_t glyph = 1; glyph <= 13; ++glyph, t += 150ms) {
            last = desktop_frame(w, h, x, y, glyph, us(t));
            session.at(t, last);
        }
        phases.typing = take() / 2.0;
        for (auto quiet = t; t < quiet + 1000ms; t += 50ms) session.at(t, std::nullopt);
        session.viewer.require_exact(last);
        phases.typing_refresh = take();
        std::cout << "  " << (h264 ? "H.264 + exact refresh" : "exact pixels only    ")
                  << ": drag " << static_cast<std::uint64_t>(phases.drag) << " B/s, refresh after drag "
                  << static_cast<std::uint64_t>(phases.drag_refresh) << " B, typing "
                  << static_cast<std::uint64_t>(phases.typing) << " B/s, refresh after typing "
                  << static_cast<std::uint64_t>(phases.typing_refresh) << " B (video frames "
                  << session.sender.counters().video_frames << ", rect frames "
                  << session.sender.counters().rect_frames << ", sender time for the drag " << drag_wall
                  << " s)\n";
        return phases;
    };
    const auto exact = run(false);
    const auto video = run(true);
    std::cout << "  drag: exact/H.264 = " << exact.drag / video.drag << "x\n";
    rwn::test::require(video.drag * 10.0 < exact.drag, "H.264 sends far fewer bytes for moving content");
    rwn::test::require(video.typing <= exact.typing * 1.5, "typing stays exact and as small as before");
}

}  // namespace windows_visual_sender_tests

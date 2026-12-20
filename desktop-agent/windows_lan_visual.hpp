#pragma once

// What the Windows host sends on the visual channel, frame by frame, free of
// sockets and capture so that it can be tested with synthetic frames.
//
// Without H.264 (an older Viewer, a Viewer that declined, or no encoder) it
// sends what the Windows host always sent: a full snapshot, then exact
// RAW_RECT transactions for what changed, each acknowledged by the Viewer.
//
// With H.264 negotiated (visual_capability_h264), as the Mac host does on the
// same RWV2 protocol:
//  - small changes while the picture is exact stay exact (RAW_RECT);
//  - a larger change starts video: STATE_RESET, then an IDR, then P-frames
//    while the screen keeps changing, paced to the frame-rate cap;
//  - after `idle_refresh` without change, one exact refresh makes the picture
//    pixel-exact again (text is never left blurred): RAW_RECT against the
//    Viewer's retained exact frame when it supports exact_restore and the
//    change fits, otherwise a full snapshot. The refresh goes out in pieces;
//    if the screen changes meanwhile it is abandoned (the next STATE_RESET
//    drops it on the Viewer) and video resumes;
//  - an encoder that cannot start or fails falls back to exact pixels for
//    the rest of the session. That never ends the session.

#include "windows_lan_damage.hpp"
#include "rwn/core/content_hash.hpp"
#include "rwn/desktop/desktop.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <exception>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace rwn::preview {

using VisualClock = std::chrono::steady_clock;

// Where the sender writes. send() assigns the visual sequence number.
class WindowsVisualSink {
public:
    virtual ~WindowsVisualSink() = default;
    // Called before the first message of an exact frame with the ACK that
    // frame must bring back, so that an early ACK still matches; nullopt when
    // an exact frame was abandoned before its commit.
    virtual void expect_ack(std::optional<desktop::FrameCommitAck> ack) = 0;
    virtual void send(desktop::VisualMessageType type, std::uint8_t flags, std::uint64_t epoch,
                      std::uint64_t frame_id, std::uint64_t captured_at_us,
                      std::span<const std::byte> payload) = 0;
};

// Makes the H.264 encoder for a surface. Returning null or throwing means no
// encoder: the session stays on exact pixels.
using WindowsVideoEncoderFactory =
    std::function<std::unique_ptr<desktop::VideoEncoder>(const desktop::VideoSettings&)>;

struct WindowsVisualTuning {
    // Quiet time after the last change before the exact refresh.
    std::chrono::milliseconds idle_refresh{400};
    std::uint32_t frames_per_second{30};
    // While exact, a change of at most this many RAW_RECT bytes stays exact.
    std::size_t exact_selector_bytes{desktop::default_raw_rect_selector_bytes};
    // Largest single message of an exact refresh: the granularity at which a
    // refresh can be abandoned.
    std::size_t exact_piece_bytes{128U * 1024U};
    // How often a refresh on the wire looks for a newer capture.
    std::chrono::milliseconds abort_probe_interval{50};
    std::uint32_t keyframe_interval{600};
    std::uint32_t minimum_bitrate_kbps{500};
    // Scaled by pixel count for other sizes (at least 1.5 Mbps).
    std::uint32_t maximum_bitrate_kbps_1080p{8000};
};

// The video bitrate for the link. There is no video ACK in RWV2, so the
// signal is TCP back-pressure: when handing one access unit to the socket
// takes more than half a frame interval, the socket buffer is full and the
// link is the limit. The bitrate then drops towards what the link took;
// after a calm second it climbs again, up to the cap.
class VideoRateController {
public:
    VideoRateController(const std::uint32_t start_kbps, const std::uint32_t floor_kbps,
                        const std::uint32_t cap_kbps, const VisualClock::time_point now)
        : floor_(floor_kbps), cap_(std::max(floor_kbps, cap_kbps)),
          current_(std::clamp(start_kbps, floor_, cap_)), calm_since_(now), changed_at_(now) {}

    void on_frame(const std::size_t bytes, const std::chrono::microseconds write_time,
                  const std::chrono::microseconds frame_interval, const bool keyframe,
                  const VisualClock::time_point now) {
        using namespace std::chrono_literals;
        // An IDR is large by nature; judge the link by ordinary frames.
        if (!keyframe && write_time > frame_interval / 2) {
            calm_since_ = now;
            if (now - changed_at_ < 250ms) return;
            const auto micros = std::max<std::int64_t>(1, write_time.count());
            const auto achieved_kbps = static_cast<std::uint64_t>(bytes) * 8U * 1000U /
                                       static_cast<std::uint64_t>(micros);
            const auto target = std::min<std::uint64_t>(current_ * 3ULL / 4ULL, achieved_kbps * 9ULL / 10ULL);
            current_ = static_cast<std::uint32_t>(std::clamp<std::uint64_t>(target, floor_, cap_));
            changed_at_ = now;
            return;
        }
        if (now - calm_since_ >= 1s && now - changed_at_ >= 1s && current_ < cap_) {
            current_ = std::min(cap_, current_ + std::max(current_ / 8U, 100U));
            changed_at_ = now;
        }
    }
    [[nodiscard]] std::uint32_t bitrate_kbps() const noexcept { return current_; }
    [[nodiscard]] std::uint32_t cap_kbps() const noexcept { return cap_; }

private:
    std::uint32_t floor_;
    std::uint32_t cap_;
    std::uint32_t current_;
    VisualClock::time_point calm_since_;
    VisualClock::time_point changed_at_;
};

struct WindowsVisualCounters {
    std::uint64_t snapshots{};
    std::uint64_t rect_frames{};
    std::uint64_t rectangles{};
    std::uint64_t video_frames{};
    std::uint64_t keyframes{};
    std::uint64_t exact_refreshes{};
    std::uint64_t abandoned_refreshes{};
    std::uint64_t video_bytes{};
    std::uint64_t exact_bytes{};
    bool encoder_failed{};
};

class WindowsLanVisualSender {
public:
    WindowsLanVisualSender(WindowsVisualSink& sink, const std::uint64_t generation,
                           WindowsVisualTuning tuning = {})
        : sink_(sink), generation_(generation), tuning_(tuning) {
        if (generation_ == 0 || tuning_.frames_per_second == 0 || tuning_.exact_piece_bytes == 0)
            throw std::invalid_argument("invalid Windows visual sender settings");
    }

    // What the negotiation settled (negotiate_visual_capabilities) and how to
    // make the encoder. Without visual_capability_h264 or a factory, exact
    // pixels only. Call before the first step.
    void use_capabilities(const std::uint32_t negotiated, WindowsVideoEncoderFactory factory) {
        h264_ = (negotiated & desktop::visual_capability_h264) != 0 && factory != nullptr;
        exact_restore_ = h264_ && (negotiated & desktop::visual_capability_exact_restore) != 0;
        factory_ = std::move(factory);
    }

    // One decision. `source` is a new capture, or nothing new; `recover` is
    // the Viewer's request for a full snapshot. `newer` returns a newer
    // capture if one is available; it is polled while an exact refresh is on
    // the wire so the refresh can give way to video.
    void step(std::optional<desktop::RawFrame> source, const bool recover, const VisualClock::time_point now,
              const std::function<std::optional<desktop::RawFrame>()>& newer = {}) {
        if (recover) {
            recover_pending_ = true;
            if (h264_) {
                // The Viewer lost its picture: a full snapshot now, and any
                // video after it starts again with STATE_RESET and an IDR.
                exact_valid_ = false;
                if (mode_ == Mode::video) mode_ = Mode::interrupted;
            }
        }
        if (source) normalize(*source);
        if (!h264_) {
            exact_step(std::move(source));
            return;
        }
        // A change the encoder held back is retried even when the screen
        // has not changed again since.
        if (!source && pending_change_) source = std::exchange(pending_change_, std::nullopt);
        if (source) {
            const bool changed = !sent_ || !same_layout(*sent_, *source) || sent_->bgra != source->bgra;
            if (changed) {
                handle_change(std::move(*source), now);
                return;
            }
        }
        if (!sent_ || mode_ == Mode::exact) {
            // A recovery request while exact: resend everything exactly.
            if (recover_pending_ && sent_) exact_refresh(now, newer);
            return;
        }
        if (recover_pending_ || now - last_change_ >= tuning_.idle_refresh) exact_refresh(now, newer);
    }

    // How long to wait before capturing the next video frame (frame-rate cap).
    [[nodiscard]] std::chrono::milliseconds pacing_delay(const VisualClock::time_point now) const {
        if (mode_ != Mode::video || !last_video_at_) return std::chrono::milliseconds{0};
        const auto next = *last_video_at_ + frame_interval();
        return next > now ? std::chrono::ceil<std::chrono::milliseconds>(next - now)
                          : std::chrono::milliseconds{0};
    }

    // The epoch cursor messages carry; 0 before the first frame.
    [[nodiscard]] std::uint64_t epoch() const noexcept { return epoch_; }
    [[nodiscard]] bool h264_active() const noexcept { return h264_; }
    [[nodiscard]] bool showing_video() const noexcept { return mode_ == Mode::video; }
    [[nodiscard]] const WindowsVisualCounters& counters() const noexcept { return counters_; }
    [[nodiscard]] std::uint32_t bitrate_kbps() const noexcept { return rate_ ? rate_->bitrate_kbps() : 0U; }

private:
    enum class Mode { none, exact, video, interrupted };
    enum class Kind { none, snapshot, rect, video };

    [[nodiscard]] std::chrono::microseconds frame_interval() const {
        return std::chrono::microseconds{1'000'000 / tuning_.frames_per_second};
    }

    static void normalize(desktop::RawFrame& frame) {
        if (frame.bgra.size() > desktop::maximum_snapshot_total_bytes)
            throw std::runtime_error("Windows capture exceeds snapshot size limit");
        for (std::size_t i = 3; i < frame.bgra.size(); i += 4) frame.bgra[i] = std::byte{255};
    }

    static bool same_layout(const desktop::RawFrame& a, const desktop::RawFrame& b) noexcept {
        return a.width == b.width && a.height == b.height && a.row_stride == b.row_stride;
    }

    void send(const desktop::VisualMessageType type, const std::uint8_t flags, const std::uint64_t frame_id,
              const std::uint64_t captured_at_us, const std::span<const std::byte> payload) {
        sink_.send(type, flags, epoch_, frame_id, std::max<std::uint64_t>(captured_at_us, 1), payload);
    }

    // ---- exact pixels only: the Windows host's original stream -------------
    void exact_step(std::optional<desktop::RawFrame> source) {
        std::optional<std::vector<desktop::VisualRawRect>> patches;
        if (source) {
            if (!recover_pending_ && exact_valid_ && same_layout(*exact_, *source)) {
                patches = pack_windows_lan_damage(*exact_, *source, exact_frame_id_);
                if (patches && patches->empty()) return;
            }
        } else if (!exact_ || !recover_pending_) {
            return;
        }
        recover_pending_ = false;
        auto target = source ? std::move(*source) : *exact_;
        const bool reset = !patches || last_kind_ != Kind::rect;
        if (reset) ++epoch_;
        const auto frame_id = ++frame_id_;
        const auto digest = patches ? desktop::advance_canonical_rect_digest(digest_, frame_id, *patches)
                                    : core::sha256(target.bgra);
        sink_.expect_ack(desktop::FrameCommitAck{generation_, epoch_, frame_id, digest});
        if (reset) {
            send(desktop::VisualMessageType::state_reset, 0, frame_id, target.captured_at_us,
                 desktop::encode_visual_state_reset(
                     {patches ? desktop::VisualStateResetReason::representation_transition
                              : desktop::VisualStateResetReason::snapshot_required}));
        }
        if (patches) {
            for (const auto& rectangle : *patches) send_rect(rectangle, frame_id, target.captured_at_us);
            send(desktop::VisualMessageType::frame_commit, desktop::visual_flag_frame_final, frame_id,
                 target.captured_at_us, desktop::encode_visual_frame_commit({patches->front().base_frame_id}));
            ++counters_.rect_frames;
            counters_.rectangles += patches->size();
        } else {
            send_snapshot(target, frame_id, {});
            ++counters_.snapshots;
        }
        exact_committed(std::move(target), frame_id, digest, patches ? Kind::rect : Kind::snapshot);
        sent_ = exact_;
    }

    void exact_committed(desktop::RawFrame target, const std::uint64_t frame_id,
                         const std::array<std::byte, 32>& digest, const Kind kind) {
        exact_ = std::move(target);
        exact_frame_id_ = frame_id;
        digest_ = digest;
        exact_valid_ = true;
        last_kind_ = kind;
        mode_ = Mode::exact;
    }

    void send_rect(const desktop::VisualRawRect& rectangle, const std::uint64_t frame_id,
                   const std::uint64_t captured_at_us) {
        const auto payload = desktop::encode_visual_raw_rect(rectangle);
        counters_.exact_bytes += payload.size() + desktop::visual_message_header_size;
        send(desktop::VisualMessageType::raw_rect, 0, frame_id, captured_at_us, payload);
    }

    // Sends the snapshot chunks; false when `abandon` said to stop.
    bool send_snapshot(const desktop::RawFrame& target, const std::uint64_t frame_id,
                       const std::function<bool()>& abandon) {
        const auto count = target.bgra.size();
        for (std::size_t offset = 0; offset < count;) {
            if (abandon && abandon()) return false;
            const auto size = std::min(count - offset, desktop::maximum_snapshot_wire_chunk_bytes);
            const auto bytes = std::span(target.bgra).subspan(offset, size);
            const auto chunk = desktop::encode_visual_full_snapshot_chunk({
                .surface_width = target.width,
                .surface_height = target.height,
                .row_stride = target.row_stride,
                .total_bytes = static_cast<std::uint32_t>(count),
                .chunk_offset = static_cast<std::uint32_t>(offset),
                .chunk = {bytes.begin(), bytes.end()},
            });
            offset += size;
            counters_.exact_bytes += chunk.size() + desktop::visual_message_header_size;
            send(desktop::VisualMessageType::full_snapshot, offset == count ? desktop::visual_flag_frame_final : 0,
                 frame_id, target.captured_at_us, chunk);
        }
        send(desktop::VisualMessageType::frame_commit, desktop::visual_flag_frame_final, frame_id,
             target.captured_at_us, desktop::encode_visual_frame_commit({0}));
        return true;
    }

    // ---- H.264 with exact refresh ---------------------------------------
    void handle_change(desktop::RawFrame source, const VisualClock::time_point now) {
        last_change_ = now;
        recover_pending_ = false;
        pending_change_.reset();
        // H.264 needs even dimensions; an odd-sized desktop stays exact.
        if (((source.width | source.height) & 1U) != 0U) {
            sent_ = std::move(source);
            exact_refresh(now, {});
            return;
        }
        // While exact, a small change stays exact.
        if (mode_ == Mode::exact && exact_valid_ && same_layout(*exact_, source)) {
            auto patches = pack_windows_lan_damage(*exact_, source, exact_frame_id_);
            if (patches && !patches->empty() && rect_bytes(*patches) <= tuning_.exact_selector_bytes) {
                send_exact_rects(std::move(source), std::move(*patches), last_kind_ != Kind::rect, {});
                return;
            }
        }
        if (send_video(source, now)) return;
        // The encoder is gone: continue on exact pixels from what the Viewer
        // holds exactly, or from a fresh snapshot.
        if (!h264_) exact_step(std::move(source));
        // The encoder held the frame back: try it again at the next step.
        else pending_change_ = std::move(source);
    }

    static std::size_t rect_bytes(const std::vector<desktop::VisualRawRect>& patches) noexcept {
        std::size_t bytes{};
        for (const auto& rectangle : patches)
            bytes += rectangle.bgra.size() + desktop::visual_raw_rect_payload_header_bytes;
        return bytes;
    }

    // False when no access unit went out (the encoder held the frame back or
    // failed; on failure H.264 is off for the rest of the session).
    bool send_video(const desktop::RawFrame& source, const VisualClock::time_point now) {
        const bool transition = mode_ != Mode::video;
        desktop::VideoFrame frame;
        try {
            if (!encoder_ || encoder_width_ != source.width || encoder_height_ != source.height) {
                encoder_.reset();
                const auto settings = video_settings(source.width, source.height, now);
                encoder_ = factory_(settings);
                if (!encoder_) throw std::runtime_error("no H.264 encoder");
                encoder_width_ = source.width;
                encoder_height_ = source.height;
            }
            frame = encoder_->encode(source, video_settings(source.width, source.height, now), transition);
        } catch (const std::exception& error) {
            disable_h264(error.what());
            return false;
        }
        if (frame.encoded.empty()) {
            if (++empty_outputs_ >= 30) disable_h264("the encoder produced no output");
            return false;
        }
        empty_outputs_ = 0;
        if (transition && !frame.keyframe) {
            if (++missing_keyframes_ >= 3) disable_h264("the encoder ignored keyframe requests");
            return false;
        }
        missing_keyframes_ = 0;
        if (transition) {
            ++epoch_;
            send(desktop::VisualMessageType::state_reset, 0, frame_id_ + 1, source.captured_at_us,
                 desktop::encode_visual_state_reset({desktop::VisualStateResetReason::representation_transition}));
            mode_ = Mode::video;
            last_kind_ = Kind::video;
        }
        const auto frame_id = ++frame_id_;
        const auto payload = desktop::encode_visual_h264_access_unit({
            .width = source.width, .height = source.height, .encoded = std::move(frame.encoded)});
        const auto write_started = VisualClock::now();
        send(desktop::VisualMessageType::h264_access_unit,
             static_cast<std::uint8_t>(desktop::visual_flag_frame_final |
                                       (frame.keyframe ? desktop::visual_flag_keyframe : 0U)),
             frame_id, source.captured_at_us, payload);
        const auto write_time =
            std::chrono::duration_cast<std::chrono::microseconds>(VisualClock::now() - write_started);
        rate_->on_frame(payload.size(), write_time, frame_interval(), frame.keyframe, now);
        ++counters_.video_frames;
        if (frame.keyframe) ++counters_.keyframes;
        counters_.video_bytes += payload.size() + desktop::visual_message_header_size;
        sent_ = source;
        last_video_at_ = now;
        return true;
    }

    desktop::VideoSettings video_settings(const std::uint32_t width, const std::uint32_t height,
                                          const VisualClock::time_point now) {
        if (!rate_ || rate_width_ != width || rate_height_ != height) {
            const auto pixels = static_cast<std::uint64_t>(width) * height;
            const auto cap = std::max<std::uint64_t>(
                1500U, tuning_.maximum_bitrate_kbps_1080p * pixels / (1920ULL * 1080ULL));
            const auto capped = static_cast<std::uint32_t>(std::min<std::uint64_t>(cap, 100'000U));
            rate_.emplace(capped / 2U, tuning_.minimum_bitrate_kbps, capped, now);
            rate_width_ = width;
            rate_height_ = height;
        }
        return {.width = width, .height = height, .frames_per_second = tuning_.frames_per_second,
                .bitrate_kbps = rate_->bitrate_kbps(), .keyframe_interval = tuning_.keyframe_interval};
    }

    void disable_h264(const std::string_view reason) {
        std::cerr << "Windows H.264 unavailable, continuing with exact pixels: " << reason << '\n';
        h264_ = false;
        exact_restore_ = false;
        encoder_.reset();
        counters_.encoder_failed = true;
        // The exact path continues from what the Viewer holds exactly. After
        // video (or nothing yet) that is nothing: the next frame is a snapshot.
        if (mode_ != Mode::exact) {
            exact_valid_ = false;
            last_kind_ = Kind::none;
        }
    }

    // The exact refresh of the latest content. Abandoned (and video resumed)
    // when `newer` brings a different picture while it is on the wire.
    void exact_refresh(const VisualClock::time_point now,
                       const std::function<std::optional<desktop::RawFrame>()>& newer) {
        recover_pending_ = false;
        auto target = *sent_;
        std::optional<std::vector<desktop::VisualRawRect>> patches;
        // RAW_RECT against what the Viewer holds exactly: always while exact,
        // after video only when it kept that frame (exact_restore).
        if ((mode_ == Mode::exact || exact_restore_) && exact_valid_ && same_layout(*exact_, target)) {
            patches = pack_windows_lan_damage(*exact_, target, exact_frame_id_);
            if (patches && patches->empty()) {
                // Back to the exact picture: one pixel re-enters exact mode.
                patches->push_back(single_pixel(target, exact_frame_id_));
            }
            if (patches) patches = split_into_pieces(std::move(*patches));
        }
        ++counters_.exact_refreshes;
        std::optional<desktop::RawFrame> replacement;
        auto last_probe = VisualClock::now();
        const auto abandon = [&]() -> bool {
            if (!newer) return false;
            const auto probe_now = VisualClock::now();
            if (probe_now - last_probe < tuning_.abort_probe_interval) return false;
            last_probe = probe_now;
            auto candidate = newer();
            if (!candidate) return false;
            normalize(*candidate);
            if (same_layout(*candidate, target) && candidate->bgra == target.bgra) return false;
            replacement = std::move(candidate);
            return true;
        };
        bool complete{};
        if (patches) {
            complete = send_exact_rects(std::move(target), std::move(*patches), true, abandon);
        } else {
            ++epoch_;
            const auto frame_id = ++frame_id_;
            const auto digest = core::sha256(target.bgra);
            sink_.expect_ack(desktop::FrameCommitAck{generation_, epoch_, frame_id, digest});
            send(desktop::VisualMessageType::state_reset, 0, frame_id, target.captured_at_us,
                 desktop::encode_visual_state_reset({desktop::VisualStateResetReason::snapshot_required}));
            complete = send_snapshot(target, frame_id, abandon);
            if (complete) {
                ++counters_.snapshots;
                exact_committed(std::move(target), frame_id, digest, Kind::snapshot);
            }
        }
        if (complete) {
            sent_ = exact_;
            return;
        }
        // Abandoned: no commit, no ACK. The Viewer drops the partial frame at
        // the STATE_RESET that starts video again.
        sink_.expect_ack(std::nullopt);
        ++counters_.abandoned_refreshes;
        mode_ = Mode::interrupted;
        if (replacement) handle_change(std::move(*replacement), now);
    }

    static desktop::VisualRawRect single_pixel(const desktop::RawFrame& target, const std::uint64_t base) {
        desktop::VisualRawRect pixel{
            .base_frame_id = base, .surface_width = target.width, .surface_height = target.height,
            .x = 0, .y = 0, .width = 1, .height = 1, .row_stride = 4,
            .bgra = {target.bgra.begin(), target.bgra.begin() + 4},
        };
        return pixel;
    }

    // Horizontal bands of at most exact_piece_bytes each, within the RWV2
    // limit of rectangles per transaction.
    std::vector<desktop::VisualRawRect> split_into_pieces(std::vector<desktop::VisualRawRect> patches) const {
        std::size_t pieces{};
        for (const auto& rectangle : patches) {
            const auto rows = std::max<std::size_t>(1, tuning_.exact_piece_bytes / rectangle.row_stride);
            pieces += (rectangle.height + rows - 1) / rows;
        }
        if (pieces > desktop::maximum_raw_rect_transaction_count) return patches;
        std::vector<desktop::VisualRawRect> result;
        result.reserve(pieces);
        for (auto& rectangle : patches) {
            const auto rows = static_cast<std::uint32_t>(
                std::max<std::size_t>(1, tuning_.exact_piece_bytes / rectangle.row_stride));
            if (rectangle.height <= rows) {
                result.push_back(std::move(rectangle));
                continue;
            }
            for (std::uint32_t top = 0; top < rectangle.height; top += rows) {
                const auto height = std::min(rows, rectangle.height - top);
                const auto first = rectangle.bgra.begin() +
                                   static_cast<std::ptrdiff_t>(static_cast<std::size_t>(top) * rectangle.row_stride);
                result.push_back({
                    .base_frame_id = rectangle.base_frame_id,
                    .surface_width = rectangle.surface_width,
                    .surface_height = rectangle.surface_height,
                    .x = rectangle.x, .y = rectangle.y + top,
                    .width = rectangle.width, .height = height,
                    .row_stride = rectangle.row_stride,
                    .bgra = {first, first + static_cast<std::ptrdiff_t>(
                                            static_cast<std::size_t>(height) * rectangle.row_stride)},
                });
            }
        }
        return result;
    }

    // One RAW_RECT transaction against the retained exact frame. False when
    // `abandon` stopped it before the commit.
    bool send_exact_rects(desktop::RawFrame target, std::vector<desktop::VisualRawRect> patches, const bool reset,
                          const std::function<bool()>& abandon) {
        if (reset) ++epoch_;
        const auto frame_id = ++frame_id_;
        const auto digest = desktop::advance_canonical_rect_digest(digest_, frame_id, patches);
        sink_.expect_ack(desktop::FrameCommitAck{generation_, epoch_, frame_id, digest});
        if (reset) {
            send(desktop::VisualMessageType::state_reset, 0, frame_id, target.captured_at_us,
                 desktop::encode_visual_state_reset({desktop::VisualStateResetReason::representation_transition}));
        }
        for (const auto& rectangle : patches) {
            if (abandon && abandon()) return false;
            send_rect(rectangle, frame_id, target.captured_at_us);
        }
        send(desktop::VisualMessageType::frame_commit, desktop::visual_flag_frame_final, frame_id,
             target.captured_at_us, desktop::encode_visual_frame_commit({patches.front().base_frame_id}));
        ++counters_.rect_frames;
        counters_.rectangles += patches.size();
        exact_committed(std::move(target), frame_id, digest, Kind::rect);
        sent_ = exact_;
        return true;
    }

    WindowsVisualSink& sink_;
    std::uint64_t generation_;
    WindowsVisualTuning tuning_;
    WindowsVideoEncoderFactory factory_;
    std::unique_ptr<desktop::VideoEncoder> encoder_;
    std::uint32_t encoder_width_{};
    std::uint32_t encoder_height_{};
    std::optional<VideoRateController> rate_;
    std::uint32_t rate_width_{};
    std::uint32_t rate_height_{};
    bool h264_{};
    bool exact_restore_{};
    bool recover_pending_{};
    unsigned missing_keyframes_{};
    unsigned empty_outputs_{};
    Mode mode_{Mode::none};
    Kind last_kind_{Kind::none};
    std::uint64_t epoch_{};
    std::uint64_t frame_id_{};
    // What the Viewer last received, in any representation.
    std::optional<desktop::RawFrame> sent_;
    // What the Viewer holds exactly (its retained exact frame).
    std::optional<desktop::RawFrame> exact_;
    // A change the encoder held back, sent at the next step.
    std::optional<desktop::RawFrame> pending_change_;
    std::uint64_t exact_frame_id_{};
    std::array<std::byte, 32> digest_{};
    bool exact_valid_{};
    VisualClock::time_point last_change_{};
    std::optional<VisualClock::time_point> last_video_at_;
    WindowsVisualCounters counters_;
};

}  // namespace rwn::preview

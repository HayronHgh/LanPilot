#pragma once
// The Windows host's visual stream (the shared hybrid controller with the
// CPU exact source and the Media Foundation encoder) against a model of the
// Viewer: every message is validated as the Viewer validates it, exact
// frames are applied to the Viewer's canvas and acknowledged with the digest
// the Viewer computes, and video is decoded with the Viewer's Media
// Foundation decoder. Time is a manual clock.
#include "../desktop-agent/windows_lan_visual.hpp"
#include "rwn/core/content_hash.hpp"
#include "rwn/desktop/desktop.hpp"
#include "rwn/platform/windows/desktop_runtime.hpp"
#include "rwn/platform/windows/video_encoder.hpp"
#include "progressive_patcher_tests.hpp"
#include "rwn/desktop/lz4_block.hpp"
#include "rwn/desktop/pixel_batch.hpp"
#include "simulated_link.hpp"
#include "test_support.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace windows_hybrid_stream_tests {

using namespace std::chrono_literals;
namespace win = rwn::platform::windows;
using rwn::desktop::FrameCommitAck;
using rwn::desktop::HybridVisualMode;
using rwn::desktop::RawFrame;
using rwn::desktop::VisualMessageType;
using rwn::preview::VisualClock;
using rwn::preview::WindowsHybridVisualStream;

class ModelViewer final : public rwn::desktop::HybridVisualWire {
public:
    explicit ModelViewer(const bool decode_video,
                         const rwn::desktop::VideoCodec codec = rwn::desktop::VideoCodec::h264)
        : codec_(codec) {
        if (decode_video) decoder_ = std::make_unique<win::WindowsMediaFoundationH264Decoder>(nullptr, codec);
    }

    void write(const VisualMessageType type, const std::uint8_t flags, const std::uint64_t epoch,
               const std::uint64_t frame_id, const std::uint64_t captured_at_us,
               const std::span<const std::byte> payload, bool) override {
        using namespace rwn::desktop;
        const VisualMessageHeader header{type, flags, static_cast<std::uint32_t>(payload.size()), 1,
                                         epoch, ++sequence_, frame_id, captured_at_us};
        // As on the wire: the header round-trips and the payload validates.
        const auto decoded = decode_visual_message_header(encode_visual_message_header(header));
        validate_visual_message_payload(decoded, payload);
        rwn::test::require(epoch >= epoch_, "epochs never go back");
        messages.push_back(type);
        flags_of_messages.push_back(flags);
        bytes += payload.size() + visual_message_header_size;
        switch (type) {
        case VisualMessageType::state_reset:
            rwn::test::require(epoch > epoch_, "STATE_RESET advances the epoch");
            epoch_ = epoch;
            // A partial frame is dropped. The picture shown stays; the
            // exact frame stays the base of RAW_RECT unless a snapshot is
            // required.
            snapshot_.clear();
            rects_.clear();
            if (decode_visual_state_reset(payload).reason == VisualStateResetReason::snapshot_required)
                exact_frame_id_ = 0;
            if (decoder_) decoder_->flush_representation();
            ++resets;
            return;
        case VisualMessageType::full_snapshot: {
            rwn::test::require(epoch == epoch_, "a snapshot is in the epoch of its STATE_RESET");
            const auto chunk = decode_visual_full_snapshot_chunk(payload);
            rwn::test::require(chunk.chunk_offset == snapshot_.size(), "contiguous snapshot");
            snapshot_.insert(snapshot_.end(), chunk.chunk.begin(), chunk.chunk.end());
            snapshot_width_ = chunk.surface_width;
            snapshot_height_ = chunk.surface_height;
            return;
        }
        case VisualMessageType::raw_rect: {
            auto rectangle = decode_visual_raw_rect(payload);
            rwn::test::require(epoch == epoch_ && !showing_video, "RAW_RECT only in an exact epoch");
            rwn::test::require(exact_frame_id_ != 0 && rectangle.base_frame_id == exact_frame_id_,
                               "RAW_RECT is based on the exact frame the Viewer holds");
            rects_.push_back(std::move(rectangle));
            return;
        }
        case VisualMessageType::exact_restore: {
            rwn::test::require(progressive && epoch == epoch_, "restores only to a progressive Viewer, in its epoch");
            const auto restore = decode_visual_exact_restore(payload);
            ensure_progressive(restore.surface_width, restore.surface_height);
            for (const auto& rect : restore.rects)
                for (auto y = rect.y; y < rect.y + rect.height; ++y) {
                    const auto offset = (static_cast<std::size_t>(y) * width_ + rect.x) * 4U;
                    std::copy_n(exact_.begin() + static_cast<std::ptrdiff_t>(offset), rect.width * 4U,
                                shown_.begin() + static_cast<std::ptrdiff_t>(offset));
                }
            for (const auto& rect : restore.rects) represent(rect, shown_, width_);
            ++restores;
            return;
        }
        case VisualMessageType::lz4_rect: {
            rwn::test::require(progressive && epoch == epoch_, "patches only to a progressive Viewer, in its epoch");
            const auto block = decode_visual_lz4_rect(payload);
            ensure_progressive(block.surface_width, block.surface_height);
            const auto pixels = decode_visual_lz4_pixels(block);
            for (std::uint32_t row = 0; row < block.height; ++row) {
                const auto offset = (static_cast<std::size_t>(block.y + row) * width_ + block.x) * 4U;
                const auto from = pixels.begin() + static_cast<std::ptrdiff_t>(row * block.width * 4U);
                std::copy_n(from, block.width * 4U, exact_.begin() + static_cast<std::ptrdiff_t>(offset));
                std::copy_n(from, block.width * 4U, shown_.begin() + static_cast<std::ptrdiff_t>(offset));
            }
            represent({block.x, block.y, block.width, block.height}, shown_, width_);
            ++patches;
            return;
        }
        case VisualMessageType::pixel_batch: {
            rwn::test::require(progressive && coded && epoch == epoch_, "batches only with coded, in the epoch");
            const auto batch = decode_visual_pixel_batch(payload);
            ensure_progressive(batch.surface_width, batch.surface_height);
            const auto pixels = decode_visual_pixel_batch_pixels(batch);
            auto from = pixels.begin();
            for (const auto& rect : batch.rects)
                for (std::uint32_t row = 0; row < rect.height; ++row, from += rect.width * 4U) {
                    const auto offset = (static_cast<std::size_t>(rect.y + row) * width_ + rect.x) * 4U;
                    std::copy_n(from, rect.width * 4U, exact_.begin() + static_cast<std::ptrdiff_t>(offset));
                    std::copy_n(from, rect.width * 4U, shown_.begin() + static_cast<std::ptrdiff_t>(offset));
                }
            for (const auto& rect : batch.rects) represent(rect, shown_, width_);
            ++batches;
            return;
        }
        case VisualMessageType::surface_copy: {
            rwn::test::require(progressive && objects && epoch == epoch_, "copies only with objects, in the epoch");
            const auto copy = decode_visual_surface_copy(payload);
            validate_visual_surface_copy(copy, width_, height_);
            // The source read whole, then written to both pictures.
            std::vector<std::byte> block(static_cast<std::size_t>(copy.width) * copy.height * 4U);
            for (std::uint32_t row = 0; row < copy.height; ++row)
                std::copy_n(exact_.begin() + static_cast<std::ptrdiff_t>(
                                                 (static_cast<std::size_t>(copy.src_y + row) * width_ + copy.src_x) * 4U),
                            copy.width * 4U, block.begin() + static_cast<std::ptrdiff_t>(row * copy.width * 4U));
            for (std::uint32_t row = 0; row < copy.height; ++row) {
                const auto offset = (static_cast<std::size_t>(copy.dst_y + row) * width_ + copy.dst_x) * 4U;
                const auto from = block.begin() + static_cast<std::ptrdiff_t>(row * copy.width * 4U);
                std::copy_n(from, copy.width * 4U, exact_.begin() + static_cast<std::ptrdiff_t>(offset));
                std::copy_n(from, copy.width * 4U, shown_.begin() + static_cast<std::ptrdiff_t>(offset));
            }
            represent({copy.dst_x, copy.dst_y, copy.width, copy.height}, shown_, width_);
            ++copies;
            return;
        }
        case VisualMessageType::lz4_coarse_rect: {
            rwn::test::require(progressive && objects && epoch == epoch_, "coarse only with objects, in the epoch");
            const auto rect = decode_visual_lz4_coarse_rect(payload);
            ensure_progressive(rect.surface_width, rect.surface_height);
            const auto big = upscale_coarse_pixels(rect, decode_visual_lz4_coarse_pixels(rect));
            for (std::uint32_t row = 0; row < rect.height; ++row)
                std::copy_n(big.begin() + static_cast<std::ptrdiff_t>(row * rect.width * 4U), rect.width * 4U,
                            shown_.begin() + static_cast<std::ptrdiff_t>(
                                                 (static_cast<std::size_t>(rect.y + row) * width_ + rect.x) * 4U));
            if (capture_at)
                if (const auto* capture = capture_at(captured_at_us))
                    represent({rect.x, rect.y, rect.width, rect.height}, capture->bgra, width_);
            ++coarse;
            return;
        }
        case VisualMessageType::frame_commit: {
            rwn::test::require(epoch == epoch_, "a commit is in the current epoch");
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
                for (const auto& rectangle : rects_)
                    represent({rectangle.x, rectangle.y, rectangle.width, rectangle.height}, exact_, width_);
                ++rect_commits;
                rects_.clear();
            } else if (progressive && snapshot_.empty()) {
                // Progressive: the retained exact picture, as patched.
                rwn::test::require(shown_ == exact_, "every block restored or patched before the commit");
                digest = rwn::core::sha256(exact_);
                ++patch_commits;
            } else {
                rwn::test::require(!snapshot_.empty() &&
                                       snapshot_.size() ==
                                           static_cast<std::size_t>(snapshot_width_) * snapshot_height_ * 4U,
                                   "complete snapshot");
                exact_ = std::move(snapshot_);
                if (progressive) shown_ = exact_;
                snapshot_.clear();
                width_ = snapshot_width_;
                height_ = snapshot_height_;
                digest = rwn::core::sha256(exact_);
                represent({0, 0, width_, height_}, exact_, width_);
                ++snapshot_commits;
            }
            digest_ = digest;
            exact_frame_id_ = frame_id;
            showing_video = false;
            pending_acks.push_back(FrameCommitAck{1, epoch, frame_id, digest});
            return;
        }
        case VisualMessageType::h264_access_unit:
        case VisualMessageType::h265_access_unit: {
            rwn::test::require(type == visual_video_message_type(codec_), "video in the negotiated codec");
            const bool keyframe = (flags & visual_flag_keyframe) != 0;
            if (video_epoch_ != epoch) {
                rwn::test::require(keyframe, "video in a new epoch begins with an IDR");
                video_epoch_ = epoch;
            }
            showing_video = true;
            exact_frame_id_ = 0;
            // Video over the shown picture; the retained exact one stays.
            if (progressive) std::ranges::fill(shown_, std::byte{0xEE});
            if (capture_at)
                if (const auto* capture = capture_at(captured_at_us))
                    represent({0, 0, capture->width, capture->height}, capture->bgra, capture->width);
            ++video_frames;
            if (keyframe) ++keyframes;
            if (decoder_) {
                auto unit = decode_visual_h264_access_unit(payload);
                const VideoFrame frame{.frame_id = frame_id, .representation_epoch = epoch,
                                       .captured_at_us = captured_at_us, .width = unit.width,
                                       .height = unit.height, .codec = codec_, .keyframe = keyframe,
                                       .encoded = std::move(unit.encoded)};
                if (auto picture = decoder_->submit_nv12(frame)) {
                    ++decoded_frames;
                    if (on_picture) on_picture(*picture);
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
    void flush() override {}

    // The ACK for the latest commit, as the Viewer sends it.
    [[nodiscard]] std::optional<FrameCommitAck> take_ack() {
        if (pending_acks.empty()) return std::nullopt;
        auto ack = pending_acks.back();
        pending_acks.clear();
        return ack;
    }

    // The picture the Viewer shows is exact (its epoch committed) and equal
    // to `frame`.
    void require_exact(const RawFrame& frame) const {
        rwn::test::require(!showing_video && width_ != 0, "the Viewer shows exact pixels");
        rwn::test::require(width_ == frame.width && height_ == frame.height, "exact surface size");
        rwn::test::require(exact_ == frame.bgra, "the Viewer's pixels equal the host's, bit for bit");
    }

    // Whether the Viewer shows exact pixels equal to `frame`.
    [[nodiscard]] bool shows_exact(const RawFrame& frame) const {
        return !showing_video && width_ == frame.width && height_ == frame.height && exact_ == frame.bgra &&
               (!progressive || shown_ == frame.bgra);
    }
    // Whether the Viewer shows the region (x, y, w, h) of `frame` exactly:
    // what it shows (progressive) or its committed exact picture.
    // The same against a region already packed (w * 4 bytes a row).
    [[nodiscard]] bool region_equals(const std::span<const std::byte> packed, const std::uint32_t x,
                                     const std::uint32_t y, const std::uint32_t w, const std::uint32_t h) const {
        if (!progressive && showing_video) return false;
        const auto& picture = progressive ? shown_ : exact_;
        if (x + w > width_ || y + h > height_ || picture.size() != static_cast<std::size_t>(width_) * height_ * 4U)
            return false;
        for (std::uint32_t row = 0; row < h; ++row) {
            const auto offset = (static_cast<std::size_t>(y + row) * width_ + x) * 4U;
            if (std::memcmp(picture.data() + offset, packed.data() + static_cast<std::size_t>(row) * w * 4U, w * 4U) != 0)
                return false;
        }
        return true;
    }
    [[nodiscard]] bool region_shows(const RawFrame& frame, const std::uint32_t x, const std::uint32_t y,
                                    const std::uint32_t w, const std::uint32_t h) const {
        if (width_ != frame.width || height_ != frame.height) return false;
        if (!progressive && showing_video) return false;
        const auto& picture = progressive ? shown_ : exact_;
        if (picture.size() != frame.bgra.size()) return false;
        for (auto row = y; row < y + h; ++row) {
            const auto offset = (static_cast<std::size_t>(row) * width_ + x) * 4U;
            if (std::memcmp(picture.data() + offset, frame.bgra.data() + offset, w * 4U) != 0) return false;
        }
        return true;
    }
    // Every decoded video picture (benchmarks measure quality from it).
    std::function<void(const win::WindowsNv12Frame&)> on_picture;
    // The picture captured at a time (benchmarks). When set, represented() is
    // what the Viewer has if video and coarse blocks were lossless, and
    // `touched` is where messages changed it.
    std::function<const RawFrame*(std::uint64_t)> capture_at;
    std::vector<rwn::desktop::DirtyTileRect> touched;
    [[nodiscard]] const std::vector<std::byte>& represented() const noexcept { return represented_; }
    std::vector<VisualMessageType> messages;
    std::vector<std::uint8_t> flags_of_messages;
    std::vector<FrameCommitAck> pending_acks;
    std::uint64_t bytes{};
    std::uint64_t rect_commits{};
    std::uint64_t snapshot_commits{};
    std::uint64_t video_frames{};
    std::uint64_t keyframes{};
    std::uint64_t decoded_frames{};
    std::uint64_t resets{};
    bool showing_video{};
    // The Viewer takes progressive patches (it answered with the bit).
    bool progressive{};
    std::uint64_t restores{};
    std::uint64_t patches{};
    // ... and objects (surface_copy, lz4_coarse_rect).
    bool objects{};
    // ... and coded batches (pixel_batch).
    bool coded{};
    std::uint64_t copies{};
    std::uint64_t coarse{};
    std::uint64_t batches{};
    std::uint64_t patch_commits{};

private:
    void represent(const rwn::desktop::DirtyTileRect& rect, const std::vector<std::byte>& from,
                   const std::uint32_t row_pixels) {
        if (!capture_at) return;
        if (represented_.size() != from.size()) represented_.assign(from.size(), std::byte{0x77});
        for (auto y = rect.y; y < rect.y + rect.height; ++y) {
            const auto offset = static_cast<std::ptrdiff_t>((static_cast<std::size_t>(y) * row_pixels + rect.x) * 4U);
            std::copy_n(from.begin() + offset, rect.width * 4U, represented_.begin() + offset);
        }
        touched.push_back(rect);
    }

    // A progressive surface: a new size starts over (nothing retained).
    void ensure_progressive(const std::uint32_t width, const std::uint32_t height) {
        if (width == width_ && height == height_ && exact_.size() == static_cast<std::size_t>(width) * height * 4U)
            return;
        width_ = width;
        height_ = height;
        exact_.assign(static_cast<std::size_t>(width) * height * 4U, std::byte{0x77});
        shown_.assign(exact_.size(), std::byte{0xEE});
    }

    rwn::desktop::VideoCodec codec_;
    std::vector<std::byte> shown_;
    std::vector<std::byte> represented_;
    std::unique_ptr<win::WindowsMediaFoundationH264Decoder> decoder_;
    std::uint64_t sequence_{};
    std::uint64_t epoch_{};
    std::uint64_t video_epoch_{};
    std::vector<std::byte> snapshot_;
    std::uint32_t snapshot_width_{};
    std::uint32_t snapshot_height_{};
    std::vector<rwn::desktop::VisualRawRect> rects_;
    std::vector<std::byte> exact_;
    std::uint32_t width_{};
    std::uint32_t height_{};
    std::uint64_t exact_frame_id_{};
    std::array<std::byte, 32> digest_{};
};

// A flat desktop with a window at (x, y) and, optionally, typed glyphs.
inline RawFrame desktop_frame(const std::uint32_t width, const std::uint32_t height, const std::uint32_t window_x,
                              const std::uint32_t window_y, const std::uint32_t glyphs) {
    RawFrame frame{.frame_id = 1, .captured_at_us = 1, .width = width, .height = height,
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
            // DXGI's alpha is undefined; the stream makes it opaque.
            p[3] = std::byte{0};
        }
    }
    return frame;
}

inline RawFrame opaque(RawFrame frame) {
    for (std::size_t i = 3; i < frame.bgra.size(); i += 4) frame.bgra[i] = std::byte{255};
    return frame;
}

inline rwn::preview::WindowsVideoEncoderFactory software_encoder() {
    return [](const rwn::desktop::VideoSettings& settings) -> std::unique_ptr<rwn::desktop::VideoEncoder> {
        return std::make_unique<win::WindowsMediaFoundationH264Encoder>(
            settings, win::WindowsH264EncoderOptions{.allow_hardware = false, .allow_software = true});
    };
}

// Drives the stream like serve_windows_lan_connection: one pass per capture
// (or per empty capture wait), each with the Viewer's latest ACK.
struct Session {
    ModelViewer viewer;
    std::uint64_t clock_us{1'000'000};
    WindowsHybridVisualStream stream;
    explicit Session(const bool decode, const rwn::desktop::VideoCodec codec = rwn::desktop::VideoCodec::h264)
        : viewer(decode, codec), stream(viewer, 1, [this] { return clock_us; }) {}
    void pass(std::optional<RawFrame> frame, const bool recover = false) {
        if (frame) frame->captured_at_us = clock_us;
        stream.pass(std::move(frame), recover, viewer.take_ack());
    }
    // A capture at `t` (ms since the start), then passes every 5 ms with no
    // new capture until `t + idle`.
    void at(const std::chrono::milliseconds t, std::optional<RawFrame> frame, const bool recover = false) {
        clock_us = 1'000'000U + static_cast<std::uint64_t>(t.count()) * 1000U;
        pass(std::move(frame), recover);
    }
    void idle_until(const std::chrono::milliseconds t) {
        const auto until = 1'000'000U + static_cast<std::uint64_t>(t.count()) * 1000U;
        while (clock_us + 5'000U <= until) {
            clock_us += 5'000U;
            pass(std::nullopt);
        }
    }
    [[nodiscard]] std::chrono::milliseconds now() const {
        return std::chrono::milliseconds{static_cast<std::int64_t>((clock_us - 1'000'000U) / 1000U)};
    }
    [[nodiscard]] HybridVisualMode mode() const { return stream.controller().mode(); }
};

// The shared policy's Windows values: only the RAW_RECT ACK timeout differs.

// ---- Objects (phase 2): the model Viewer applies copies and coarse ------

inline void model_viewer_copies_overlapping_rows() {
    using namespace rwn::desktop;
    ModelViewer viewer(false);
    viewer.progressive = true;
    viewer.objects = true;
    const auto frame = progressive_patcher_tests::noise_frame(64, 64, 21);
    viewer.write(VisualMessageType::state_reset, 0, 1, 1, 1,
                 encode_visual_state_reset({.reason = VisualStateResetReason::representation_transition}), true);
    viewer.write(VisualMessageType::lz4_rect, 0, 1, 1, 1,
                 encode_visual_lz4_rect({.surface_width = 64, .surface_height = 64, .x = 0, .y = 0, .width = 64,
                                         .height = 64, .lz4 = lz4_compress_block(frame.bgra)}),
                 true);
    // Up 6 px: source and destination overlap.
    viewer.write(VisualMessageType::surface_copy, 0, 1, 2, 1,
                 encode_visual_surface_copy({.src_x = 0, .src_y = 6, .dst_x = 0, .dst_y = 0, .width = 64, .height = 58}),
                 true);
    auto expected = frame;
    for (std::uint32_t y = 0; y < 58; ++y)
        std::copy_n(frame.bgra.begin() + (y + 6U) * 256U, 256U, expected.bgra.begin() + y * 256U);
    viewer.write(VisualMessageType::frame_commit, visual_flag_frame_final, 1, 2, 1,
                 encode_visual_frame_commit({.base_frame_id = 2}), true);
    viewer.require_exact(expected);
    RWN_CHECK(viewer.copies == 1U);
    // A coarse block changes only what is shown: no commit until patched.
    viewer.write(VisualMessageType::lz4_coarse_rect, 0, 1, 3, 1,
                 encode_visual_lz4_coarse_rect({.surface_width = 64, .surface_height = 64, .x = 0, .y = 0, .width = 8,
                                                .height = 8, .scale = 4,
                                                .lz4 = lz4_compress_block(std::vector<std::byte>(2U * 2U * 4U))}),
                 true);
    RWN_CHECK(viewer.coarse == 1U && !viewer.shows_exact(expected));
}

inline void model_viewer_rejects_objects_messages_without_objects() {
    using namespace rwn::desktop;
    ModelViewer viewer(false);
    viewer.progressive = true;
    viewer.write(VisualMessageType::state_reset, 0, 1, 1, 1,
                 encode_visual_state_reset({.reason = VisualStateResetReason::representation_transition}), true);
    rwn::test::require_throws<std::runtime_error>(
        [&] {
            viewer.write(VisualMessageType::surface_copy, 0, 1, 2, 1,
                         encode_visual_surface_copy({.width = 8, .height = 8}), true);
        },
        "surface_copy needs objects");
}
inline void windows_policy_is_the_shared_policy() {
    const auto mac = rwn::desktop::HybridVisualPolicy::defaults(false, true);
    const auto windows = rwn::preview::windows_hybrid_policy(true);
    rwn::test::require(windows.quiet_interval_us == mac.quiet_interval_us &&
                           windows.reentry_cooldown_us == mac.reentry_cooldown_us &&
                           windows.rect_ratio_ppm == mac.rect_ratio_ppm && windows.rect_count == mac.rect_count &&
                           windows.rect_bytes == mac.rect_bytes && windows.raw_rect && !windows.exact_only,
                       "the Mac's thresholds");
    rwn::test::require(windows.rect_ack_timeout_us == 1'000'000U, "a VPN-sized RAW_RECT ACK timeout");
    // A snapshot's ACK: at least 4 s, longer when its bytes need more at
    // 1 MiB/s (a 1080p snapshot 7.9 s, 1440p 14 s).
    rwn::test::require(windows.snapshot_ack_timeout_us == 4'000'000U &&
                           windows.snapshot_ack_bytes_per_second == 1024U * 1024U &&
                           mac.snapshot_ack_bytes_per_second == 0U,
                       "a snapshot ACK timeout that scales with the snapshot");
    const auto exact = rwn::preview::windows_hybrid_policy(false);
    rwn::test::require(exact.exact_only && exact.raw_rect && exact.snapshot_ack_bytes_per_second != 0U &&
                           exact.rect_bytes == rwn::desktop::HybridVisualPolicy::defaults(true, true).rect_bytes,
                       "exact-only is the Mac's exact-only");
}

// Video while it moves, the shared sequence after it (quiescing, snapshot,
// exact, RAW_RECT), and the final picture bit-exact.
inline void motion_then_quiet_ends_bit_exact() {
    Session session(true);
    session.stream.use_h264(software_encoder());
    constexpr std::uint32_t w = 640, h = 360;
    RawFrame last;
    for (std::uint32_t i = 0; i < 12; ++i) {
        session.at(std::chrono::milliseconds{i * 34U}, desktop_frame(w, h, 20U + i * 12U, 30U + i * 5U, 0));
        session.idle_until(std::chrono::milliseconds{i * 34U + 30U});
    }
    last = opaque(desktop_frame(w, h, 20U + 11U * 12U, 30U + 11U * 5U, 0));
    rwn::test::require(session.viewer.snapshot_commits == 0U, "nothing exact while it moves");
    rwn::test::require(session.viewer.video_frames >= 10U && session.viewer.keyframes >= 1U, "video while moving");
    rwn::test::require(session.viewer.decoded_frames + 3U >= session.viewer.video_frames,
                       "the Viewer's decoder takes the stream");
    // Quiet: the shared quiet gate (150 ms), then the snapshot and its ACK.
    session.idle_until(session.now() + 600ms);
    session.viewer.require_exact(last);
    rwn::test::require(session.viewer.snapshot_commits == 1U && session.mode() == HybridVisualMode::exact,
                       "one snapshot, then exact");
    // Typing: exact RAW_RECT transactions, no video.
    const auto video = session.viewer.video_frames;
    for (std::uint32_t glyph = 1; glyph <= 6; ++glyph) {
        last = desktop_frame(w, h, 20U + 11U * 12U, 30U + 11U * 5U, glyph);
        session.at(session.now() + 150ms, last);
        session.idle_until(session.now() + 20ms);
        session.viewer.require_exact(opaque(last));
    }
    rwn::test::require(session.viewer.video_frames == video && session.viewer.rect_commits == 6U,
                       "typing stays exact");
    // An identical capture (DXGI reports the cursor) sends nothing.
    const auto sent = session.viewer.messages.size();
    session.at(session.now() + 50ms, last);
    session.idle_until(session.now() + 50ms);
    rwn::test::require(session.viewer.messages.size() == sent, "an identical capture sends nothing");
    const auto& metrics = session.stream.controller().metrics();
    rwn::test::require(metrics.rect_cancels == 0U && metrics.stale_snapshot_acks == 0U, "every ACK matched");
}

// No encoder (it cannot start, or the factory has none): exact pixels for
// the rest of the session, and the session goes on.
inline void no_encoder_falls_back_to_exact_pixels() {
    for (const bool throws : {false, true}) {
        Session session(false);
        unsigned attempts{};
        session.stream.use_h264([&](const rwn::desktop::VideoSettings&) -> std::unique_ptr<rwn::desktop::VideoEncoder> {
            ++attempts;
            if (throws) throw std::runtime_error("no Media Foundation here");
            return nullptr;
        });
        RawFrame last;
        for (std::uint32_t i = 0; i < 6; ++i) {
            last = desktop_frame(320, 240, 10U + i * 9U, 10U + i * 7U, 0);
            session.at(std::chrono::milliseconds{i * 300U}, last);
            session.idle_until(std::chrono::milliseconds{i * 300U + 250U});
            session.viewer.require_exact(opaque(last));
        }
        rwn::test::require(attempts == 1U && session.stream.counters().encoder_failed, "one failed attempt");
        rwn::test::require(session.viewer.video_frames == 0U && !session.stream.h264_active(),
                           "exact pixels for the rest of the session");
        rwn::test::require(session.stream.controller().policy().exact_only, "the exact-only policy");
    }
}

// A Viewer that did not take H.264 (or an older one that never answered)
// receives only exact pixels, every change as an acknowledged frame.
inline void viewer_without_h264_gets_exact_pixels() {
    Session session(false);
    RawFrame last;
    for (std::uint32_t i = 0; i < 5; ++i) {
        last = desktop_frame(320, 240, 10U + i * 30U, 10, 0);
        session.at(std::chrono::milliseconds{i * 40U}, last);
        session.idle_until(std::chrono::milliseconds{i * 40U + 35U});
        session.viewer.require_exact(opaque(last));
    }
    rwn::test::require(session.viewer.video_frames == 0U && session.viewer.snapshot_commits == 1U &&
                           session.viewer.rect_commits == 4U,
                       "one snapshot, then RAW_RECT for every change, even large ones");
}

// A long session keeps its samples bounded: the per-interval samples are
// cleared every second, as the Mac's metrics line does.
inline void interval_metrics_stay_bounded() {
    Session session(false);
    auto frame = desktop_frame(320, 240, 10, 10, 0);
    for (std::uint32_t i = 0; i < 40; ++i) {
        frame = desktop_frame(320, 240, 10, 10, i % 12U + 1U);
        session.at(std::chrono::milliseconds{i * 100U}, frame);
        session.idle_until(std::chrono::milliseconds{i * 100U + 95U});
    }
    session.viewer.require_exact(opaque(frame));
    const auto& metrics = session.stream.controller().metrics();
    rwn::test::require(metrics.rect_transactions >= 35U, "the counters keep counting");
    rwn::test::require(metrics.rect_compare_ms.size() <= 11U && metrics.rect_ack_ms.size() <= 11U &&
                           metrics.rect_wire_ms.size() <= 11U,
                       "the samples of at most one second are kept");
}

// A snapshot on the wire gives way when the screen changes again: no commit,
// video resumes at once (STATE_RESET, IDR), and the next quiet finishes
// exact.
inline void snapshot_gives_way_to_new_changes() {
    Session session(true);
    session.stream.use_h264(software_encoder());
    constexpr std::uint32_t w = 1280, h = 720;
    session.at(0ms, desktop_frame(w, h, 20, 30, 0));
    session.idle_until(140ms);
    rwn::test::require(session.mode() == HybridVisualMode::video, "video until quiet");
    // Quiet long enough: the snapshot starts and its first burst goes out.
    session.idle_until(160ms);
    rwn::test::require(session.mode() == HybridVisualMode::sending, "the snapshot is on the wire");
    const auto moved = desktop_frame(w, h, 300, 120, 0);
    session.at(161ms, moved);
    rwn::test::require(session.mode() == HybridVisualMode::video && session.viewer.snapshot_commits == 0U,
                       "superseded: back to video with no commit");
    session.idle_until(200ms);
    rwn::test::require(session.viewer.messages.back() == VisualMessageType::h264_access_unit, "the new picture is video");
    session.idle_until(1500ms);
    session.viewer.require_exact(opaque(moved));
    rwn::test::require(session.stream.controller().metrics().snapshot_cancels >= 1U, "the cancel is counted");
}

// A recovery request (the Viewer lost its picture) while exact: STATE_RESET
// and video again, then the shared quiet gate brings a new snapshot.
inline void recovery_request_resends_exactly() {
    Session session(false);
    session.stream.use_h264(software_encoder());
    const auto frame = desktop_frame(640, 360, 30, 30, 0);
    session.at(0ms, frame);
    session.idle_until(600ms);
    session.viewer.require_exact(opaque(frame));
    const auto snapshots = session.viewer.snapshot_commits;
    session.at(600ms, std::nullopt, true);
    rwn::test::require(session.mode() == HybridVisualMode::video, "recovery resyncs to video");
    session.idle_until(1600ms);
    session.viewer.require_exact(opaque(frame));
    rwn::test::require(session.viewer.snapshot_commits == snapshots + 1U, "and a new snapshot after quiet");
}

// A desktop of another size while video plays: STATE_RESET, a new encoder
// and an IDR of the new size, then exact at that size.
inline void restart_at_a_new_size(const rwn::desktop::VideoCodec codec, rwn::preview::WindowsVideoEncoderFactory factory) {
    Session session(true, codec);
    session.stream.use_video(std::move(factory), codec);
    for (std::uint32_t i = 0; i < 4; ++i) {
        session.at(std::chrono::milliseconds{i * 34U}, desktop_frame(640, 360, 20U + i * 30U, 30, 0));
        session.idle_until(std::chrono::milliseconds{i * 34U + 30U});
    }
    const auto resets = session.viewer.resets;
    const auto keyframes = session.viewer.keyframes;
    const auto resized = desktop_frame(800, 448, 100, 60, 0);
    session.at(140ms, resized);
    session.idle_until(170ms);
    rwn::test::require(session.viewer.resets > resets && session.viewer.keyframes > keyframes &&
                           session.viewer.showing_video,
                       "STATE_RESET and an IDR at the new size");
    session.idle_until(1200ms);
    session.viewer.require_exact(opaque(resized));
    // From exact: one STATE_RESET (the controller's resync), then the IDR
    // of the new size from a new encoder.
    const auto exact_resets = session.viewer.resets;
    const auto back = desktop_frame(640, 360, 40, 40, 0);
    const auto first = session.viewer.messages.size();
    session.at(1200ms, back);
    session.idle_until(1240ms);
    rwn::test::require(session.viewer.resets == exact_resets + 1U, "one STATE_RESET for the new size");
    rwn::test::require(session.viewer.messages[first] == VisualMessageType::state_reset &&
                           session.viewer.messages[first + 1U] == rwn::desktop::visual_video_message_type(codec),
                       "STATE_RESET, then the IDR");
    session.idle_until(2400ms);
    session.viewer.require_exact(opaque(back));
}

inline void a_new_desktop_size_restarts_video() { restart_at_a_new_size(rwn::desktop::VideoCodec::h264, software_encoder()); }

// An asynchronous hardware MFT's pipeline: the IDR asked for comes out two
// inputs later. Meanwhile it hands out either the P-frames still in flight
// (dropped: they predate the transition) or nothing at all. Either way the
// IDR is asked for once per transition, not again at every input, and the
// transition still begins with it (the model checks).
inline void an_idr_is_requested_once_per_transition() {
    class PipelinedEncoder final : public rwn::desktop::VideoEncoder {
    public:
        PipelinedEncoder(const rwn::desktop::VideoSettings& settings, const bool stale_frames, unsigned& forced)
            : inner_(settings, win::WindowsH264EncoderOptions{.allow_hardware = false, .allow_software = true}),
              stale_frames_(stale_frames), forced_(forced) {}
        rwn::desktop::VideoFrame encode(const RawFrame& frame, const rwn::desktop::VideoSettings& settings,
                                        const bool force_keyframe) override {
            if (force_keyframe) {
                ++forced_;
                in_flight_ = 2U;
            }
            if (in_flight_ != 0U) {
                // The IDR comes out at the second input after the request.
                if (--in_flight_ == 0U) return last_ = inner_.encode(frame, settings, true);
                if (!stale_frames_ || last_.encoded.empty()) return {};
                auto stale = last_;
                stale.keyframe = false;
                return stale;
            }
            return last_ = inner_.encode(frame, settings, false);
        }

    private:
        win::WindowsMediaFoundationH264Encoder inner_;
        bool stale_frames_;
        unsigned& forced_;
        unsigned in_flight_{};
        rwn::desktop::VideoFrame last_;
    };
    for (const bool stale_frames : {true, false}) {
        unsigned forced{};
        Session session(true);
        session.stream.use_h264([&](const rwn::desktop::VideoSettings& settings)
                                    -> std::unique_ptr<rwn::desktop::VideoEncoder> {
            return std::make_unique<PipelinedEncoder>(settings, stale_frames, forced);
        });
        // The start, then a recovery request while it moves: two transitions.
        for (std::uint32_t i = 0; i < 12; ++i) {
            session.at(std::chrono::milliseconds{i * 34U}, desktop_frame(640, 360, 20U + i * 30U, 30, 0), i == 5);
            session.idle_until(std::chrono::milliseconds{i * 34U + 30U});
        }
        rwn::test::require(forced == 2U, "one IDR request per transition");
        rwn::test::require(session.viewer.keyframes == 2U, "each transition begins with its IDR");
        rwn::test::require(session.stream.counters().dropped_before_idr == (stale_frames ? 1U : 0U),
                           "frames in flight before the IDR were dropped");
        rwn::test::require(session.viewer.video_frames >= 6U && !session.stream.counters().encoder_failed,
                           "video continues after the IDR");
    }
}

// The graphics card may keep an encoder waiting (another program needs it,
// its driver restarts). One that worked is replaced and video goes on; one
// that keeps failing is not replaced for ever.
inline void an_encoder_that_fails_is_replaced() {
    class Failing final : public rwn::desktop::VideoEncoder {
    public:
        Failing(std::unique_ptr<rwn::desktop::VideoEncoder> inner, const unsigned good)
            : inner_(std::move(inner)), good_(good) {}
        rwn::desktop::VideoFrame encode(const RawFrame& frame, const rwn::desktop::VideoSettings& settings,
                                        const bool force_keyframe) override {
            if (good_ == 0U) throw std::runtime_error("the encoder did not ask for input");
            --good_;
            return inner_->encode(frame, settings, force_keyframe);
        }

    private:
        std::unique_ptr<rwn::desktop::VideoEncoder> inner_;
        unsigned good_;
    };
    for (const bool every_time : {false, true}) {
        Session session(true);
        unsigned made{};
        session.stream.use_h264([&](const rwn::desktop::VideoSettings& settings)
                                    -> std::unique_ptr<rwn::desktop::VideoEncoder> {
            ++made;
            return std::make_unique<Failing>(software_encoder()(settings), every_time || made == 1U ? 5U : 1'000U);
        });
        RawFrame last;
        for (std::uint32_t i = 0; i < 40; ++i) {
            last = desktop_frame(640, 360, 20U + i * 7U, 30, 0);
            session.at(std::chrono::milliseconds{i * 34U}, last);
            session.idle_until(std::chrono::milliseconds{i * 34U + 30U});
        }
        const auto& counted = session.stream.counters();
        if (every_time) {
            rwn::test::require(made == 4U && counted.encoder_restarts == 3U && counted.encoder_failed,
                               "given up after three replacements");
        } else {
            rwn::test::require(made == 2U && counted.encoder_restarts == 1U && !counted.encoder_failed,
                               "replaced once");
            rwn::test::require(session.viewer.video_frames >= 38U, "no picture is lost");
            rwn::test::require(session.viewer.keyframes == 2U, "the new encoder begins with its IDR");
        }
        session.idle_until(session.now() + 600ms);
        session.viewer.require_exact(opaque(last));
    }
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

// Bytes on the wire for one desktop scenario at 1080p (540p in a Debug
// build), the hybrid stream against exact pixels only, per phase: 1 s of
// window drag (captures at 60 Hz), the quiet second after it (the exact
// refresh), 2 s of typing (a glyph every 150 ms) and its quiet second.
inline void typical_activity_bandwidth() {
#if defined(NDEBUG)
    constexpr std::uint32_t w = 1920, h = 1080;
#else
    // A Debug build (unoptimized pixel loops) measures at a quarter of the
    // pixels, to stay well inside the test timeout.
    constexpr std::uint32_t w = 960, h = 540;
#endif
    struct Phases {
        double drag{}, drag_refresh{}, typing{}, typing_refresh{}, idle{};
    };
    enum class Encoder { none, software, preferred };
    // The encoder the host prefers (the GPU's, else the software one).
    std::optional<win::WindowsH264EncoderKind> preferred_kind;
    std::string preferred_name;
    const auto run = [&](const Encoder encoder) {
        Session session(false);
        if (encoder == Encoder::software) session.stream.use_h264(software_encoder());
        if (encoder == Encoder::preferred)
            session.stream.use_h264([&](const rwn::desktop::VideoSettings& settings)
                                        -> std::unique_ptr<rwn::desktop::VideoEncoder> {
                auto made = std::make_unique<win::WindowsMediaFoundationH264Encoder>(
                    settings, win::WindowsH264EncoderOptions{});
                preferred_kind = made->kind();
                preferred_name = made->name();
                return made;
            });
        session.at(0ms, desktop_frame(w, h, 100, 100, 0));
        session.idle_until(1000ms);
        Phases phases;
        auto mark = session.viewer.bytes;
        const auto take = [&] {
            const auto bytes = static_cast<double>(session.viewer.bytes - mark);
            mark = session.viewer.bytes;
            return bytes;
        };
        const auto started = std::chrono::steady_clock::now();
        RawFrame last;
        std::uint32_t x = 100, y = 100;
        auto t = 1000ms;
        for (std::uint32_t i = 0; i < 60; ++i, t += 17ms) {
            x = 100U + i * 6U;
            y = 100U + i * 3U;
            last = desktop_frame(w, h, x, y, 0);
            session.at(t, last);
            session.idle_until(t + 15ms);
        }
        phases.drag = take() / 1.02;
        session.idle_until(t + 1000ms);
        t += 1000ms;
        session.viewer.require_exact(opaque(last));
        phases.drag_refresh = take();
        const auto drag_wall = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
        for (std::uint32_t glyph = 1; glyph <= 13; ++glyph, t += 150ms) {
            last = desktop_frame(w, h, x, y, glyph);
            session.at(t, last);
            session.idle_until(t + 145ms);
        }
        phases.typing = take() / 1.95;
        session.idle_until(t + 1000ms);
        session.viewer.require_exact(opaque(last));
        phases.typing_refresh = take();
        // Idle: nothing changes for 3 s.
        session.idle_until(t + 4000ms);
        phases.idle = take() / 3.0;
        const auto& counted = session.stream.counters();
        std::cout << "  "
                  << (encoder == Encoder::none       ? std::string("exact pixels only")
                      : encoder == Encoder::software ? std::string("hybrid, software encoder")
                                                     : "hybrid, " + preferred_name)
                  << ": drag " << static_cast<std::uint64_t>(phases.drag) << " B/s, refresh after drag "
                  << static_cast<std::uint64_t>(phases.drag_refresh) << " B, typing "
                  << static_cast<std::uint64_t>(phases.typing) << " B/s, refresh after typing "
                  << static_cast<std::uint64_t>(phases.typing_refresh) << " B, idle "
                  << static_cast<std::uint64_t>(phases.idle) << " B/s"
                  << " (video frames "
                  << counted.video_frames << ", keyframes " << counted.keyframes << ", video bytes " << counted.video_bytes << ", bitrate " << session.stream.bitrate_kbps() << ", tail repeats " << counted.tail_repeats << ", rect commits "
                  << session.viewer.rect_commits << ", snapshots " << session.viewer.snapshot_commits
                  << ", host time for the drag " << drag_wall << " s)\n";
        return phases;
    };
    const auto exact = run(Encoder::none);
    const auto video = run(Encoder::software);
    const auto preferred = run(Encoder::preferred);
    std::cout << "  drag: exact/hybrid = " << exact.drag / video.drag << "x (software), "
              << exact.drag / preferred.drag << "x (" << preferred_name << ")\n";
    rwn::test::require(video.drag * 5.0 < exact.drag, "H.264 sends far fewer bytes for moving content");
    rwn::test::require(video.typing <= exact.typing * 1.5, "typing stays exact and as small as before");
    rwn::test::require(video.idle == 0.0 && preferred.idle == 0.0 && exact.idle == 0.0, "an idle screen sends nothing");
    // A GPU encoder holds its bitrate (at most 8 Mbps at 1080p, starting at
    // half of it): the drag stays well under 8 Mbps, the IDR included.
    // Microsoft's software encoder overshoots for some frames after each IDR
    // on this synthetic content, so it is not held to this.
    if (preferred_kind == win::WindowsH264EncoderKind::hardware)
        rwn::test::require(preferred.drag * 8.0 < 6'000'000.0, "the GPU encoder drags well under 8 Mbps");
}

// ---- H.265 ---------------------------------------------------------------

inline bool hevc_available() {
    if (win::windows_hardware_video_encoder_available(rwn::desktop::VideoCodec::hevc) &&
        win::windows_video_decoder_available(rwn::desktop::VideoCodec::hevc))
        return true;
    std::cout << "  [SKIP] no hardware H.265 encoder or no H.265 decoder here\n";
    return false;
}

inline rwn::preview::WindowsVideoEncoderFactory hevc_encoder() {
    return [](const rwn::desktop::VideoSettings& settings) -> std::unique_ptr<rwn::desktop::VideoEncoder> {
        return std::make_unique<win::WindowsMediaFoundationH264Encoder>(
            settings, win::WindowsH264EncoderOptions{.allow_hardware = true, .allow_software = false,
                                                     .codec = rwn::desktop::VideoCodec::hevc});
    };
}

// A host offers H.265 only when it has a hardware H.265 encoder; H.264 always.
inline void model_viewer_rejects_batches_without_coded() {
    using namespace rwn::desktop;
    ModelViewer viewer(false);
    viewer.progressive = viewer.objects = true;
    viewer.write(VisualMessageType::state_reset, 0, 1, 1, 1,
                 encode_visual_state_reset({.reason = VisualStateResetReason::representation_transition}), true);
    const std::vector<std::byte> pixel(4U, std::byte{0xFF});
    rwn::test::require_throws<std::runtime_error>(
        [&] {
            viewer.write(VisualMessageType::pixel_batch, 0, 1, 2, 1,
                         encode_visual_pixel_batch(make_visual_pixel_batch(8, 8, {{0, 0, 1, 1}}, pixel)), true);
        },
        "pixel_batch needs coded");
}

inline void host_without_hevc_offers_h264() {
    using namespace rwn::desktop;
    RWN_CHECK(rwn::preview::windows_host_visual_offer(false) ==
              (visual_capability_h264 | visual_capability_progressive | visual_capability_objects |
               visual_capability_coded | visual_capability_whole_pictures));
    // The clipboard is offered beside the picture and never negotiated with it.
    RWN_CHECK(rwn::preview::windows_host_visual_offer(false, true) ==
              (rwn::preview::windows_host_visual_offer(false) | visual_capability_clipboard));
    RWN_CHECK(negotiate_visual_capabilities(VisualCapabilityOffer{rwn::preview::windows_host_visual_offer(false, true)},
                                            visual_capabilities_known) == rwn::preview::windows_host_visual_offer(false));
    RWN_CHECK(rwn::preview::windows_host_visual_offer(true) ==
              (visual_capability_h264 | visual_capability_h265 | visual_capability_progressive | visual_capability_objects |
               visual_capability_coded | visual_capability_whole_pictures));
}

// With H.265 negotiated every video message is an H.265 access unit, the
// Viewer's H.265 decoder takes them, and the quiet picture ends bit-exact.
inline void hevc_access_units_use_the_h265_type() {
    if (!hevc_available()) return;
    Session session(true, rwn::desktop::VideoCodec::hevc);
    session.stream.use_video(hevc_encoder(), rwn::desktop::VideoCodec::hevc);
    constexpr std::uint32_t w = 640, h = 360;
    for (std::uint32_t i = 0; i < 12; ++i) {
        session.at(std::chrono::milliseconds{i * 34U}, desktop_frame(w, h, 20U + i * 12U, 30U + i * 5U, 0));
        session.idle_until(std::chrono::milliseconds{i * 34U + 30U});
    }
    const auto& sent = session.viewer.messages;
    RWN_CHECK(std::ranges::count(sent, VisualMessageType::h264_access_unit) == 0);
    RWN_CHECK(std::ranges::count(sent, VisualMessageType::h265_access_unit) >= 10);
    rwn::test::require(session.viewer.decoded_frames + 3U >= session.viewer.video_frames,
                       "the Viewer's H.265 decoder takes the stream");
    session.idle_until(session.now() + 600ms);
    session.viewer.require_exact(opaque(desktop_frame(w, h, 20U + 11U * 12U, 30U + 11U * 5U, 0)));
    RWN_CHECK(session.stream.counters().video_bytes > 0U);
}

// An H.265 encoder that cannot start leaves the session on exact pixels.
inline void a_failing_hevc_encoder_falls_back_to_exact_pixels() {
    Session session(false, rwn::desktop::VideoCodec::hevc);
    session.stream.use_video(
        [](const rwn::desktop::VideoSettings&) -> std::unique_ptr<rwn::desktop::VideoEncoder> {
            throw std::runtime_error("no H.265 encoder could be started");
        },
        rwn::desktop::VideoCodec::hevc);
    RawFrame last;
    for (std::uint32_t i = 0; i < 4; ++i) {
        last = desktop_frame(320, 240, 10U + i * 9U, 10U + i * 7U, 0);
        session.at(std::chrono::milliseconds{i * 300U}, last);
        session.idle_until(std::chrono::milliseconds{i * 300U + 250U});
        session.viewer.require_exact(opaque(last));
    }
    rwn::test::require(session.stream.counters().encoder_failed && session.viewer.video_frames == 0U,
                       "exact pixels for the rest of the session");
}

inline void a_new_desktop_size_restarts_hevc() {
    if (!hevc_available()) return;
    restart_at_a_new_size(rwn::desktop::VideoCodec::hevc, hevc_encoder());
}

// ---- 0.4 progressive exact patches ----------------------------------------

inline rwn::preview::WindowsVideoEncoderFactory failing_encoder() {
    return [](const rwn::desktop::VideoSettings&) -> std::unique_ptr<rwn::desktop::VideoEncoder> {
        throw std::runtime_error("no video encoder could be started");
    };
}

// The stream to a progressive Viewer over a simulated link, the Viewer's
// ACKs and receipts coming back over it. Passes every 5 ms.
struct LinkedSession {
    std::uint64_t clock_us{1'000'000};
    ModelViewer viewer;
    rwn::test::SimulatedLink link;
    WindowsHybridVisualStream stream;
    // With `negotiated` false the Viewer's answer is still on its way: the
    // stream starts exact-only, as every session does.
    LinkedSession(const rwn::test::LinkShape shape, rwn::preview::WindowsVideoEncoderFactory factory,
                  const bool negotiated = true, const rwn::preview::WindowsVideoTuning tuning = {})
        : viewer(false), link(shape, clock_us), stream(link, 1, [this] { return clock_us; }, {}, tuning) {
        viewer.progressive = true;
        if (!negotiated) return;
        stream.use_progressive();
        stream.use_video(std::move(factory), rwn::desktop::VideoCodec::h264);
    }
    void pass(std::optional<RawFrame> frame) {
        link.deliver([&](const rwn::test::LinkMessage& message) {
            viewer.write(message.type, message.flags, message.epoch, message.frame_id, message.captured_at_us,
                         message.payload, true);
            if (auto ack = viewer.take_ack()) link.send_back(*ack, message);
            link.send_receipt(viewer.bytes, message);
        });
        if (frame) frame->captured_at_us = clock_us;
        stream.pass(std::move(frame), false, link.take_ack(), link.take_receipt());
    }
    // Passes until `frame` is shown exactly or `limit_us` passed; the time
    // it took, if it did.
    std::optional<std::uint64_t> until_exact(const RawFrame& frame, const std::uint64_t limit_us) {
        const auto start = clock_us;
        while (clock_us - start < limit_us) {
            clock_us += 5'000U;
            pass(std::nullopt);
            if (viewer.shows_exact(frame)) return clock_us - start;
        }
        return std::nullopt;
    }
};

// A 1 MB/s link with an 85 ms round trip (a relay): a 720p desktop that
// went quiet becomes exact through patches, never a full snapshot, within
// 5 s; then a few typed glyphs are exact within 0.8 s.
inline void progressive_session_becomes_exact_on_a_slow_link(rwn::preview::WindowsVideoEncoderFactory factory) {
    LinkedSession session({.bytes_per_second = 1'000'000U, .round_trip_us = 85'000U}, std::move(factory));
    constexpr std::uint32_t w = 1280, h = 720;
    for (std::uint32_t i = 0; i < 10; ++i) {
        session.pass(desktop_frame(w, h, 20U + i * 30U, 30U + i * 10U, 0));
        for (int k = 0; k < 7; ++k) {
            session.clock_us += 5'000U;
            session.pass(std::nullopt);
        }
    }
    auto last = opaque(desktop_frame(w, h, 20U + 9U * 30U, 30U + 9U * 10U, 0));
    const auto took = session.until_exact(last, 5'000'000U);
    rwn::test::require(took.has_value(), "exact within 5 s of quiet on a 1 MB/s link");
    const auto& sent = session.viewer.messages;
    RWN_CHECK(std::ranges::count(sent, VisualMessageType::full_snapshot) == 0);
    RWN_CHECK(std::ranges::count(sent, VisualMessageType::raw_rect) == 0);
    RWN_CHECK(session.viewer.patches > 0U && session.viewer.patch_commits >= 1U);
    // Typing: three glyphs, then quiet.
    session.pass(desktop_frame(w, h, 20U + 9U * 30U, 30U + 9U * 10U, 3));
    last = opaque(desktop_frame(w, h, 20U + 9U * 30U, 30U + 9U * 10U, 3));
    const auto typed = session.until_exact(last, 800'000U);
    rwn::test::require(typed.has_value(), "typed glyphs exact within 0.8 s on a 1 MB/s link");
}
inline void progressive_exact_only_on_a_slow_link() { progressive_session_becomes_exact_on_a_slow_link(failing_encoder()); }
inline void progressive_video_on_a_slow_link() { progressive_session_becomes_exact_on_a_slow_link(software_encoder()); }

// A Viewer that did not answer with the progressive bit gets what it got
// before: snapshots and RAW_RECT, never a patch or a restore.
inline void an_old_viewer_gets_no_progressive_messages() {
    using namespace rwn::desktop;
    const auto negotiated = negotiate_visual_capabilities(
        VisualCapabilityOffer{rwn::preview::windows_host_visual_offer(false)}, visual_capability_h264);
    RWN_CHECK((negotiated & visual_capability_progressive) == 0U);
    Session session(false);
    session.stream.use_video(failing_encoder(), VideoCodec::h264);
    if ((negotiated & visual_capability_progressive) != 0U) session.stream.use_progressive();
    RawFrame last;
    for (std::uint32_t i = 0; i < 3; ++i) {
        last = desktop_frame(320, 240, 10U + i * 9U, 10U + i * 7U, i);
        session.at(std::chrono::milliseconds{i * 300U}, last);
        session.idle_until(std::chrono::milliseconds{i * 300U + 250U});
        session.viewer.require_exact(opaque(last));
    }
    const auto& sent = session.viewer.messages;
    RWN_CHECK(std::ranges::count(sent, VisualMessageType::lz4_rect) == 0);
    RWN_CHECK(std::ranges::count(sent, VisualMessageType::exact_restore) == 0);
    RWN_CHECK(session.viewer.snapshot_commits >= 1U);
}

// A new desktop size: the mirror starts over at the new size, every block
// patched, and the picture ends exact.
inline void a_new_desktop_size_restarts_progressive() {
    LinkedSession session({.bytes_per_second = 10'000'000U, .round_trip_us = 2'000U}, failing_encoder());
    const auto reduced = desktop_frame(640, 360, 40, 30, 0);
    session.pass(reduced);
    rwn::test::require(session.until_exact(opaque(reduced), 2'000'000U).has_value(), "exact at 640x360");
    const auto patches = session.viewer.patches;
    const auto large = desktop_frame(800, 600, 60, 50, 2);
    session.pass(large);
    rwn::test::require(session.until_exact(opaque(large), 2'000'000U).has_value(), "exact at 800x600");
    RWN_CHECK(session.viewer.patches - patches >= ((800U + 63U) / 64U) * ((600U + 63U) / 64U));
}

// A visual_receipt from a Viewer that did not take progressive patches (or
// before it answered the offer) ends the session.
inline void receipts_before_negotiation_end_the_session() {
    using namespace rwn::desktop;
    const auto offered = rwn::preview::windows_host_visual_offer(false);
    const auto payload = encode_visual_receipt(4096);
    rwn::test::require_throws<std::invalid_argument>([&] { static_cast<void>(rwn::preview::windows_accept_visual_receipt(offered, std::nullopt, payload)); },
                              "a receipt before the answer");
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(rwn::preview::windows_accept_visual_receipt(offered, visual_capability_h264, payload)); },
        "a receipt without progressive patches");
    RWN_CHECK(rwn::preview::windows_accept_visual_receipt(
                  offered, visual_capability_h264 | visual_capability_progressive, payload) == 4096U);
}

// ---- Activity pacing (phase 1) ----

// Every pixel differs from the frame before: always a large change.
inline RawFrame busy_frame(const std::uint32_t width, const std::uint32_t height, const std::uint32_t seed) {
    RawFrame frame{.frame_id = 1, .captured_at_us = 1, .width = width, .height = height, .row_stride = width * 4U,
                   .bgra = std::vector<std::byte>(static_cast<std::size_t>(width) * height * 4U)};
    for (std::uint32_t y = 0; y < height; ++y)
        for (std::uint32_t x = 0; x < width; ++x) {
            const auto at = (static_cast<std::size_t>(y) * width + x) * 4U;
            const auto value = static_cast<std::byte>((x + y + seed * 37U) & 0xffU);
            frame.bgra[at] = value;
            frame.bgra[at + 1U] = static_cast<std::byte>((x * 3U + seed * 11U) & 0xffU);
            frame.bgra[at + 2U] = value;
            frame.bgra[at + 3U] = std::byte{255};
        }
    return frame;
}

// Records the settings of every encode, delegating to the software encoder.
struct RecordedSettings {
    std::vector<rwn::desktop::VideoSettings> opened;
    rwn::desktop::VideoSettings last{};
};
inline rwn::preview::WindowsVideoEncoderFactory recording_encoder(std::shared_ptr<RecordedSettings> record) {
    class Recording final : public rwn::desktop::VideoEncoder {
    public:
        Recording(std::unique_ptr<rwn::desktop::VideoEncoder> inner, std::shared_ptr<RecordedSettings> record)
            : inner_(std::move(inner)), record_(std::move(record)) {}
        rwn::desktop::VideoFrame encode(const RawFrame& frame, const rwn::desktop::VideoSettings& settings,
                                        const bool force) override {
            record_->last = settings;
            return inner_->encode(frame, settings, force);
        }

    private:
        std::unique_ptr<rwn::desktop::VideoEncoder> inner_;
        std::shared_ptr<RecordedSettings> record_;
    };
    return [record](const rwn::desktop::VideoSettings& settings) -> std::unique_ptr<rwn::desktop::VideoEncoder> {
        record->opened.push_back(settings);
        return std::make_unique<Recording>(software_encoder()(settings), record);
    };
}

// Busy frames every 16.7 ms for `duration_us`, a key down and up every
// 200 ms when `keys`; the video frames written in the last second.
inline std::uint64_t busy_for(LinkedSession& session, const std::uint64_t duration_us, const bool keys,
                              std::uint32_t& seed) {
    const auto start = session.clock_us;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> written;  // (time, total frames)
    while (session.clock_us - start < duration_us) {
        if (keys && (session.clock_us - start) % 200'000U < 16'667U) {
            session.stream.note_input(rwn::desktop::InputKind::raw_key, true, session.clock_us);
            session.stream.note_input(rwn::desktop::InputKind::raw_key, false, session.clock_us);
        }
        session.pass(busy_frame(640, 360, ++seed));
        written.emplace_back(session.clock_us, session.stream.counters().video_frames);
        session.clock_us += 16'667U;
    }
    const auto end = session.clock_us;
    const auto total = written.back().second;
    for (const auto& [at, frames] : written)
        if (end - at <= 1'000'000U) return total - frames;
    return total;
}

// The first picture patched to exact: the session knows its link capacity.
// Noise, so the patches fill the flow window (a picture that compresses to
// less than the window measures how fast the host wrote, not the link).
inline void patch_first(LinkedSession& session) {
    auto still = busy_frame(640, 360, 0);
    std::uint32_t state = 0x9e3779b9U;
    for (std::size_t i = 0; i < still.bgra.size(); i += 4U)
        for (std::size_t c = 0; c < 3U; ++c) {
            state ^= state << 13U;
            state ^= state >> 17U;
            state ^= state << 5U;
            still.bgra[i + c] = static_cast<std::byte>(state & 0xffU);
        }
    session.pass(still);
    rwn::test::require(session.until_exact(opaque(still), 10'000'000U).has_value(), "the first picture exact");
}

inline void a_key_captures_without_waiting_for_the_beat() {
    LinkedSession session({.bytes_per_second = 12'500'000U, .round_trip_us = 1'000U}, software_encoder());
    patch_first(session);
    std::uint32_t seed = 0;
    static_cast<void>(busy_for(session, 300'000U, false, seed));
    // Right after a frame went out.
    auto frames = session.stream.counters().video_frames;
    while (session.stream.counters().video_frames == frames) {
        session.clock_us += 1'000U;
        session.pass(busy_frame(640, 360, ++seed));
    }
    frames = session.stream.counters().video_frames;
    session.clock_us += 5'000U;
    session.stream.note_input(rwn::desktop::InputKind::raw_key, true, session.clock_us);
    session.clock_us += 4'000U;
    session.pass(busy_frame(640, 360, ++seed));
    RWN_CHECK(session.stream.counters().video_frames == frames + 1U);
}

inline void pointer_moves_keep_the_beat() {
    LinkedSession session({.bytes_per_second = 12'500'000U, .round_trip_us = 1'000U}, software_encoder());
    patch_first(session);
    std::uint32_t seed = 0;
    static_cast<void>(busy_for(session, 300'000U, false, seed));
    auto frames = session.stream.counters().video_frames;
    while (session.stream.counters().video_frames == frames) {
        session.clock_us += 1'000U;
        session.pass(busy_frame(640, 360, ++seed));
    }
    frames = session.stream.counters().video_frames;
    session.clock_us += 5'000U;
    session.stream.note_input(rwn::desktop::InputKind::pointer_move, false, session.clock_us);
    session.clock_us += 4'000U;
    session.pass(busy_frame(640, 360, ++seed));
    RWN_CHECK(session.stream.counters().video_frames == frames);
    session.clock_us += 25'000U;
    session.pass(busy_frame(640, 360, ++seed));
    RWN_CHECK(session.stream.counters().video_frames == frames + 1U);
}


// ---- Objects (phase 2): the Windows host copies moved blocks -------------

// 640 x 360 of noise; the region (80, 40, 400 x 240) shows a tall page from
// row `top`.
inline RawFrame page_frame(const std::uint32_t top) {
    static const auto desk = progressive_patcher_tests::noise_frame(640, 360, 3);
    static const auto page = progressive_patcher_tests::noise_frame(400, 900, 77);
    auto frame = desk;
    for (std::uint32_t row = 0; row < 240; ++row)
        std::copy_n(page.bgra.begin() + (top + row) * page.row_stride, 400U * 4U,
                    frame.bgra.begin() + (40U + row) * frame.row_stride + 80U * 4U);
    return opaque(std::move(frame));
}

// The window (300 x 200 of noise) at (x, y) on a noise photo.
inline RawFrame window_frame(const std::uint32_t x, const std::uint32_t y) {
    static const auto photo = progressive_patcher_tests::noise_frame(640, 360, 5);
    static const auto window = progressive_patcher_tests::noise_frame(300, 200, 9);
    auto frame = photo;
    for (std::uint32_t row = 0; row < 200; ++row)
        std::copy_n(window.bgra.begin() + row * window.row_stride, 300U * 4U,
                    frame.bgra.begin() + (y + row) * frame.row_stride + x * 4U);
    return opaque(std::move(frame));
}

inline void with_objects(LinkedSession& session) {
    session.viewer.objects = true;
    session.stream.use_objects();
}

inline void objects_scroll_sends_copies() {
    LinkedSession session({.bytes_per_second = 12'500'000U, .round_trip_us = 1'000U}, software_encoder());
    with_objects(session);
    session.pass(page_frame(0));
    RWN_CHECK(session.until_exact(page_frame(0), 10'000'000U).has_value());
    const auto video = session.stream.counters().video_frames;
    for (std::uint32_t step = 1; step <= 10; ++step) {
        session.clock_us += 16'000U;
        session.pass(page_frame(step * 3U));
    }
    RWN_CHECK(session.until_exact(page_frame(30), 1'000'000U).has_value());
    RWN_CHECK(session.viewer.copies >= 5U && session.stream.counters().video_frames == video);
}

inline void rapid_mode_skips_detection() {
    LinkedSession session({.bytes_per_second = 12'500'000U, .round_trip_us = 1'000U}, software_encoder());
    with_objects(session);
    patch_first(session);
    RWN_CHECK(session.stream.controller().object_detection());
    std::uint32_t seed = 0;
    static_cast<void>(busy_for(session, 2'000'000U, true, seed));
    RWN_CHECK(session.stream.activity() == rwn::desktop::ActivityMode::rapid);
    RWN_CHECK(!session.stream.controller().object_detection());
}

inline void pointer_drag_hint_reaches_the_controller() {
    LinkedSession session({.bytes_per_second = 12'500'000U, .round_trip_us = 1'000U}, software_encoder());
    with_objects(session);
    session.stream.note_pointer(250, 110);
    session.pass(window_frame(100, 100));
    RWN_CHECK(session.until_exact(window_frame(100, 100), 10'000'000U).has_value());
    session.stream.note_input(rwn::desktop::InputKind::pointer_button, true, session.clock_us, 1);
    for (std::uint32_t step = 1; step <= 4; ++step) {
        session.clock_us += 16'000U;
        session.stream.note_pointer(static_cast<std::int32_t>(250U + step * 5U), static_cast<std::int32_t>(110U + step * 2U));
        session.pass(window_frame(100U + step * 5U, 100U + step * 2U));
    }
    RWN_CHECK(session.until_exact(window_frame(120, 108), 1'000'000U).has_value());
    RWN_CHECK(session.viewer.copies >= 2U);
}
inline void rapid_runs_at_sixty_with_room() {
    LinkedSession session({.bytes_per_second = 12'500'000U, .round_trip_us = 1'000U}, software_encoder());
    patch_first(session);
    RWN_CHECK(session.stream.controller().link_capacity_bytes_per_second() != 0U);
    std::uint32_t seed = 0;
    const auto frames = busy_for(session, 2'000'000U, true, seed);
    RWN_CHECK(frames >= 55U);
    RWN_CHECK(session.stream.activity() == rwn::desktop::ActivityMode::rapid);
}

inline void rapid_stays_at_thirty_without_room() {
    LinkedSession session({.bytes_per_second = 200'000U, .round_trip_us = 85'000U}, software_encoder());
    patch_first(session);
    std::uint32_t seed = 0;
    const auto frames = busy_for(session, 2'000'000U, true, seed);
    RWN_CHECK(frames <= 31U);
}

inline void playback_runs_at_sixty_with_room() {
    LinkedSession session({.bytes_per_second = 12'500'000U, .round_trip_us = 1'000U}, software_encoder());
    patch_first(session);
    std::uint32_t seed = 0;
    const auto frames = busy_for(session, 2'000'000U, false, seed);
    RWN_CHECK(frames >= 55U);
    RWN_CHECK(session.stream.activity() == rwn::desktop::ActivityMode::playback);
}

inline void encoder_opens_at_the_maximum_with_scaled_bitrate() {
    auto record = std::make_shared<RecordedSettings>();
    LinkedSession session({.bytes_per_second = 12'500'000U, .round_trip_us = 1'000U}, recording_encoder(record));
    std::uint32_t seed = 0;
    static_cast<void>(busy_for(session, 300'000U, false, seed));
    RWN_CHECK(!record->opened.empty() && record->opened.front().frames_per_second == 60U);
    RWN_CHECK(record->last.frames_per_second == 60U);
    RWN_CHECK(record->last.bitrate_kbps == session.stream.bitrate_kbps() * 2U);

    auto fast = std::make_shared<RecordedSettings>();
    LinkedSession rapid({.bytes_per_second = 12'500'000U, .round_trip_us = 1'000U}, recording_encoder(fast));
    patch_first(rapid);
    static_cast<void>(busy_for(rapid, 2'000'000U, true, seed));
    RWN_CHECK(rapid.stream.activity() == rwn::desktop::ActivityMode::rapid);
    RWN_CHECK(fast->last.frames_per_second == 60U && fast->last.bitrate_kbps == rapid.stream.bitrate_kbps());
}

inline void a_new_size_keeps_the_scaled_bitrate() {
    auto record = std::make_shared<RecordedSettings>();
    LinkedSession session({.bytes_per_second = 12'500'000U, .round_trip_us = 1'000U}, recording_encoder(record));
    std::uint32_t seed = 0;
    static_cast<void>(busy_for(session, 300'000U, false, seed));
    const auto opened = record->opened.size();
    for (int i = 0; i < 10; ++i) {
        session.pass(busy_frame(800, 600, ++seed));
        session.clock_us += 16'667U;
    }
    RWN_CHECK(record->opened.size() > opened);
    RWN_CHECK(record->opened.back().width == 800U && record->opened.back().frames_per_second == 60U);
    RWN_CHECK(record->last.bitrate_kbps == session.stream.bitrate_kbps() * 2U);
}

inline void exact_only_ignores_pacing() {
    LinkedSession session({.bytes_per_second = 10'000'000U, .round_trip_us = 2'000U}, failing_encoder());
    const auto still = desktop_frame(640, 360, 40, 30, 0);
    session.stream.note_input(rwn::desktop::InputKind::raw_key, true, session.clock_us);
    session.pass(still);
    rwn::test::require(session.until_exact(opaque(still), 2'000'000U).has_value(), "exact without an encoder");
    session.stream.note_input(rwn::desktop::InputKind::vertical_wheel, true, session.clock_us);
    RWN_CHECK(session.stream.capture_timeout() == std::chrono::milliseconds{16});
}


// Without room on the link a key does not add a frame: the beat stays (a
// relay would only queue it).
inline void a_key_keeps_the_beat_without_room() {
    LinkedSession session({.bytes_per_second = 200'000U, .round_trip_us = 85'000U}, software_encoder());
    patch_first(session);
    std::uint32_t seed = 0;
    static_cast<void>(busy_for(session, 300'000U, false, seed));
    auto frames = session.stream.counters().video_frames;
    while (session.stream.counters().video_frames == frames) {
        session.clock_us += 1'000U;
        session.pass(busy_frame(640, 360, ++seed));
    }
    frames = session.stream.counters().video_frames;
    session.clock_us += 5'000U;
    session.stream.note_input(rwn::desktop::InputKind::raw_key, true, session.clock_us);
    session.clock_us += 4'000U;
    session.pass(busy_frame(640, 360, ++seed));
    RWN_CHECK(session.stream.counters().video_frames == frames);
}

// A drag (a held button, the pointer moving) on a link with room runs at
// 60 from the start, before any mode is told.
inline void a_drag_with_room_runs_at_sixty() {
    LinkedSession session({.bytes_per_second = 12'500'000U, .round_trip_us = 1'000U}, software_encoder());
    patch_first(session);
    session.stream.note_input(rwn::desktop::InputKind::pointer_button, true, session.clock_us);
    std::uint32_t seed = 0;
    const auto frames = busy_for(session, 900'000U, false, seed);
    RWN_CHECK(session.stream.activity() == rwn::desktop::ActivityMode::work);
    RWN_CHECK(frames >= 50U);
}
inline void back_pressure_returns_to_thirty() {
    LinkedSession session({.bytes_per_second = 12'500'000U, .round_trip_us = 1'000U}, software_encoder());
    patch_first(session);
    std::uint32_t seed = 0;
    RWN_CHECK(busy_for(session, 2'000'000U, true, seed) >= 55U);
    session.link.reshape({.bytes_per_second = 50'000U, .round_trip_us = 1'000U});
    const auto frames = busy_for(session, 4'000'000U, true, seed);
    RWN_CHECK(frames <= 31U);
    RWN_CHECK(session.stream.controller().link_capacity_bytes_per_second() == 0U);
}

// With coded batches a new page is sent exactly at once: no video, no
// lz4_rect.
inline void a_page_switch_is_sent_in_batches() {
    LinkedSession session({.bytes_per_second = 12'500'000U, .round_trip_us = 1'000U}, software_encoder());
    with_objects(session);
    session.viewer.coded = true;
    session.stream.use_coded();
    session.pass(page_frame(0));
    RWN_CHECK(session.until_exact(page_frame(0), 10'000'000U).has_value());
    const auto video = session.stream.counters().video_frames;
    const auto batches = session.viewer.batches;
    session.clock_us += 100'000U;
    session.pass(page_frame(600));
    RWN_CHECK(session.until_exact(page_frame(600), 200'000U).has_value());
    RWN_CHECK(session.stream.counters().video_frames == video && session.viewer.batches > batches);
    RWN_CHECK(session.viewer.patches == 0U);
}

// A Viewer that took whole pictures is told which batch makes a page whole;
// one that did not sees no mark before the commit.
inline void a_page_switch_is_marked_whole() {
    for (const bool whole : {false, true}) {
        LinkedSession session({.bytes_per_second = 12'500'000U, .round_trip_us = 1'000U}, software_encoder());
        with_objects(session);
        session.viewer.coded = true;
        session.stream.use_coded();
        if (whole) session.stream.use_whole_pictures();
        session.pass(page_frame(0));
        RWN_CHECK(session.until_exact(page_frame(0), 10'000'000U).has_value());
        const auto first = session.viewer.messages.size();
        session.clock_us += 100'000U;
        session.pass(page_frame(600));
        RWN_CHECK(session.until_exact(page_frame(600), 200'000U).has_value());
        std::size_t batches{}, marked{};
        for (auto i = first; i < session.viewer.messages.size(); ++i) {
            if (session.viewer.messages[i] != VisualMessageType::pixel_batch) continue;
            ++batches;
            if ((session.viewer.flags_of_messages[i] & rwn::desktop::visual_flag_frame_final) == 0U) continue;
            ++marked;
            RWN_CHECK(session.viewer.messages.at(i + 1U) == VisualMessageType::frame_commit);
        }
        RWN_CHECK(batches > 1U && marked == (whole ? 1U : 0U));
        RWN_CHECK(session.stream.controller().metrics().unfinished_pictures == 0U);
    }
}

// The answer arrives while the first picture is still going out as a full
// snapshot (every session on a real link). The changes after it are patches in
// the epoch that picture ended in; without one the host refused its own
// message and dropped the connection.
inline void an_answer_during_the_first_snapshot_keeps_the_session() {
    LinkedSession session({.bytes_per_second = 4'000'000U, .round_trip_us = 20'000U}, software_encoder(), false);
    auto shown = desktop_frame(640, 360, 40, 30, 0);
    session.pass(shown);
    for (int i = 0; i < 3; ++i) {
        session.clock_us += 5'000U;
        session.pass(std::nullopt);
    }
    RWN_CHECK(std::ranges::count(session.viewer.messages, VisualMessageType::full_snapshot) != 0);
    RWN_CHECK(session.viewer.snapshot_commits == 0U);
    session.stream.use_video(software_encoder(), rwn::desktop::VideoCodec::h264);
    with_objects(session);
    session.viewer.coded = true;
    session.stream.use_coded();
    RWN_CHECK(session.until_exact(opaque(shown), 5'000'000U).has_value());
    RWN_CHECK(session.viewer.snapshot_commits == 1U);
    for (int i = 0; i < 40; ++i) {
        session.clock_us += 5'000U;
        session.pass(std::nullopt);
    }
    for (const std::uint32_t glyphs : {1U, 2U, 3U}) {
        shown = desktop_frame(640, 360, 40, 30, glyphs);
        session.pass(shown);
        RWN_CHECK(session.until_exact(opaque(shown), 2'000'000U).has_value());
    }
    RWN_CHECK(session.stream.controller().metrics().patch_digest_mismatches == 0U);
}


}  // namespace windows_hybrid_stream_tests

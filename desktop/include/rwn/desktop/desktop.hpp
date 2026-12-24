#pragma once

#include "rwn/core/authorization.hpp"
#include "rwn/transport/transport.hpp"

#include <chrono>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace rwn::desktop {

inline constexpr std::uint16_t media_protocol_version = 1;
inline constexpr std::size_t maximum_media_datagram_size = 1200;
inline constexpr std::size_t maximum_encoded_frame_size = 8U * 1024U * 1024U;
inline constexpr std::size_t maximum_input_text_size = 64U * 1024U;
inline constexpr std::size_t maximum_clipboard_text_size = 8U * 1024U * 1024U;
inline constexpr std::uint16_t preview_protocol_version = 1;
inline constexpr std::uint16_t visual_protocol_version = 3;
inline constexpr std::size_t preview_frame_header_size = 36;
inline constexpr std::size_t encoded_preview_frame_header_size = 36;
inline constexpr std::size_t visual_message_header_size = 56;
inline constexpr std::uint16_t reverse_control_protocol_version = 2;
inline constexpr std::size_t reverse_control_header_size = 40;
inline constexpr std::size_t maximum_reverse_control_payload = 64U * 1024U;
inline constexpr std::size_t maximum_snapshot_total_bytes = 32U * 1024U * 1024U;
inline constexpr std::size_t maximum_snapshot_wire_chunk_bytes = 64U * 1024U;
inline constexpr std::size_t visual_raw_rect_payload_header_bytes = 40U;
inline constexpr std::size_t maximum_raw_rect_protocol_bytes =
    1920U * 1080U * 4U;
inline constexpr std::size_t maximum_raw_rect_transaction_count = 256U;
inline constexpr std::size_t default_raw_rect_selector_bytes = 128U * 1024U;
inline constexpr std::uint32_t default_raw_rect_selector_ratio_ppm = 10'000U;
inline constexpr std::uint32_t default_raw_rect_selector_count = 8U;
inline constexpr std::uint32_t maximum_preview_width = 1920;
inline constexpr std::uint32_t maximum_preview_height = 1080;
inline constexpr std::size_t maximum_preview_frame_size =
    static_cast<std::size_t>(maximum_preview_width) * maximum_preview_height * 4U;
// H.264 on the RWV2 visual channel. A Windows host streams its desktop at
// capture size, which may exceed the preview bound (a 1440p or 4K screen);
// the Mac host stays within the preview bound.
inline constexpr std::uint32_t maximum_video_width = 3840;
inline constexpr std::uint32_t maximum_video_height = 2160;

// RWV1 preview frames are H.264 only; hevc travels in RWV2 visual messages.
enum class VideoCodec : std::uint8_t { h264 = 1, hevc = 2 };

struct VideoFrame {
    std::uint64_t frame_id{};
    std::uint64_t representation_epoch{1};
    std::uint64_t captured_at_us{};
    std::uint32_t width{};
    std::uint32_t height{};
    VideoCodec codec{VideoCodec::h264};
    bool keyframe{};
    std::vector<std::byte> encoded;
};

struct RawFrame {
    std::uint64_t frame_id{};
    std::uint64_t captured_at_us{};
    std::uint32_t width{};
    std::uint32_t height{};
    std::uint32_t row_stride{};
    std::vector<std::byte> bgra;
};

struct PreviewFrameHeader {
    std::uint64_t frame_id{};
    std::uint64_t captured_at_us{};
    std::uint32_t width{};
    std::uint32_t height{};
    std::uint32_t payload_size{};

    [[nodiscard]] bool operator==(const PreviewFrameHeader&) const = default;
};

struct EncodedPreviewFrameHeader {
    std::uint64_t frame_id{};
    std::uint64_t captured_at_us{};
    std::uint32_t width{};
    std::uint32_t height{};
    std::uint32_t payload_size{};
    bool keyframe{};

    [[nodiscard]] bool operator==(
        const EncodedPreviewFrameHeader&) const = default;
};

enum class VisualMessageType : std::uint8_t {
    h264_access_unit = 1,
    full_snapshot = 2,
    raw_rect = 3,
    lz4_rect = 4,
    copy_rect = 5,
    cursor_position = 6,
    cursor_shape = 7,
    frame_commit = 8,
    state_reset = 9,
    session_end = 10,
    // Same payload as h264_access_unit (VisualH264AccessUnit); the Annex B
    // bytes are H.265.
    h265_access_unit = 11,
    // Rectangles copied from the Viewer's retained exact framebuffer onto
    // the picture it shows (VisualExactRestore). Progressive patches only.
    exact_restore = 12,
    // Objects (visual_capability_objects): a block of pixels moved within the
    // exact picture (VisualSurfaceCopy), and a 1/4 picture drawn only on what
    // is shown (VisualLz4CoarseRect). 14 is reserved for XOR patches.
    surface_copy = 13,
    lz4_coarse_rect = 15,
    // Up to 16 rectangles of exact pixels packed together (VisualPixelBatch,
    // pixel_batch.hpp). Only with visual_capability_coded.
    pixel_batch = 16,
};

enum class VisualRuntimeMode : std::uint8_t {
    h264,
    hybrid,
    exact_only,
};

[[nodiscard]] bool visual_message_allowed(
    VisualRuntimeMode mode, VisualMessageType type) noexcept;
// The same, for a session that negotiated `negotiated_capabilities`: lz4_rect
// and exact_restore are allowed only with visual_capability_progressive.
// surface_copy and lz4_coarse_rect only with visual_capability_objects too.
// pixel_batch only with visual_capability_progressive and _coded.
[[nodiscard]] bool visual_message_allowed(
    VisualRuntimeMode mode, VisualMessageType type,
    std::uint32_t negotiated_capabilities) noexcept;

// A rectangle of the surface in pixels (a dirty-tile run, a patch block, a
// restore).
struct DirtyTileRect {
    std::uint32_t x{};
    std::uint32_t y{};
    std::uint32_t width{};
    std::uint32_t height{};
    [[nodiscard]] bool operator==(const DirtyTileRect&) const = default;
};

inline constexpr std::uint8_t visual_flag_frame_final = 1U << 0U;
inline constexpr std::uint8_t visual_flag_keyframe = 1U << 1U;

struct VisualMessageHeader {
    VisualMessageType type{VisualMessageType::h264_access_unit};
    std::uint8_t flags{};
    std::uint32_t payload_size{};
    std::uint64_t session_generation{};
    std::uint64_t representation_epoch{};
    std::uint64_t visual_sequence{};
    std::uint64_t frame_id{};
    std::uint64_t captured_at_us{};

    [[nodiscard]] bool operator==(const VisualMessageHeader&) const = default;
};

enum class CanonicalPixelFormat : std::uint32_t {
    bgra8_premultiplied_srgb = 1,
};

struct VisualFullSnapshotChunk {
    std::uint32_t surface_width{};
    std::uint32_t surface_height{};
    std::uint32_t row_stride{};
    CanonicalPixelFormat pixel_format{
        CanonicalPixelFormat::bgra8_premultiplied_srgb};
    std::uint32_t total_bytes{};
    std::uint32_t chunk_offset{};
    std::vector<std::byte> chunk;

    [[nodiscard]] bool operator==(
        const VisualFullSnapshotChunk&) const = default;
};

struct VisualRawRect {
    std::uint64_t base_frame_id{};
    std::uint32_t surface_width{};
    std::uint32_t surface_height{};
    std::uint32_t x{};
    std::uint32_t y{};
    std::uint32_t width{};
    std::uint32_t height{};
    std::uint32_t row_stride{};
    CanonicalPixelFormat pixel_format{
        CanonicalPixelFormat::bgra8_premultiplied_srgb};
    std::vector<std::byte> bgra;

    [[nodiscard]] bool operator==(const VisualRawRect&) const = default;
};

struct VisualFrameCommit {
    std::uint64_t base_frame_id{};
    [[nodiscard]] bool operator==(const VisualFrameCommit&) const = default;
};

enum class VisualStateResetReason : std::uint32_t {
    representation_transition = 1,
    sequence_gap = 2,
    base_mismatch = 3,
    snapshot_required = 4,
};

struct VisualStateReset {
    VisualStateResetReason reason{
        VisualStateResetReason::representation_transition};
    [[nodiscard]] bool operator==(const VisualStateReset&) const = default;
};

[[nodiscard]] std::vector<std::byte> encode_visual_full_snapshot_chunk(
    const VisualFullSnapshotChunk& chunk);
[[nodiscard]] VisualFullSnapshotChunk decode_visual_full_snapshot_chunk(
    std::span<const std::byte> payload);
[[nodiscard]] std::vector<std::byte> encode_visual_raw_rect(
    const VisualRawRect& rect);
[[nodiscard]] VisualRawRect decode_visual_raw_rect(
    std::span<const std::byte> payload);
[[nodiscard]] std::array<std::byte, 32> advance_canonical_rect_digest(
    const std::array<std::byte, 32>& base_digest,
    std::uint64_t target_frame_id,
    std::span<const VisualRawRect> rectangles);
[[nodiscard]] std::vector<std::byte> encode_visual_frame_commit(
    const VisualFrameCommit& commit);
[[nodiscard]] VisualFrameCommit decode_visual_frame_commit(
    std::span<const std::byte> payload);
[[nodiscard]] std::vector<std::byte> encode_visual_state_reset(
    const VisualStateReset& reset);
[[nodiscard]] VisualStateReset decode_visual_state_reset(
    std::span<const std::byte> payload);

// VisualMessageType::session_end: the host's last message before it closes a
// session on purpose. The one-byte payload is an rwn::host::EndReason value.
// rwn_host links this library, so the values are restated here; the Windows
// host build and the unit tests pin them to the enum.
inline constexpr std::size_t visual_session_end_payload_size = 1;
inline constexpr std::uint8_t visual_session_end_idle = 1;
inline constexpr std::uint8_t visual_session_end_revoked = 2;
inline constexpr std::uint8_t visual_session_end_busy = 3;
inline constexpr std::uint8_t visual_session_end_rejected = 4;
inline constexpr std::uint8_t visual_session_end_host_disconnect = 5;
inline constexpr std::uint8_t visual_session_end_viewer_closed = 6;

// Both throw std::invalid_argument for a reason outside 1..6, and decode for
// a payload that is not exactly one byte.
[[nodiscard]] std::vector<std::byte> encode_visual_session_end(
    std::uint8_t reason);
[[nodiscard]] std::uint8_t decode_visual_session_end(
    std::span<const std::byte> payload);
// The Viewer's reconnect decision after a session_end. idle, busy, rejected,
// revoked and host_disconnect (the person at the host pressed Disconnect)
// are final: reconnecting would only repeat them. viewer_closed is handled
// like an ordinary drop. Any other value is not a reason to reconnect.
[[nodiscard]] bool visual_session_end_allows_reconnect(
    std::uint8_t reason) noexcept;

struct VisualH264AccessUnit {
    std::uint32_t width{};
    std::uint32_t height{};
    std::vector<std::byte> encoded;

    [[nodiscard]] bool operator==(const VisualH264AccessUnit&) const = default;
};

struct VisualCursorPosition {
    std::uint32_t x{};
    std::uint32_t y{};
    bool visible{true};
    std::uint64_t shape_id{};

    [[nodiscard]] bool operator==(const VisualCursorPosition&) const = default;
};

struct VisualCursorShape {
    std::uint64_t shape_id{};
    std::uint16_t width{};
    std::uint16_t height{};
    std::uint16_t hotspot_x{};
    std::uint16_t hotspot_y{};
    std::vector<std::byte> bgra;

    [[nodiscard]] bool operator==(const VisualCursorShape&) const = default;
};

[[nodiscard]] std::vector<std::byte> encode_visual_message_header(
    const VisualMessageHeader& header);
[[nodiscard]] VisualMessageHeader decode_visual_message_header(
    std::span<const std::byte> bytes);
void validate_visual_message_payload(
    const VisualMessageHeader& header, std::span<const std::byte> payload);
[[nodiscard]] std::vector<std::byte> encode_visual_h264_access_unit(
    const VisualH264AccessUnit& access_unit);
[[nodiscard]] VisualH264AccessUnit decode_visual_h264_access_unit(
    std::span<const std::byte> payload);
[[nodiscard]] std::vector<std::byte> encode_visual_cursor_position(
    const VisualCursorPosition& cursor);
[[nodiscard]] VisualCursorPosition decode_visual_cursor_position(
    std::span<const std::byte> payload);
[[nodiscard]] std::vector<std::byte> encode_visual_cursor_shape(
    const VisualCursorShape& cursor);
[[nodiscard]] VisualCursorShape decode_visual_cursor_shape(
    std::span<const std::byte> payload);

enum class VisualSequenceResult {
    accepted,
    new_generation,
    gap,
};

class VisualSequenceTracker {
public:
    [[nodiscard]] VisualSequenceResult receive(
        const VisualMessageHeader& header) noexcept;
    void reset() noexcept;
    [[nodiscard]] std::uint64_t generation() const noexcept {
        return generation_;
    }
    [[nodiscard]] std::uint64_t last_sequence() const noexcept {
        return last_sequence_;
    }

private:
    std::uint64_t generation_{};
    std::uint64_t last_sequence_{};
};

[[nodiscard]] RawFrame fit_preview_frame(
    const RawFrame& frame, std::uint32_t maximum_width,
    std::uint32_t maximum_height);
[[nodiscard]] std::vector<std::byte> encode_preview_frame_header(
    const PreviewFrameHeader& header);
[[nodiscard]] PreviewFrameHeader decode_preview_frame_header(
    std::span<const std::byte> bytes);
[[nodiscard]] std::vector<std::byte> encode_encoded_preview_frame_header(
    const EncodedPreviewFrameHeader& header);
[[nodiscard]] EncodedPreviewFrameHeader decode_encoded_preview_frame_header(
    std::span<const std::byte> bytes);

class CaptureBackend {
public:
    virtual ~CaptureBackend() = default;
    [[nodiscard]] virtual std::optional<RawFrame> capture(
        std::chrono::milliseconds timeout) = 0;
};

class VideoEncoder {
public:
    virtual ~VideoEncoder() = default;
    [[nodiscard]] virtual VideoFrame encode(
        const RawFrame& frame, const struct VideoSettings& settings,
        bool force_keyframe) = 0;
};

class VideoDecoder {
public:
    virtual ~VideoDecoder() = default;
    [[nodiscard]] virtual RawFrame decode(const VideoFrame& frame) = 0;
};

struct VideoFragment {
    std::uint64_t frame_id{};
    std::uint64_t captured_at_us{};
    std::uint32_t width{};
    std::uint32_t height{};
    VideoCodec codec{VideoCodec::h264};
    bool keyframe{};
    std::uint16_t fragment_index{};
    std::uint16_t fragment_count{};
    std::uint32_t total_size{};
    std::vector<std::byte> payload;
};

[[nodiscard]] std::vector<VideoFragment> fragment_frame(const VideoFrame& frame);
[[nodiscard]] std::vector<std::byte> encode_video_fragment(const VideoFragment& fragment);
[[nodiscard]] VideoFragment decode_video_fragment(std::span<const std::byte> bytes);

class FrameReassembler {
public:
    [[nodiscard]] std::optional<VideoFrame> receive(VideoFragment fragment);
    void notify_loss() noexcept;
    [[nodiscard]] bool keyframe_required() const noexcept { return keyframe_required_; }
    [[nodiscard]] std::uint64_t dropped_frames() const noexcept { return dropped_frames_; }

private:
    void begin(VideoFragment fragment);
    void abandon_incomplete() noexcept;

    std::optional<VideoFragment> current_;
    std::vector<std::optional<std::vector<std::byte>>> fragments_;
    std::size_t received_bytes_{};
    std::uint16_t received_count_{};
    bool keyframe_required_{true};
    std::uint64_t dropped_frames_{};
    std::uint64_t last_completed_frame_id_{};
};

class LatestFrameQueue {
public:
    void push(VideoFrame frame);
    [[nodiscard]] std::optional<VideoFrame> take();
    [[nodiscard]] std::uint64_t dropped_frames() const noexcept { return dropped_frames_; }

private:
    std::optional<VideoFrame> pending_;
    std::uint64_t dropped_frames_{};
};

struct KeyframeRequest {
    std::uint64_t after_frame_id{};
    std::string reason_code;

    [[nodiscard]] bool operator==(const KeyframeRequest&) const = default;
};

[[nodiscard]] std::vector<std::byte> encode_keyframe_request(
    const KeyframeRequest& request);
[[nodiscard]] KeyframeRequest decode_keyframe_request(
    std::span<const std::byte> bytes);

enum class InputKind : std::uint8_t {
    raw_key = 1,
    text_commit = 2,
    pointer_move = 3,
    pointer_button = 4,
    vertical_wheel = 5,
    horizontal_wheel = 6,
};

enum class ReverseControlType : std::uint8_t {
    input_event = 1,
    release_all_input = 2,
    request_full_snapshot = 3,
    frame_commit_ack = 4,
    ping = 5,
    text_clipboard = 6,
    keyboard_state = 7,
    // The Viewer ends the session on purpose (its window closed or the user
    // disconnected). Empty payload. Sent only to a Windows host chosen by
    // selector; any other close of the channel is an unexpected drop.
    session_close = 8,
    // Ctrl+Alt+Del (the secure attention sequence). Empty payload. Sent only
    // to a Windows host chosen by selector, and served only in a session
    // that was granted input; the LanPilotHost service then calls SendSAS.
    secure_attention = 9,
    // The Viewer's answer to a VisualCapabilityOffer: the capability bits it
    // takes (4-byte payload, see encode_visual_capabilities). Sent only to a
    // host that offered; every other host rejects the type.
    visual_capabilities = 10,
    // The Viewer has received this many visual bytes in the session (every
    // message's visual_message_header_size + payload size; 8-byte payload).
    // Sent only to a host that negotiated visual_capability_progressive.
    visual_receipt = 11,
};

// ---- Visual capability negotiation (Windows hosts) --------------------------
// A Windows host that can send more than exact pixels appends this 16-byte
// offer to its 32-byte channel admission, in the same write on the control
// channel. A Viewer of a Windows host never reads that channel after the
// admission unless it looks for the offer, so an older Viewer leaves the
// bytes unread and keeps receiving exact pixels. A Viewer that reads the
// offer answers once with ReverseControlType::visual_capabilities; the host
// may use a capability only after the answer names it. An older host sends
// no offer, so it never receives the answer and keeps sending exact pixels.
inline constexpr std::size_t visual_capability_offer_bytes = 16;
inline constexpr std::size_t visual_capabilities_payload_bytes = 4;
// H.264 access units (VisualMessageType::h264_access_unit) may be sent.
inline constexpr std::uint32_t visual_capability_h264 = 1U << 0U;
// The Viewer keeps its last exact framebuffer while it shows video, and a
// RAW_RECT transaction whose base is that exact frame (after a STATE_RESET)
// makes the picture exact again without a full snapshot.
inline constexpr std::uint32_t visual_capability_exact_restore = 1U << 1U;
// H.265 access units (VisualMessageType::h265_access_unit) may be sent.
inline constexpr std::uint32_t visual_capability_h265 = 1U << 2U;
// Progressive exact patches (0.4): lz4_rect blocks and exact_restore
// rectangles applied to both the shown picture and the retained exact
// framebuffer, frame_commit verified against the retained exact one, and
// visual_receipt flow control.
inline constexpr std::uint32_t visual_capability_progressive = 1U << 3U;
// Objects (phase 2): surface_copy and lz4_coarse_rect. Only with
// visual_capability_progressive.
inline constexpr std::uint32_t visual_capability_objects = 1U << 4U;
// Coded batches (phase 3): pixel_batch in place of lz4_rect. Only with
// visual_capability_progressive.
inline constexpr std::uint32_t visual_capability_coded = 1U << 5U;
// Not a picture capability: the host shares its text clipboard with this
// session, long texts in parts (text_clipboard.hpp). Only offered; the Viewer
// takes it by turning sharing on, never in its answer. In the offer and not
// in the admission's grants, because a Viewer older than the offer would take
// the offer's bytes for a clipboard message.
inline constexpr std::uint32_t visual_capability_clipboard = 1U << 6U;
// Whole pictures (0.4.3): visual_flag_frame_final on a progressive message
// says that with it the Viewer has one whole picture, not parts of two. The
// Viewer shows patched pictures then, and holds what comes before. Only with
// visual_capability_progressive.
inline constexpr std::uint32_t visual_capability_whole_pictures = 1U << 7U;
// Not a picture capability either (0.4.3): the host reads the mark of a window
// that comes back by itself (transport::encode_channel_return). Only offered;
// the Viewer takes it in the same window's next connection.
inline constexpr std::uint32_t visual_capability_return = 1U << 8U;
inline constexpr std::uint32_t visual_capabilities_known =
    visual_capability_h264 | visual_capability_exact_restore | visual_capability_h265 |
    visual_capability_progressive | visual_capability_objects | visual_capability_coded |
    visual_capability_clipboard | visual_capability_whole_pictures | visual_capability_return;

// VisualMessageType::lz4_rect: one block of at most 64x64 BGRA8 pixels as an
// LZ4 block (packed rows, width * 4 bytes each).
inline constexpr std::uint32_t visual_lz4_rect_maximum_side = 64U;
inline constexpr std::size_t visual_lz4_rect_maximum_data = 64U * 64U * 4U + 1024U;
struct VisualLz4Rect {
    std::uint32_t surface_width{};
    std::uint32_t surface_height{};
    std::uint32_t x{};
    std::uint32_t y{};
    std::uint32_t width{};
    std::uint32_t height{};
    std::vector<std::byte> lz4;

    [[nodiscard]] bool operator==(const VisualLz4Rect&) const = default;
};
// Both check the geometry (inside the surface, 1..64 px per side) and the
// data size (1..visual_lz4_rect_maximum_data); neither decompresses.
[[nodiscard]] std::vector<std::byte> encode_visual_lz4_rect(const VisualLz4Rect& rect);
[[nodiscard]] VisualLz4Rect decode_visual_lz4_rect(std::span<const std::byte> payload);
// The block's pixels (packed BGRA8); throws std::invalid_argument when the
// data is not exactly width * height * 4 bytes of LZ4.
[[nodiscard]] std::vector<std::byte> decode_visual_lz4_pixels(const VisualLz4Rect& rect);

// VisualMessageType::exact_restore: 1..2048 rectangles inside the surface.
inline constexpr std::size_t visual_exact_restore_maximum_rects = 2048U;
struct VisualExactRestore {
    std::uint32_t surface_width{};
    std::uint32_t surface_height{};
    std::vector<DirtyTileRect> rects;

    [[nodiscard]] bool operator==(const VisualExactRestore&) const = default;
};
[[nodiscard]] std::vector<std::byte> encode_visual_exact_restore(const VisualExactRestore& restore);
[[nodiscard]] VisualExactRestore decode_visual_exact_restore(std::span<const std::byte> payload);

// VisualMessageType::surface_copy (28 bytes): pixels moved within a plane or
// between planes. Plane 0 is the exact picture; a copy into it is also drawn
// on what is shown. Plane 1 (the cache) comes later: only 0 to 0 here.
struct VisualSurfaceCopy {
    std::uint8_t src_surface{};
    std::uint8_t dst_surface{};
    std::uint32_t src_x{};
    std::uint32_t src_y{};
    std::uint32_t dst_x{};
    std::uint32_t dst_y{};
    std::uint32_t width{};
    std::uint32_t height{};

    [[nodiscard]] bool operator==(const VisualSurfaceCopy&) const = default;
};
[[nodiscard]] std::vector<std::byte> encode_visual_surface_copy(const VisualSurfaceCopy& copy);
[[nodiscard]] VisualSurfaceCopy decode_visual_surface_copy(std::span<const std::byte> payload);
// Both rectangles inside a surface of that size; std::invalid_argument if not.
void validate_visual_surface_copy(const VisualSurfaceCopy& copy, std::uint32_t surface_width,
                                  std::uint32_t surface_height);

// VisualMessageType::lz4_coarse_rect: a block (at most 64 x 64 on the
// surface) sent at 1/scale per side (scale 4), LZ4 of the small pixels
// (ceil(width / scale) x ceil(height / scale) BGRA8).
inline constexpr std::uint8_t visual_coarse_scale = 4U;
struct VisualLz4CoarseRect {
    std::uint32_t surface_width{};
    std::uint32_t surface_height{};
    std::uint32_t x{};
    std::uint32_t y{};
    std::uint32_t width{};
    std::uint32_t height{};
    std::uint8_t scale{visual_coarse_scale};
    std::vector<std::byte> lz4;

    [[nodiscard]] bool operator==(const VisualLz4CoarseRect&) const = default;
};
[[nodiscard]] std::vector<std::byte> encode_visual_lz4_coarse_rect(const VisualLz4CoarseRect& rect);
[[nodiscard]] VisualLz4CoarseRect decode_visual_lz4_coarse_rect(std::span<const std::byte> payload);
// The small pixels; std::invalid_argument unless the LZ4 holds exactly them.
[[nodiscard]] std::vector<std::byte> decode_visual_lz4_coarse_pixels(const VisualLz4CoarseRect& rect);
// The small pixels drawn at full size (bilinear): width x height BGRA8.
[[nodiscard]] std::vector<std::byte> upscale_coarse_pixels(const VisualLz4CoarseRect& rect,
                                                         std::span<const std::byte> reduced);
// The host side: `rect` of `frame` at 1/scale per side, each pixel the
// average of its scale x scale square (clipped at the edge).
[[nodiscard]] std::vector<std::byte> downscale_coarse_block(const RawFrame& frame, const DirtyTileRect& rect,
                                                          std::uint8_t scale);

// ReverseControlType::visual_receipt.
[[nodiscard]] std::vector<std::byte> encode_visual_receipt(std::uint64_t received_bytes);
[[nodiscard]] std::uint64_t decode_visual_receipt(std::span<const std::byte> payload);

struct VisualCapabilityOffer {
    std::uint32_t capabilities{};
    [[nodiscard]] bool operator==(const VisualCapabilityOffer&) const = default;
};

// Throws std::invalid_argument for an empty offer or unknown bits.
[[nodiscard]] std::array<std::byte, visual_capability_offer_bytes>
encode_visual_capability_offer(const VisualCapabilityOffer& offer);
// Throws std::invalid_argument unless `bytes` is exactly one valid offer.
// Unknown capability bits are kept (a later host may offer more);
// negotiate_visual_capabilities never answers with them.
[[nodiscard]] VisualCapabilityOffer decode_visual_capability_offer(
    std::span<const std::byte> bytes);
// How the Viewer reads the 16 bytes after a host's admission: an offer it
// cannot read (a later version, a reserved field set, an empty offer) is no
// offer, so the stream stays on exact pixels and a later host still connects.
[[nodiscard]] std::optional<VisualCapabilityOffer> read_visual_capability_offer(
    std::span<const std::byte> bytes) noexcept;
// The answer's payload. Zero is a valid answer (exact pixels only).
[[nodiscard]] std::vector<std::byte> encode_visual_capabilities(
    std::uint32_t capabilities);
[[nodiscard]] std::uint32_t decode_visual_capabilities(
    std::span<const std::byte> payload);
// What both sides use: the bits both named. No offer (an older host) is an
// offer of nothing, and exact_restore is dropped without a video codec
// (H.264 or H.265).
[[nodiscard]] std::uint32_t negotiate_visual_capabilities(
    std::optional<VisualCapabilityOffer> offer,
    std::uint32_t viewer_capabilities) noexcept;
// The video codec a negotiation leaves: H.265 when both named it, else H.264
// when both named it, else none (exact pixels only).
[[nodiscard]] std::optional<VideoCodec> negotiated_video_codec(
    std::uint32_t negotiated) noexcept;
// The message type that carries `codec`'s access units.
[[nodiscard]] VisualMessageType visual_video_message_type(VideoCodec codec) noexcept;
// What a Viewer answers given the decoders it could start: their codecs,
// plus exact_restore when it has any decoder.
[[nodiscard]] std::uint32_t visual_answer_for(bool h265_decoder, bool h264_decoder,
                                             bool progressive = false, bool objects = false, bool coded = false,
                                             bool whole_pictures = false) noexcept;

struct ReverseControlHeader {
    ReverseControlType type{ReverseControlType::ping};
    std::uint8_t flags{};
    std::uint32_t payload_size{};
    std::uint64_t input_epoch{};
    std::uint64_t sequence{};
    std::uint64_t occurred_at_us{};

    [[nodiscard]] bool operator==(const ReverseControlHeader&) const = default;
};

struct FrameCommitAck {
    std::uint64_t session_generation{};
    std::uint64_t representation_epoch{};
    std::uint64_t frame_id{};
    std::array<std::byte, 32> canonical_sha256{};

    [[nodiscard]] bool operator==(const FrameCommitAck&) const = default;
};

[[nodiscard]] std::vector<std::byte> encode_frame_commit_ack(
    const FrameCommitAck& ack);
[[nodiscard]] FrameCommitAck decode_frame_commit_ack(
    std::span<const std::byte> payload);
[[nodiscard]] bool frame_commit_ack_matches(
    const FrameCommitAck& ack,
    std::uint64_t session_generation,
    std::uint64_t representation_epoch,
    std::uint64_t frame_id,
    const std::array<std::byte, 32>& canonical_sha256) noexcept;

// Keys the Viewer currently observes as held, one bit per HID usage. The
// receiver only releases keys missing here; it never synthesizes a press.
struct KeyboardState {
    std::array<std::byte, 32> pressed{};

    [[nodiscard]] bool held(std::uint32_t usage) const noexcept;
    void set(std::uint32_t usage, bool held);
    [[nodiscard]] bool operator==(const KeyboardState&) const = default;
};

[[nodiscard]] std::vector<std::byte> encode_keyboard_state(
    const KeyboardState& state);
[[nodiscard]] KeyboardState decode_keyboard_state(
    std::span<const std::byte> payload);

[[nodiscard]] std::vector<std::byte> encode_reverse_control_header(
    const ReverseControlHeader& header);
[[nodiscard]] ReverseControlHeader decode_reverse_control_header(
    std::span<const std::byte> bytes);
void validate_reverse_control_payload(
    const ReverseControlHeader& header,
    std::span<const std::byte> payload);

struct InputEvent {
    InputKind kind{InputKind::pointer_move};
    std::uint64_t sequence{};
    std::uint64_t occurred_at_us{};
    std::uint32_t value_a{};
    std::uint32_t value_b{};
    bool pressed{};
    std::string text;

    [[nodiscard]] bool operator==(const InputEvent&) const = default;
};

[[nodiscard]] bool valid_utf8(std::string_view text) noexcept;
void validate_input_event(const InputEvent& event);
[[nodiscard]] std::vector<std::byte> encode_input_event(const InputEvent& event);
[[nodiscard]] InputEvent decode_input_event(std::span<const std::byte> bytes);

class InputBackend {
public:
    virtual ~InputBackend() = default;
    virtual void raw_key(std::uint32_t hid_usage, bool pressed) = 0;
    virtual void text_commit(std::string_view utf8) = 0;
    virtual void pointer_move(std::uint16_t normalized_x, std::uint16_t normalized_y) = 0;
    virtual void pointer_button(std::uint8_t button, bool pressed) = 0;
    virtual void pointer_wheel(std::int32_t delta, bool horizontal) = 0;
};

class ClipboardBackend {
public:
    virtual ~ClipboardBackend() = default;
    [[nodiscard]] virtual std::string read_utf8_text() = 0;
    virtual void write_utf8_text(std::string_view text) = 0;
};

enum class PermissionState { not_determined, denied, granted };

struct DesktopPermissionStatus {
    PermissionState capture{PermissionState::not_determined};
    PermissionState input{PermissionState::not_determined};
};

class DesktopPermissionBackend {
public:
    virtual ~DesktopPermissionBackend() = default;
    [[nodiscard]] virtual DesktopPermissionStatus status() const = 0;
    virtual void request_capture() = 0;
    virtual void request_input() = 0;
};

class InputReceiver {
public:
    struct CloseReceipt {
        std::size_t released{};
        std::size_t remaining{};
    };
    explicit InputReceiver(InputBackend& backend) : backend_(backend) {}
    // local_now_us, when given, stamps held keys with the receiver clock so
    // stuck-key deadlines never compare timestamps from another host.
    [[nodiscard]] bool receive(
        const InputEvent& event, bool reliable,
        const core::AuthorizationResult& authorization,
        std::optional<std::uint64_t> local_now_us = std::nullopt);
    // Releases keys the Viewer no longer holds and refreshes the hold time of
    // keys it still confirms. Returns the number of keys released.
    [[nodiscard]] std::size_t reconcile_keys(
        const KeyboardState& state, std::uint64_t local_now_us);
    [[nodiscard]] bool keyboard_state_seen() const noexcept {
        return keyboard_state_seen_;
    }
    [[nodiscard]] std::size_t release_stuck_keys(
        std::uint64_t now_us, std::chrono::milliseconds maximum_hold);
    [[nodiscard]] std::size_t release_all_keys();
    [[nodiscard]] std::size_t release_all_input();
    // Single input-owner thread only. Terminal gate closes before any release;
    // failed releases remain tracked for a bounded retry, never reopen input.
    [[nodiscard]] CloseReceipt close() noexcept;
    [[nodiscard]] bool accept_input_epoch(
        std::uint64_t epoch, bool release_all);
    [[nodiscard]] std::uint64_t input_epoch() const noexcept {
        return input_epoch_;
    }

private:
    InputBackend& backend_;
    std::optional<std::uint64_t> last_reliable_sequence_;
    std::optional<std::uint64_t> last_pointer_sequence_;
    std::map<std::uint32_t, std::uint64_t> pressed_keys_;
    std::set<std::uint8_t> pressed_buttons_;
    std::uint64_t input_epoch_{1};
    bool keyboard_state_seen_{};
    bool closed_{};
};

enum class VisualRepresentation : std::uint8_t {
    video,
    snapshot,
    rect,
    recovery,
};

enum class FramebufferQuality : std::uint8_t {
    unavailable,
    lossy,
    exact,
};

class CanonicalFramebufferState final {
public:
    [[nodiscard]] bool enter_representation(
        VisualRepresentation representation, std::uint64_t epoch) noexcept;
    [[nodiscard]] bool commit_video(
        std::uint64_t epoch, std::uint64_t frame_id) noexcept;
    [[nodiscard]] bool commit_snapshot(
        std::uint64_t epoch, std::uint64_t frame_id) noexcept;
    [[nodiscard]] bool can_commit_snapshot(
        std::uint64_t epoch, std::uint64_t frame_id) const noexcept;
    [[nodiscard]] bool begin_rect(
        std::uint64_t epoch, std::uint64_t base_frame_id,
        std::uint64_t target_frame_id) noexcept;
    [[nodiscard]] bool commit_rect(
        std::uint64_t epoch, std::uint64_t base_frame_id,
        std::uint64_t target_frame_id) noexcept;
    void cancel_rect(std::uint64_t epoch) noexcept;
    void present_submitted(std::uint64_t frame_id) noexcept;
    [[nodiscard]] std::optional<FrameCommitAck> take_commit_ack(
        std::uint64_t session_generation,
        std::array<std::byte, 32> canonical_sha256) noexcept;

    [[nodiscard]] std::uint64_t representation_epoch() const noexcept {
        return representation_epoch_;
    }
    [[nodiscard]] std::uint64_t committed_frame_id() const noexcept {
        return committed_frame_id_;
    }
    [[nodiscard]] std::uint64_t present_submitted_frame_id() const noexcept {
        return present_submitted_frame_id_;
    }
    [[nodiscard]] FramebufferQuality quality() const noexcept {
        return quality_;
    }
    [[nodiscard]] VisualRepresentation representation() const noexcept {
        return representation_;
    }
    // The last exact frame (snapshot or rect commit), kept while video is
    // shown; 0 when there is none. begin_rect accepts it as a base in a new
    // rect representation (visual_capability_exact_restore).
    [[nodiscard]] std::uint64_t retained_exact_frame_id() const noexcept {
        return retained_exact_frame_id_;
    }
    // True between begin_rect and commit_rect/cancel_rect when the pending
    // transaction starts from the retained exact frame, not from the
    // committed (video) one.
    [[nodiscard]] bool restoring_retained_exact() const noexcept {
        return restoring_retained_exact_;
    }
    // The renderer no longer holds the retained exact pixels (a new
    // surface size): nothing can be restored until the next exact commit.
    void forget_retained_exact() noexcept { retained_exact_frame_id_ = 0; }

private:
    VisualRepresentation representation_{VisualRepresentation::recovery};
    FramebufferQuality quality_{FramebufferQuality::unavailable};
    std::uint64_t representation_epoch_{};
    std::uint64_t committed_frame_id_{};
    std::uint64_t present_submitted_frame_id_{};
    std::uint64_t pending_rect_base_{};
    std::uint64_t pending_rect_target_{};
    std::uint64_t retained_exact_frame_id_{};
    bool restoring_retained_exact_{};
    std::optional<std::uint64_t> ack_frame_id_;
};

class FullSnapshotAssemblyGuard final {
public:
    [[nodiscard]] bool begin(
        const VisualMessageHeader& header,
        const VisualFullSnapshotChunk& first) noexcept;
    [[nodiscard]] bool accept(
        const VisualMessageHeader& header,
        const VisualFullSnapshotChunk& chunk) noexcept;
    [[nodiscard]] bool ready_to_commit(
        const VisualMessageHeader& header,
        const VisualFrameCommit& commit) const noexcept;
    void cancel() noexcept;

    [[nodiscard]] bool active() const noexcept { return active_; }
    [[nodiscard]] std::uint32_t next_offset() const noexcept {
        return next_offset_;
    }
    [[nodiscard]] std::uint64_t frame_id() const noexcept {
        return frame_id_;
    }

private:
    bool matches(
        const VisualMessageHeader& header,
        const VisualFullSnapshotChunk& chunk) const noexcept;
    bool active_{};
    std::uint64_t session_generation_{};
    std::uint64_t representation_epoch_{};
    std::uint64_t frame_id_{};
    std::uint32_t width_{};
    std::uint32_t height_{};
    std::uint32_t row_stride_{};
    std::uint32_t total_bytes_{};
    std::uint32_t next_offset_{};
};

struct SnapshotWireRange {
    std::uint32_t offset{};
    std::uint32_t size{};
    bool final{};

    [[nodiscard]] bool operator==(const SnapshotWireRange&) const = default;
};

class SnapshotWireDrainPlan final {
public:
    [[nodiscard]] bool begin(
        std::uint64_t source_frame_id,
        std::uint32_t total_bytes,
        std::uint32_t row_stride,
        std::uint32_t chunk_limit = static_cast<std::uint32_t>(
            maximum_snapshot_wire_chunk_bytes),
        std::uint32_t burst_limit = 512U * 1024U) noexcept;
    [[nodiscard]] std::vector<SnapshotWireRange> take_burst();
    void observe_latest_source(std::uint64_t frame_id) noexcept;
    void cancel() noexcept;

    [[nodiscard]] bool active() const noexcept { return active_; }
    [[nodiscard]] bool complete() const noexcept {
        return active_ && next_offset_ == total_bytes_;
    }
    [[nodiscard]] std::uint64_t source_frame_id() const noexcept {
        return source_frame_id_;
    }
    [[nodiscard]] std::uint64_t latest_source_frame_id() const noexcept {
        return latest_source_frame_id_;
    }
    [[nodiscard]] std::uint64_t superseded_sources() const noexcept {
        return superseded_sources_;
    }
    [[nodiscard]] bool superseded() const noexcept {
        return latest_source_frame_id_ > source_frame_id_;
    }
    [[nodiscard]] std::uint32_t next_offset() const noexcept {
        return next_offset_;
    }

private:
    bool active_{};
    std::uint64_t source_frame_id_{};
    std::uint64_t latest_source_frame_id_{};
    std::uint64_t superseded_sources_{};
    std::uint32_t total_bytes_{};
    std::uint32_t row_stride_{};
    std::uint32_t chunk_bytes_{};
    std::uint32_t burst_limit_{};
    std::uint32_t next_offset_{};
};

class RawRectTransactionGuard final {
public:
    [[nodiscard]] bool accept(
        const VisualMessageHeader& header,
        const VisualRawRect& rectangle) noexcept;
    [[nodiscard]] bool ready_to_commit(
        const VisualMessageHeader& header,
        const VisualFrameCommit& commit) const noexcept;
    void cancel() noexcept;

    [[nodiscard]] bool active() const noexcept { return active_; }
    [[nodiscard]] std::size_t rectangle_count() const noexcept {
        return rectangles_.size();
    }
    [[nodiscard]] std::size_t packed_bytes() const noexcept {
        return packed_bytes_;
    }

private:
    struct Bounds {
        std::uint32_t left{};
        std::uint32_t top{};
        std::uint32_t right{};
        std::uint32_t bottom{};
    };

    bool active_{};
    std::uint64_t session_generation_{};
    std::uint64_t representation_epoch_{};
    std::uint64_t base_frame_id_{};
    std::uint64_t target_frame_id_{};
    std::uint32_t width_{};
    std::uint32_t height_{};
    std::size_t packed_bytes_{};
    std::vector<Bounds> rectangles_;
};

class InputFocusReleaseGate final {
public:
    void focus_acquired() noexcept;
    [[nodiscard]] bool focus_lost() noexcept;

private:
    bool focused_{true};
};

struct Viewport {
    std::uint32_t width{};
    std::uint32_t height{};
};

struct SurfacePoint {
    std::uint32_t x{};
    std::uint32_t y{};
};

[[nodiscard]] std::optional<SurfacePoint> map_pointer_to_surface(
    std::uint16_t normalized_x, std::uint16_t normalized_y,
    Viewport viewer, Viewport surface);

struct ClipboardUpdate {
    std::string origin;
    std::uint64_t revision{};
    std::string content_sha256;
    std::string utf8_text;
};

[[nodiscard]] std::vector<std::byte> encode_clipboard_update(const ClipboardUpdate& update);
[[nodiscard]] ClipboardUpdate decode_clipboard_update(std::span<const std::byte> bytes);

class ClipboardSynchronizer {
public:
    explicit ClipboardSynchronizer(std::string local_origin);
    [[nodiscard]] ClipboardUpdate make_update(
        std::string text, std::uint64_t revision,
        const core::AuthorizationResult& authorization);
    [[nodiscard]] bool apply(
        const ClipboardUpdate& update,
        const core::AuthorizationResult& authorization);
    [[nodiscard]] const std::optional<std::string>& latest_text() const noexcept {
        return latest_text_;
    }

private:
    std::string local_origin_;
    std::map<std::string, std::uint64_t> revisions_;
    std::optional<std::string> latest_hash_;
    std::optional<std::string> latest_text_;
};

struct VideoSettings {
    std::uint32_t width{1920};
    std::uint32_t height{1080};
    std::uint32_t frames_per_second{60};
    std::uint32_t bitrate_kbps{12000};
    std::uint32_t keyframe_interval{60};
};

struct NetworkTelemetry {
    std::uint32_t round_trip_ms{};
    std::uint32_t loss_basis_points{};
    std::uint32_t send_queue_ms{};
};

[[nodiscard]] VideoSettings adapt_video_settings(
    VideoSettings current, NetworkTelemetry telemetry);

struct LatencySample {
    std::uint64_t captured_at_us{};
    std::uint64_t encoded_at_us{};
    std::uint64_t received_at_us{};
    std::uint64_t decoded_at_us{};
    std::uint64_t displayed_at_us{};
};

class LatencyTelemetry {
public:
    void record(const LatencySample& sample);
    [[nodiscard]] std::uint64_t percentile_end_to_end(double percentile) const;
    [[nodiscard]] std::size_t size() const noexcept { return end_to_end_us_.size(); }

private:
    std::vector<std::uint64_t> end_to_end_us_;
};

class DesktopTransportSession {
public:
    DesktopTransportSession(
        transport::Transport& transport,
        core::AuthorizationResult authorization);
    void send_frame(const VideoFrame& frame);
    void request_keyframe(const KeyframeRequest& request);
    void send_input(const InputEvent& event);
    void send_clipboard(const ClipboardUpdate& update);

private:
    transport::Transport& transport_;
    core::AuthorizationResult authorization_;
    std::unique_ptr<transport::ReliableStream> control_stream_;
    std::unique_ptr<transport::ReliableStream> input_stream_;
    std::unique_ptr<transport::ReliableStream> clipboard_stream_;
};

}  // namespace rwn::desktop

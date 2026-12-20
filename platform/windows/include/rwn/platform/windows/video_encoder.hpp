#pragma once

#include "rwn/desktop/desktop.hpp"

#include <cstddef>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace rwn::platform::windows {

// Which Media Foundation encoders may be tried. A hardware MFT is tried
// first (the order MFTEnumEx sorts them in); the Microsoft software encoder
// (CLSID_CMSH264EncoderMFT) is the fallback.
struct WindowsH264EncoderOptions {
    bool allow_hardware{true};
    bool allow_software{true};
    // hevc: H.265 Main, hardware MFTs only (allow_software is ignored); the
    // output is Annex B with VPS, SPS and PPS before every IDR.
    desktop::VideoCodec codec{desktop::VideoCodec::h264};
};

enum class WindowsH264EncoderKind { hardware, software };

// H.264 for RWV2 h264_access_unit messages: Annex B byte stream, every IDR
// carries SPS and PPS, no B-frames, low-latency mode, CBR at the requested
// bitrate, an IDR at least every keyframe_interval frames and whenever
// encode() is asked for one. BGRA is converted to NV12 (BT.709, limited
// range: the colour contract the Viewer assumes for RWV2 video) on the CPU,
// because the capture backend already delivers CPU BGRA.
//
// Not thread-safe; one encoding thread. The constructor throws
// std::runtime_error when no allowed encoder can be configured, and
// std::invalid_argument for settings it cannot encode (odd or oversized
// dimensions, a frame rate or bitrate outside bounds).
class WindowsMediaFoundationH264Encoder final : public desktop::VideoEncoder {
public:
    explicit WindowsMediaFoundationH264Encoder(
        const desktop::VideoSettings& settings,
        WindowsH264EncoderOptions options = {});
    ~WindowsMediaFoundationH264Encoder() override;
    WindowsMediaFoundationH264Encoder(const WindowsMediaFoundationH264Encoder&) = delete;
    WindowsMediaFoundationH264Encoder& operator=(const WindowsMediaFoundationH264Encoder&) = delete;

    // One frame in, at most one access unit out: the oldest picture the
    // encoder has finished, never the outputs of several frames joined.
    // `encoded` is empty when the encoder still holds every frame (they come
    // out with later calls). An asynchronous (hardware) encoder whose latency
    // is more than one frame has its finished outputs taken while it waits
    // for room for input. The
    // frame must match settings.width x settings.height. A bitrate change in
    // `settings` is applied to the running encoder; a size change restarts it.
    [[nodiscard]] desktop::VideoFrame encode(
        const desktop::RawFrame& frame, const desktop::VideoSettings& settings,
        bool force_keyframe) override;

    [[nodiscard]] WindowsH264EncoderKind kind() const noexcept;
    // The MFT's friendly name, for logs.
    [[nodiscard]] std::string name() const;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

// Whether these settings can be encoded at all (even dimensions within the
// RWV2 video bounds, frame rate and bitrate within range).
[[nodiscard]] bool windows_h264_settings_supported(
    const desktop::VideoSettings& settings) noexcept;

// Packed NV12 (stride = width), BT.709 limited range, chroma from each 2x2
// block's average. `frame` is BGRA with any row stride; width and height
// must be even.
[[nodiscard]] std::vector<std::byte> convert_bgra_to_nv12_bt709(
    const desktop::RawFrame& frame);

// Annex B helpers. Whether the byte stream holds a NAL unit of this type
// (5 = IDR slice, 7 = SPS, 8 = PPS).
[[nodiscard]] bool h264_annex_b_has_nal(
    std::span<const std::byte> stream, unsigned nal_type) noexcept;
// The same for H.265 (two-byte NAL header; 32 = VPS, 33 = SPS, 34 = PPS,
// 19 and 20 = IDR slices).
[[nodiscard]] bool hevc_annex_b_has_nal(
    std::span<const std::byte> stream, unsigned nal_type) noexcept;

// Whether Media Foundation lists a hardware encoder for `codec` (NV12 in).
// Nothing is activated, so this is cheap enough to ask per connection.
[[nodiscard]] bool windows_hardware_video_encoder_available(desktop::VideoCodec codec) noexcept;

}  // namespace rwn::platform::windows

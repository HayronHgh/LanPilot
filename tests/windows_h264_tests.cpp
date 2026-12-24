// Windows H.264: the Media Foundation encoder against the Viewer's Media
// Foundation decoder on this machine. Needs no particular GPU: the software
// encoder must always work, and the hardware part is skipped cleanly where
// no hardware encoder exists or it cannot be configured.
//
// winsock2.h comes first: the Media Foundation headers bring windows.h, and
// with it the old winsock.h, which clashes with winsock2.h when that follows.
#include <winsock2.h>

#include "rwn/desktop/desktop.hpp"
#include "rwn/platform/windows/desktop_runtime.hpp"
#include "rwn/platform/windows/video_encoder.hpp"
#include "test_support.hpp"
#include "windows_session_io_tests.hpp"
#include "windows_first_picture_tests.hpp"
#include "windows_hybrid_stream_tests.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <map>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace {

namespace win = rwn::platform::windows;
using rwn::desktop::RawFrame;
using rwn::desktop::VideoFrame;
using rwn::desktop::VideoSettings;

// A desktop-like picture: a gradient, a few hard-edged "windows" and a block
// of text-like strokes that moves with `step`.
RawFrame synthetic_frame(const std::uint32_t width, const std::uint32_t height, const std::uint32_t step,
                         const std::uint32_t stride_padding = 0) {
    RawFrame frame{
        .frame_id = step + 1U,
        .captured_at_us = 1000U + step * 33'333U,
        .width = width,
        .height = height,
        .row_stride = width * 4U + stride_padding,
        .bgra = {},
    };
    frame.bgra.assign(static_cast<std::size_t>(frame.row_stride) * height, std::byte{0});
    for (std::uint32_t y = 0; y < height; ++y) {
        for (std::uint32_t x = 0; x < width; ++x) {
            auto* pixel = frame.bgra.data() + static_cast<std::size_t>(y) * frame.row_stride + x * 4U;
            unsigned b = (x * 255U) / width, g = (y * 255U) / height, r = 128;
            if (x > width / 8 && x < width / 2 && y > height / 6 && y < height / 2) {
                r = 240; g = 240; b = 240;  // a light window
                const auto tx = x + step * 4U;
                if (((tx / 3U) % 5U) < 2U && ((y / 4U) % 3U) == 0U) r = g = b = 20;  // "text"
            }
            if (x > width / 2 + step * 2U && x < width / 2 + 60U + step * 2U && y > height / 2 && y < height / 2 + 40U) {
                r = 200; g = 30; b = 30;  // a moving red block
            }
            pixel[0] = static_cast<std::byte>(b);
            pixel[1] = static_cast<std::byte>(g);
            pixel[2] = static_cast<std::byte>(r);
            pixel[3] = std::byte{255};
        }
    }
    return frame;
}

double psnr(const std::byte* expected, const std::byte* actual, const std::size_t count) {
    double squared{};
    for (std::size_t i = 0; i < count; ++i) {
        const auto d = static_cast<double>(std::to_integer<int>(expected[i])) - std::to_integer<int>(actual[i]);
        squared += d * d;
    }
    if (squared == 0.0) return 99.0;
    const auto mse = squared / static_cast<double>(count);
    return 10.0 * std::log10(255.0 * 255.0 / mse);
}

// Encodes `count` frames, decodes them with the Viewer's decoder and checks
// every decoded picture against the encoder's own NV12 input.
struct RoundTripResult {
    std::size_t bytes{};
    double mean_y_psnr{};
};

bool idr_with_parameter_sets(const VideoFrame& frame);

RoundTripResult round_trip(win::WindowsMediaFoundationH264Encoder& encoder, const VideoSettings& settings,
                           const std::uint32_t count, const std::uint32_t stride_padding,
                           const rwn::desktop::VideoCodec codec = rwn::desktop::VideoCodec::h264) {
    win::WindowsMediaFoundationH264Decoder decoder(nullptr, codec);
    RoundTripResult result;
    double y_sum{};
    std::map<std::uint64_t, std::vector<std::byte>> expected;
    std::size_t decoded{};
    bool saw_key{};
    const auto check = [&](const win::WindowsNv12Frame& picture) {
        rwn::test::require(picture.width == settings.width && picture.height == settings.height,
                           "decoded dimensions match");
        rwn::test::require(!picture.gpu_backed() && picture.row_stride == picture.width, "CPU NV12 output");
        const auto found = expected.find(picture.frame_id);
        rwn::test::require(found != expected.end(), "decoded frame has an input");
        const auto luma = static_cast<std::size_t>(picture.width) * picture.height;
        const auto y = psnr(found->second.data(), picture.nv12.data(), luma);
        const auto uv = psnr(found->second.data() + luma, picture.nv12.data() + luma, luma / 2U);
        std::cout << "  frame " << picture.frame_id << " Y PSNR " << y << " dB, UV PSNR " << uv << " dB\n";
        rwn::test::require(y > 32.0 && uv > 32.0, "decoded picture is close to the source");
        y_sum += y;
        ++decoded;
    };
    for (std::uint32_t step = 0; step < count; ++step) {
        const auto source = synthetic_frame(settings.width, settings.height, step, stride_padding);
        expected[source.frame_id] = win::convert_bgra_to_nv12_bt709(source);
        const auto frame = encoder.encode(source, settings, step == 0);
        if (frame.encoded.empty()) continue;
        rwn::test::require(frame.width == settings.width && frame.height == settings.height, "access unit size");
        rwn::test::require(frame.codec == codec, "access unit codec");
        result.bytes += frame.encoded.size();
        if (!saw_key) {
            rwn::test::require(frame.keyframe, "the stream starts with an IDR");
            rwn::test::require(idr_with_parameter_sets(frame), "the IDR carries its parameter sets and an IDR slice");
            saw_key = true;
        }
        if (auto picture = decoder.submit_nv12(frame)) check(*picture);
    }
    while (auto picture = decoder.poll_nv12()) check(*picture);
    rwn::test::require(saw_key, "the encoder produced output");
    rwn::test::require(decoded + 2U >= count, "nearly every frame decodes without delay");
    result.mean_y_psnr = decoded == 0 ? 0.0 : y_sum / static_cast<double>(decoded);
    return result;
}

void software_encoder_round_trips() {
    const VideoSettings settings{.width = 640, .height = 360, .frames_per_second = 30,
                                 .bitrate_kbps = 4000, .keyframe_interval = 600};
    win::WindowsMediaFoundationH264Encoder encoder(settings, {.allow_hardware = false, .allow_software = true});
    rwn::test::require(encoder.kind() == win::WindowsH264EncoderKind::software, "software encoder chosen");
    std::cout << "  encoder: " << encoder.name() << '\n';
    round_trip(encoder, settings, 8, 0);
}

// A 1440p desktop is streamed at its own size, above the preview bound.
void large_desktop_round_trips() {
    const VideoSettings settings{.width = 2560, .height = 1440, .frames_per_second = 30,
                                 .bitrate_kbps = 14000, .keyframe_interval = 600};
    win::WindowsMediaFoundationH264Encoder encoder(settings, {.allow_hardware = false, .allow_software = true});
    round_trip(encoder, settings, 4, 0);
}

void padded_capture_rows_round_trip() {
    // The capture backend may hand over rows wider than width * 4.
    const VideoSettings settings{.width = 320, .height = 240, .frames_per_second = 30,
                                 .bitrate_kbps = 2000, .keyframe_interval = 600};
    win::WindowsMediaFoundationH264Encoder encoder(settings, {.allow_hardware = false, .allow_software = true});
    round_trip(encoder, settings, 4, 64);
}

void keyframe_on_demand_and_bitrate_change() {
    VideoSettings settings{.width = 320, .height = 240, .frames_per_second = 30,
                           .bitrate_kbps = 2000, .keyframe_interval = 600};
    win::WindowsMediaFoundationH264Encoder encoder(settings, {.allow_hardware = false, .allow_software = true});
    std::size_t keys{};
    for (std::uint32_t step = 0; step < 12; ++step) {
        if (step == 6) settings.bitrate_kbps = 600;  // applied while running
        const auto frame = encoder.encode(synthetic_frame(320, 240, step), settings, step == 0 || step == 9);
        if (frame.keyframe) {
            ++keys;
            rwn::test::require(win::h264_annex_b_has_nal(frame.encoded, 7), "every IDR carries SPS");
        }
        if (step == 9) rwn::test::require(frame.keyframe, "a forced keyframe comes out at once");
        if (step > 0 && step != 9) rwn::test::require(!frame.keyframe, "no unrequested IDR");
    }
    rwn::test::require(keys == 2U, "two requested keyframes");
}

void invalid_settings_are_refused() {
    rwn::test::require(!win::windows_h264_settings_supported({.width = 641, .height = 360}), "odd width");
    rwn::test::require(!win::windows_h264_settings_supported({.width = 4096, .height = 2160}),
                       "above the RWV2 video bound");
    rwn::test::require(win::windows_h264_settings_supported({.width = 1920, .height = 1080}), "1080p");
    rwn::test::require(win::windows_h264_settings_supported({.width = 2560, .height = 1440}), "1440p");
    rwn::test::require(win::windows_h264_settings_supported({.width = 3840, .height = 2160}), "UHD");
    rwn::test::require_throws<std::invalid_argument>(
        [] { win::WindowsMediaFoundationH264Encoder encoder({.width = 641, .height = 360}); }, "odd encoder");
    rwn::test::require_throws<std::runtime_error>(
        [] {
            win::WindowsMediaFoundationH264Encoder encoder({.width = 640, .height = 360},
                                                          {.allow_hardware = false, .allow_software = false});
        },
        "no encoder allowed");
    rwn::test::require_throws<std::runtime_error>(
        [] {
            win::WindowsMediaFoundationH264Encoder encoder(
                {.width = 640, .height = 360},
                {.allow_hardware = false, .allow_software = true, .codec = rwn::desktop::VideoCodec::hevc});
        },
        "H.265 never falls back to a software encoder");
}

void nv12_conversion_matches_bt709_limited_range() {
    RawFrame frame{.frame_id = 1, .captured_at_us = 1, .width = 2, .height = 2, .row_stride = 8, .bgra = {}};
    // White, black, pure red, pure blue.
    frame.bgra = {std::byte{255}, std::byte{255}, std::byte{255}, std::byte{255},
                  std::byte{0},   std::byte{0},   std::byte{0},   std::byte{255},
                  std::byte{0},   std::byte{0},   std::byte{255}, std::byte{255},
                  std::byte{255}, std::byte{0},   std::byte{0},   std::byte{255}};
    const auto nv12 = win::convert_bgra_to_nv12_bt709(frame);
    rwn::test::require(nv12.size() == 6U, "NV12 size");
    rwn::test::require(std::to_integer<int>(nv12[0]) == 235 && std::to_integer<int>(nv12[1]) == 16,
                       "white and black luma");
    rwn::test::require(std::abs(std::to_integer<int>(nv12[2]) - 63) <= 1, "BT.709 red luma");
    rwn::test::require(std::abs(std::to_integer<int>(nv12[3]) - 32) <= 1, "BT.709 blue luma");
    // Neutral greys carry no chroma: Cb and Cr are exactly 128.
    for (const int level : {0, 37, 128, 200, 255}) {
        RawFrame grey{.frame_id = 1, .captured_at_us = 1, .width = 2, .height = 2, .row_stride = 8,
                      .bgra = std::vector<std::byte>(16, static_cast<std::byte>(level))};
        const auto planes = win::convert_bgra_to_nv12_bt709(grey);
        rwn::test::require(std::to_integer<int>(planes[4]) == 128 && std::to_integer<int>(planes[5]) == 128,
                           "grey has neutral chroma");
    }
    rwn::test::require_throws<std::invalid_argument>(
        [] {
            RawFrame odd{.frame_id = 1, .captured_at_us = 1, .width = 3, .height = 2, .row_stride = 12,
                         .bgra = std::vector<std::byte>(24)};
            static_cast<void>(win::convert_bgra_to_nv12_bt709(odd));
        },
        "odd width");
}

int hardware_encoder_round_trips() {
    if (!win::probe_h264_capabilities().hardware_encoder) {
        std::cout << "[SKIP] hardware H.264 encoder: none on this machine\n";
        return 0;
    }
    const VideoSettings settings{.width = 640, .height = 360, .frames_per_second = 30,
                                 .bitrate_kbps = 4000, .keyframe_interval = 600};
    std::optional<win::WindowsMediaFoundationH264Encoder> encoder;
    try {
        encoder.emplace(settings, win::WindowsH264EncoderOptions{.allow_hardware = true, .allow_software = false});
    } catch (const std::runtime_error& error) {
        std::cout << "[SKIP] hardware H.264 encoder: cannot be configured here: " << error.what() << '\n';
        return 0;
    }
    std::cout << "  encoder: " << encoder->name() << '\n';
    round_trip(*encoder, settings, 8, 0);
    return 1;
}

// Whether this machine has the Media Foundation H.264 software encoder and
// decoder at all. Windows Server images without the Media Foundation feature
// (some CI runners) have neither; the encoder tests are then skipped.
bool hevc_idr_with_parameter_sets(const VideoFrame& frame) {
    return frame.keyframe && frame.codec == rwn::desktop::VideoCodec::hevc &&
           win::hevc_annex_b_has_nal(frame.encoded, 32) && win::hevc_annex_b_has_nal(frame.encoded, 33) &&
           win::hevc_annex_b_has_nal(frame.encoded, 34) &&
           (win::hevc_annex_b_has_nal(frame.encoded, 19) || win::hevc_annex_b_has_nal(frame.encoded, 20));
}

bool idr_with_parameter_sets(const VideoFrame& frame) {
    if (frame.codec == rwn::desktop::VideoCodec::hevc) return hevc_idr_with_parameter_sets(frame);
    return frame.keyframe && win::h264_annex_b_has_nal(frame.encoded, 7) &&
           win::h264_annex_b_has_nal(frame.encoded, 8) && win::h264_annex_b_has_nal(frame.encoded, 5);
}

bool hevc_round_trip_possible() {
    if (!win::windows_hardware_video_encoder_available(rwn::desktop::VideoCodec::hevc)) {
        std::cout << "  [SKIP] no hardware H.265 encoder on this machine\n";
        return false;
    }
    if (!win::windows_video_decoder_available(rwn::desktop::VideoCodec::hevc)) {
        std::cout << "  [SKIP] no H.265 decoder (HEVC Video Extensions) on this machine\n";
        return false;
    }
    return true;
}

// The Viewer's H.265 decoder takes what the host's H.265 encoder makes.
void hevc_round_trips_through_the_viewer_decoder() {
    if (!hevc_round_trip_possible()) return;
    const VideoSettings settings{.width = 1280, .height = 720, .frames_per_second = 30,
                                 .bitrate_kbps = 4000, .keyframe_interval = 600};
    win::WindowsMediaFoundationH264Encoder encoder(
        settings, {.allow_hardware = true, .allow_software = false, .codec = rwn::desktop::VideoCodec::hevc});
    static_cast<void>(round_trip(encoder, settings, 12, 0, rwn::desktop::VideoCodec::hevc));
    // A decoder refuses the other codec's access units.
    win::WindowsMediaFoundationH264Decoder hevc_decoder(nullptr, rwn::desktop::VideoCodec::hevc);
    const VideoFrame h264_unit{.frame_id = 1, .captured_at_us = 1, .width = 64, .height = 64,
                               .codec = rwn::desktop::VideoCodec::h264, .keyframe = true,
                               .encoded = std::vector<std::byte>(8, std::byte{1})};
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(hevc_decoder.submit_nv12(h264_unit)); }, "an H.264 unit at the H.265 decoder");
}

// Without a GPU the H.265 decoder works on threads of its own: on a busy
// computer pictures come out late, after a flush too, and captures sent twice
// (the host sharpens a picture that no longer changes) were taken for one
// another. That was an error, and it ended the session.
void a_flushed_decoder_returns_only_what_follows() {
    if (!hevc_round_trip_possible()) return;
    const VideoSettings settings{.width = 1920, .height = 1080, .frames_per_second = 60,
                                 .bitrate_kbps = 8000, .keyframe_interval = 600};
    std::vector<VideoFrame> units;
    {
        win::WindowsMediaFoundationH264Encoder encoder(
            settings, {.allow_hardware = true, .allow_software = false, .codec = rwn::desktop::VideoCodec::hevc});
        // Noise: pictures that take long to decode.
        auto frame = synthetic_frame(settings.width, settings.height, 0);
        std::mt19937 noise(1);
        for (auto& byte : frame.bgra) byte = static_cast<std::byte>(noise() >> 26U);
        for (std::uint32_t step = 0; units.size() < 8U && step < 40U; ++step) {
            frame.frame_id = step + 1U;
            frame.captured_at_us = 1'000U + step * 16'000U;
            std::fill_n(frame.bgra.begin() + static_cast<std::ptrdiff_t>(step * 40U * frame.row_stride), 8U * frame.row_stride,
                        static_cast<std::byte>(step));
            auto unit = encoder.encode(frame, settings, step == 0);
            if (!unit.encoded.empty()) units.push_back(std::move(unit));
        }
    }
    rwn::test::require(units.size() == 8U && units.front().keyframe, "a stream that starts with an IDR");
    const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(2'500);
    std::mutex mutex;
    std::string failure;
    std::atomic<std::uint64_t> pictures{};
    const auto decode = [&] {
        try {
            win::WindowsMediaFoundationH264Decoder decoder(nullptr, rwn::desktop::VideoCodec::hevc);
            std::uint64_t captured_at_us = 1'000'000;
            bool last{};
            for (std::uint64_t run = 1; !last; ++run) {
                last = std::chrono::steady_clock::now() >= end;
                for (std::size_t i = 0; i < (last ? units.size() : 1U + run % units.size()); ++i) {
                    auto unit = units[i];
                    // The host repeats a capture that no longer changes.
                    if (i == 0 || run % 2U == 0) captured_at_us += 16'000U;
                    unit.captured_at_us = captured_at_us;
                    unit.representation_epoch = run;
                    const auto picture = decoder.submit_nv12(unit);
                    if (!picture) continue;
                    ++pictures;
                    rwn::test::require(picture->representation_epoch == run, "a picture of this stream");
                    rwn::test::require(picture->captured_at_us <= captured_at_us, "a picture that was submitted");
                }
                if (!last) decoder.flush_representation();
            }
            // The last run's pictures come out, late or not (without a GPU the
            // decoder keeps the last one until it gets another input).
            const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(10);
            while (decoder.queue_depths().compressed_lineage > 1U && std::chrono::steady_clock::now() < limit) {
                if (decoder.poll_nv12()) ++pictures;
                else std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            rwn::test::require(decoder.queue_depths().compressed_lineage <= 1U, "every picture comes out in the end");
        } catch (const std::exception& error) {
            std::lock_guard lock(mutex);
            failure = error.what();
        }
    };
    {
        std::vector<std::jthread> threads;
        // Busy: every core has something else to do as well.
        for (unsigned i = 0; i < std::thread::hardware_concurrency(); ++i)
            threads.emplace_back([&] {
                volatile std::uint64_t work{};
                while (std::chrono::steady_clock::now() < end)
                    for (int k = 0; k < 10'000; ++k) work = work + 1U;
            });
        for (int i = 0; i < 4; ++i) threads.emplace_back(decode);
    }
    std::cout << "  pictures " << pictures << '\n';
    rwn::test::require(failure.empty(), failure);
    rwn::test::require(pictures >= 4U * (units.size() - 1U), "it decodes");
}

// Same frames, same bitrate, hardware H.264 against hardware H.265: printed
// for the release note, not asserted (the ratio depends on the GPU).
void h264_and_h265_sizes_compared() {
    if (!hevc_round_trip_possible()) return;
    const VideoSettings settings{.width = 1280, .height = 720, .frames_per_second = 30,
                                 .bitrate_kbps = 2000, .keyframe_interval = 600};
    win::WindowsMediaFoundationH264Encoder h264(settings, {.allow_hardware = true, .allow_software = true});
    win::WindowsMediaFoundationH264Encoder h265(
        settings, {.allow_hardware = true, .allow_software = false, .codec = rwn::desktop::VideoCodec::hevc});
    const auto a = round_trip(h264, settings, 30, 0, rwn::desktop::VideoCodec::h264);
    const auto b = round_trip(h265, settings, 30, 0, rwn::desktop::VideoCodec::hevc);
    std::cout << "  30 frames at 2000 kbps: H.264 (" << h264.name() << ") " << a.bytes << " B, Y PSNR "
              << a.mean_y_psnr << " dB; H.265 (" << h265.name() << ") " << b.bytes << " B, Y PSNR "
              << b.mean_y_psnr << " dB\n";
}

// H.265 is hardware-only: every IDR (first and forced) carries VPS, SPS and
// PPS, so a Viewer can start decoding at any IDR.
void hardware_hevc_encoder_emits_parameter_sets() {
    if (!win::windows_hardware_video_encoder_available(rwn::desktop::VideoCodec::hevc)) {
        std::cout << "  [SKIP] no hardware H.265 encoder on this machine\n";
        return;
    }
    const VideoSettings settings{.width = 1280, .height = 720, .frames_per_second = 30,
                                 .bitrate_kbps = 4000, .keyframe_interval = 600};
    win::WindowsMediaFoundationH264Encoder encoder(
        settings, {.allow_hardware = true, .allow_software = true, .codec = rwn::desktop::VideoCodec::hevc});
    rwn::test::require(encoder.kind() == win::WindowsH264EncoderKind::hardware, "H.265 is hardware");
    std::cout << "  encoder: " << encoder.name() << '\n';
    std::size_t idrs{};
    bool first{true};
    for (std::uint32_t step = 0; step < 12; ++step) {
        const auto frame = encoder.encode(synthetic_frame(1280, 720, step), settings, step == 0 || step == 5);
        if (frame.encoded.empty()) continue;
        rwn::test::require(frame.codec == rwn::desktop::VideoCodec::hevc, "H.265 access unit");
        if (first) rwn::test::require(hevc_idr_with_parameter_sets(frame), "the stream starts with a full IDR");
        first = false;
        if (frame.keyframe) {
            rwn::test::require(hevc_idr_with_parameter_sets(frame), "every IDR carries VPS, SPS and PPS");
            ++idrs;
        }
    }
    rwn::test::require(!first, "the H.265 encoder produced output");
    rwn::test::require(idrs >= 2U, "the forced keyframe is an IDR too");
}

void hevc_nal_types_are_read_from_the_two_byte_header() {
    // 00 00 01 | 0x40 0x01 = VPS (32); 00 00 00 01 | 0x26 0x01 = IDR_W_RADL (19).
    const std::vector<std::byte> stream{std::byte{0}, std::byte{0}, std::byte{1}, std::byte{0x40}, std::byte{1},
                                        std::byte{0}, std::byte{0}, std::byte{0}, std::byte{1}, std::byte{0x26},
                                        std::byte{1}, std::byte{0xAF}};
    rwn::test::require(win::hevc_annex_b_has_nal(stream, 32), "VPS");
    rwn::test::require(win::hevc_annex_b_has_nal(stream, 19), "IDR_W_RADL");
    rwn::test::require(!win::hevc_annex_b_has_nal(stream, 33), "no SPS");
    rwn::test::require(!win::h264_annex_b_has_nal(stream, 7), "not read as H.264 SPS");
}

std::optional<std::string> media_foundation_h264_missing() {
    try {
        win::WindowsMediaFoundationH264Encoder encoder({.width = 64, .height = 64, .frames_per_second = 30,
                                                        .bitrate_kbps = 500, .keyframe_interval = 600},
                                                       {.allow_hardware = false, .allow_software = true});
        win::WindowsMediaFoundationH264Decoder decoder;
    } catch (const std::exception& error) {
        return std::string(error.what());
    }
    return std::nullopt;
}

}  // namespace

int main() {
    // As the host and the Viewer do.
    rwn::platform::windows::put_session_first();
    rwn::test::Runner runner;
    runner.run("NV12 conversion is BT.709 limited range", nv12_conversion_matches_bt709_limited_range);
    runner.run("invalid H.264 settings are refused", invalid_settings_are_refused);
    runner.run("H.265 NAL types come from the two-byte header", hevc_nal_types_are_read_from_the_two_byte_header);
    runner.run("hardware H.265 encoder emits parameter sets with every IDR", hardware_hevc_encoder_emits_parameter_sets);
    // CTest's SKIP_RETURN_CODE: the run shows as skipped, not passed, when
    // the encoder tests could not run (and everything else passed).
    constexpr int skipped_exit_code = 77;
    const auto missing = media_foundation_h264_missing();
    if (missing) {
        std::cout << "[SKIP] Media Foundation H.264 encoder tests: no H.264 encoder or decoder MFT on this machine: "
                  << *missing << "\n";
    } else {
        runner.run("software H.264 encoder round-trips through the Viewer decoder", software_encoder_round_trips);
        runner.run("a 1440p desktop round-trips", large_desktop_round_trips);
        runner.run("padded capture rows round-trip", padded_capture_rows_round_trip);
        runner.run("keyframes on demand and a live bitrate change", keyframe_on_demand_and_bitrate_change);
        runner.run("hardware H.264 encoder round-trips when present", [] { static_cast<void>(hardware_encoder_round_trips()); });
        runner.run("H.265 round-trips through the Viewer decoder", hevc_round_trips_through_the_viewer_decoder);
        runner.run("a flushed H.265 decoder returns only what follows", a_flushed_decoder_returns_only_what_follows);
        runner.run("H.264 and H.265 at the same bitrate", h264_and_h265_sizes_compared);
        namespace stream = windows_hybrid_stream_tests;
        runner.run("host: motion, then quiet, ends bit-exact", stream::motion_then_quiet_ends_bit_exact);
        runner.run("host: a snapshot gives way to new changes", stream::snapshot_gives_way_to_new_changes);
        runner.run("host: a recovery request resends exactly", stream::recovery_request_resends_exactly);
        runner.run("host: a new desktop size restarts video", stream::a_new_desktop_size_restarts_video);
        runner.run("host: an IDR is requested once per transition", stream::an_idr_is_requested_once_per_transition);
        runner.run("host: an encoder that fails is replaced", stream::an_encoder_that_fails_is_replaced);
        namespace first = windows_first_picture_tests;
        runner.run("first: the picture does not wait for the encoder",
                   first::the_first_picture_does_not_wait_for_the_encoder);
        runner.run("first: a new size does not wait for its encoder", first::a_new_size_does_not_wait_for_its_encoder);
        runner.run("first: video covers a picture that takes long", first::video_covers_a_picture_that_takes_long);
        runner.run("first: an encoder that cannot be made leaves exact pixels",
                   first::an_encoder_that_cannot_be_made_leaves_exact_pixels);
        runner.run("first: the picture goes on while an encoder is replaced",
                   first::the_picture_goes_on_while_an_encoder_is_replaced);
        runner.run("first: an encoder is tried again while the driver restarts",
                   first::an_encoder_is_tried_again_while_the_driver_restarts);
        runner.run("first: a session ends while its encoder is made", first::a_session_ends_while_its_encoder_is_made);
        runner.run("first: an old Viewer still begins with video", first::an_old_viewer_still_begins_with_video);
        runner.run("host: typical activity bandwidth at 1080p", stream::typical_activity_bandwidth);
        runner.run("host: H.265 video goes out as H.265 units", stream::hevc_access_units_use_the_h265_type);
        runner.run("host: a new desktop size restarts H.265", stream::a_new_desktop_size_restarts_hevc);
        runner.run("host: progressive video becomes exact on a slow link", stream::progressive_video_on_a_slow_link);
    }
    namespace session_io = windows_session_io_tests;
    runner.run("host: a message deadline scales with its size", session_io::message_deadline_scales_with_size);
    runner.run("a lost peer is noticed", session_io::a_lost_peer_is_noticed);
    runner.run("a detached thread always runs", session_io::a_detached_thread_always_runs);
    runner.run("a session goes ahead of ordinary programs", session_io::a_session_goes_ahead_of_ordinary_programs);
    runner.run("input waits for the monitor in the picture", session_io::input_waits_for_the_monitor_in_the_picture);
    runner.run("a lost duplication is tried again", session_io::a_lost_duplication_is_tried_again);
    runner.run("host: a slow-drip Viewer cannot hold a message", session_io::slow_drip_viewer_cannot_hold_a_message);
    runner.run("host: Disconnect interrupts a blocked write", session_io::disconnect_interrupts_a_blocked_write);
    runner.run("host: an acknowledged end is not cancelled", session_io::acknowledged_end_is_not_cancelled);
    namespace exact = windows_hybrid_stream_tests;
    runner.run("host: the Windows policy is the shared policy", exact::windows_policy_is_the_shared_policy);
    runner.run("host: no encoder falls back to exact pixels", exact::no_encoder_falls_back_to_exact_pixels);
    runner.run("host: a Viewer without H.264 gets exact pixels", exact::viewer_without_h264_gets_exact_pixels);
    runner.run("host: interval metrics stay bounded", exact::interval_metrics_stay_bounded);
    runner.run("host: the bitrate follows the link", exact::rate_controller_follows_the_link);
    runner.run("host: H.265 is offered only with a hardware encoder", exact::host_without_hevc_offers_h264);
    runner.run("host: a failing H.265 encoder falls back to exact pixels", exact::a_failing_hevc_encoder_falls_back_to_exact_pixels);
    runner.run("host: progressive exact pixels become exact on a slow link", exact::progressive_exact_only_on_a_slow_link);
    runner.run("host: an old Viewer gets no progressive messages", exact::an_old_viewer_gets_no_progressive_messages);
    runner.run("host: a new desktop size restarts progressive patches", exact::a_new_desktop_size_restarts_progressive);
    runner.run("host: receipts before negotiation end the session", exact::receipts_before_negotiation_end_the_session);
    runner.run("pacing: a key captures without waiting for the beat", exact::a_key_captures_without_waiting_for_the_beat);
    runner.run("pacing: pointer moves keep the beat", exact::pointer_moves_keep_the_beat);
    runner.run("pacing: rapid runs at sixty with room", exact::rapid_runs_at_sixty_with_room);
    runner.run("pacing: rapid stays at thirty without room", exact::rapid_stays_at_thirty_without_room);
    runner.run("pacing: playback runs at sixty with room", exact::playback_runs_at_sixty_with_room);
    runner.run("pacing: encoder opens at the maximum with scaled bitrate", exact::encoder_opens_at_the_maximum_with_scaled_bitrate);
    runner.run("pacing: a new size keeps the scaled bitrate", exact::a_new_size_keeps_the_scaled_bitrate);
    runner.run("pacing: exact only ignores pacing", exact::exact_only_ignores_pacing);
    runner.run("pacing: back pressure returns to thirty", exact::back_pressure_returns_to_thirty);
    runner.run("pacing: a key keeps the beat without room", exact::a_key_keeps_the_beat_without_room);
    runner.run("pacing: a drag with room runs at sixty", exact::a_drag_with_room_runs_at_sixty);
    runner.run("objects: the model Viewer copies overlapping rows", exact::model_viewer_copies_overlapping_rows);
    runner.run("objects: the model Viewer needs objects", exact::model_viewer_rejects_objects_messages_without_objects);
    runner.run("objects: a scroll sends copies", exact::objects_scroll_sends_copies);
    runner.run("objects: rapid mode skips detection", exact::rapid_mode_skips_detection);
    runner.run("coded: a page switch is sent in batches", exact::a_page_switch_is_sent_in_batches);
    runner.run("whole: a page switch is marked whole", exact::a_page_switch_is_marked_whole);
    runner.run("coded: an answer during the first snapshot keeps the session",
               exact::an_answer_during_the_first_snapshot_keeps_the_session);
    runner.run("coded: the model Viewer needs coded", exact::model_viewer_rejects_batches_without_coded);
    runner.run("objects: the drag hint reaches the controller", exact::pointer_drag_hint_reaches_the_controller);
    if (runner.exit_code() != 0) return runner.exit_code();
    return missing ? skipped_exit_code : 0;
}

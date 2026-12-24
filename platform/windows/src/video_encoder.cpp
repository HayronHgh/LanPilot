#include "rwn/platform/windows/video_encoder.hpp"

#include "rwn/platform/windows/desktop_runtime.hpp"

#include <Windows.h>
#include <codecapi.h>
#include <mfapi.h>
#include <mferror.h>
#include <mfidl.h>
#include <mftransform.h>
#include <wmcodecdsp.h>
#include <wrl/client.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <deque>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace rwn::platform::windows {
namespace {

using Microsoft::WRL::ComPtr;

void require_hresult(const HRESULT result, const char* operation) {
    if (FAILED(result)) {
        throw std::runtime_error(
            std::string(operation) + " failed with HRESULT " +
            std::to_string(static_cast<unsigned long>(result)));
    }
}

// Best effort: encoders differ in which codec properties they implement.
bool set_codec_value(ICodecAPI* api, const GUID& property, const std::uint32_t value) {
    if (api == nullptr) return false;
    VARIANT variant{};
    variant.vt = VT_UI4;
    variant.ulVal = value;
    return SUCCEEDED(api->SetValue(&property, &variant));
}

bool set_codec_bool(ICodecAPI* api, const GUID& property, const bool value) {
    if (api == nullptr) return false;
    VARIANT variant{};
    variant.vt = VT_BOOL;
    variant.boolVal = value ? VARIANT_TRUE : VARIANT_FALSE;
    if (SUCCEEDED(api->SetValue(&property, &variant))) return true;
    return set_codec_value(api, property, value ? 1U : 0U);
}

std::string narrow(const std::wstring_view text) {
    std::string result;
    result.reserve(text.size());
    for (const auto character : text)
        result.push_back(character >= 0x20 && character < 0x7f ? static_cast<char>(character) : '?');
    return result;
}

void validate_settings(const desktop::VideoSettings& settings) {
    if (!windows_h264_settings_supported(settings))
        throw std::invalid_argument("H.264 encoder settings are outside bounds");
}

// Media Foundation started and COM's multithreaded apartment kept for as long
// as an encoder lives. For the process, not for a thread: an encoder may be
// made on one thread, used on another and closed on a third.
class MediaFoundationScope {
public:
    MediaFoundationScope() {
        if (!media_foundation_available())
            throw std::runtime_error("this Windows has no Media Foundation (Media Feature Pack)");
        APTTYPE type{};
        APTTYPEQUALIFIER qualifier{};
        if (SUCCEEDED(CoGetApartmentType(&type, &qualifier)) && (type == APTTYPE_STA || type == APTTYPE_MAINSTA))
            throw std::runtime_error("H.264 encoder thread uses an incompatible COM apartment");
        require_hresult(CoIncrementMTAUsage(&apartment_), "CoIncrementMTAUsage");
        const auto started = MFStartup(MF_VERSION, MFSTARTUP_LITE);
        if (FAILED(started)) {
            static_cast<void>(CoDecrementMTAUsage(apartment_));
            require_hresult(started, "MFStartup");
        }
    }
    ~MediaFoundationScope() {
        MFShutdown();
        static_cast<void>(CoDecrementMTAUsage(apartment_));
    }
    MediaFoundationScope(const MediaFoundationScope&) = delete;
    MediaFoundationScope& operator=(const MediaFoundationScope&) = delete;

private:
    CO_MTA_USAGE_COOKIE apartment_{};
};

// BT.709, limited range, 8-bit fixed point (x256): packed NV12 (stride =
// width) into `y_plane`, chroma from each 2x2 block's average. Each chroma
// row of coefficients sums to 0, so a neutral grey has Cb = Cr = 128.
void write_nv12_bt709(const desktop::RawFrame& frame, std::uint8_t* const y_plane) {
    const auto width = frame.width;
    const auto height = frame.height;
    const auto luma_size = static_cast<std::size_t>(width) * height;
    auto* uv_plane = y_plane + luma_size;
    const auto* source = reinterpret_cast<const std::uint8_t*>(frame.bgra.data());
    const auto luma = [](const int r, const int g, const int b) {
        return static_cast<std::uint8_t>(16 + ((47 * r + 157 * g + 16 * b + 128) >> 8));
    };
    for (std::uint32_t y = 0; y < height; y += 2) {
        const auto* row0 = source + static_cast<std::size_t>(y) * frame.row_stride;
        const auto* row1 = row0 + frame.row_stride;
        auto* y0 = y_plane + static_cast<std::size_t>(y) * width;
        auto* y1 = y0 + width;
        auto* uv = uv_plane + static_cast<std::size_t>(y / 2U) * width;
        for (std::uint32_t x = 0; x < width; x += 2) {
            const auto* p00 = row0 + x * 4U;
            const auto* p01 = p00 + 4;
            const auto* p10 = row1 + x * 4U;
            const auto* p11 = p10 + 4;
            y0[x] = luma(p00[2], p00[1], p00[0]);
            y0[x + 1] = luma(p01[2], p01[1], p01[0]);
            y1[x] = luma(p10[2], p10[1], p10[0]);
            y1[x + 1] = luma(p11[2], p11[1], p11[0]);
            const int b = (p00[0] + p01[0] + p10[0] + p11[0] + 2) >> 2;
            const int g = (p00[1] + p01[1] + p10[1] + p11[1] + 2) >> 2;
            const int r = (p00[2] + p01[2] + p10[2] + p11[2] + 2) >> 2;
            uv[x] = static_cast<std::uint8_t>(std::clamp(128 + ((-26 * r - 86 * g + 112 * b + 128) >> 8), 16, 240));
            uv[x + 1] = static_cast<std::uint8_t>(std::clamp(128 + ((112 * r - 102 * g - 10 * b + 128) >> 8), 16, 240));
        }
    }
}

void validate_nv12_source(const desktop::RawFrame& frame) {
    if (frame.width == 0 || frame.height == 0 || frame.width % 2 != 0 || frame.height % 2 != 0 ||
        frame.row_stride < frame.width * 4U ||
        frame.bgra.size() < static_cast<std::size_t>(frame.row_stride) * frame.height)
        throw std::invalid_argument("BGRA frame cannot be converted to NV12");
}

// Annex B checks per codec: an IDR slice, and the first parameter set an IDR
// must carry (H.264 SPS; H.265 VPS, which comes before SPS and PPS).
bool annex_b_has_idr(const std::span<const std::byte> bytes, const desktop::VideoCodec codec) noexcept {
    if (codec == desktop::VideoCodec::hevc) return hevc_annex_b_has_nal(bytes, 19) || hevc_annex_b_has_nal(bytes, 20);
    return h264_annex_b_has_nal(bytes, 5);
}

bool annex_b_has_parameter_sets(const std::span<const std::byte> bytes, const desktop::VideoCodec codec) noexcept {
    return codec == desktop::VideoCodec::hevc ? hevc_annex_b_has_nal(bytes, 32) : h264_annex_b_has_nal(bytes, 7);
}

const GUID& video_subtype(const desktop::VideoCodec codec) noexcept {
    return codec == desktop::VideoCodec::hevc ? MFVideoFormat_HEVC : MFVideoFormat_H264;
}

// One encoded picture: what a single ProcessOutput gave.
struct AccessUnit {
    std::vector<std::byte> bytes;
    bool keyframe{};
};

// One configured MFT. Throws from the constructor when the transform cannot
// take these settings; the caller then tries the next candidate.
class ConfiguredEncoder {
public:
    ConfiguredEncoder(ComPtr<IMFTransform> transform, std::string name, const WindowsH264EncoderKind kind,
                      const desktop::VideoSettings& settings, const desktop::VideoCodec codec,
                      ComPtr<IMFActivate> activation = {})
        : transform_(std::move(transform)), activation_(std::move(activation)), name_(std::move(name)), kind_(kind),
          video_codec_(codec), settings_(settings) {
        try {
            configure();
        } catch (...) {
            shutdown();
            throw;
        }
    }

    ~ConfiguredEncoder() { shutdown(); }
    ConfiguredEncoder(const ConfiguredEncoder&) = delete;
    ConfiguredEncoder& operator=(const ConfiguredEncoder&) = delete;

    [[nodiscard]] const std::string& name() const noexcept { return name_; }
    [[nodiscard]] WindowsH264EncoderKind kind() const noexcept { return kind_; }
    [[nodiscard]] const desktop::VideoSettings& settings() const noexcept { return settings_; }

    void set_bitrate(const std::uint32_t kbps) {
        if (kbps == settings_.bitrate_kbps) return;
        settings_.bitrate_kbps = kbps;
        static_cast<void>(set_codec_value(codec_.Get(), CODECAPI_AVEncCommonMeanBitRate, kbps * 1000U));
    }

    // One frame in; at most one access unit out, the oldest finished one
    // (nothing when the encoder still holds every frame). Outputs of several
    // frames are never joined into one access unit.
    std::optional<AccessUnit> encode(const desktop::RawFrame& frame, const bool force_keyframe) {
        auto sample = input_sample(frame, force_keyframe);
        if (events_) {
            // Room for input. An encoder whose latency is more than one
            // frame asks for input only once it has given output, so take
            // every finished output while waiting. The first time it may
            // still be starting (about a second to open one).
            const auto deadline = std::chrono::steady_clock::now() +
                                  std::chrono::milliseconds{std::exchange(started_, true) ? 500 : 3'000};
            while (true) {
                const bool any = pump_events();
                if (need_input_ > 0) break;
                if (!any) {
                    if (std::chrono::steady_clock::now() >= deadline)
                        throw std::runtime_error("H.264 encoder did not ask for input");
                    std::this_thread::sleep_for(std::chrono::microseconds{500});
                }
            }
            require_hresult(transform_->ProcessInput(0, sample.Get(), 0), "encode NV12 input");
            --need_input_;
            // Low latency usually gives this frame's output shortly after.
            const auto output_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{250};
            while (ready_.empty() && std::chrono::steady_clock::now() < output_deadline) {
                if (!pump_events()) std::this_thread::sleep_for(std::chrono::microseconds{500});
            }
        } else {
            auto result = transform_->ProcessInput(0, sample.Get(), 0);
            if (result == MF_E_NOTACCEPTING) {
                drain();
                result = transform_->ProcessInput(0, sample.Get(), 0);
            }
            require_hresult(result, "encode NV12 input");
            drain();
        }
        if (ready_.empty()) return std::nullopt;
        auto unit = std::move(ready_.front());
        ready_.pop_front();
        if (!unit.keyframe) unit.keyframe = annex_b_has_idr(unit.bytes, video_codec_);
        if (unit.keyframe) {
            frames_since_keyframe_ = 0;
            if (!annex_b_has_parameter_sets(unit.bytes, video_codec_)) prepend_sequence_header(unit.bytes);
        } else {
            ++frames_since_keyframe_;
        }
        return unit;
    }

private:
    void configure() {
        ComPtr<IMFAttributes> attributes;
        if (SUCCEEDED(transform_->GetAttributes(&attributes))) {
            UINT32 async{};
            if (SUCCEEDED(attributes->GetUINT32(MF_TRANSFORM_ASYNC, &async)) && async != 0) {
                require_hresult(attributes->SetUINT32(MF_TRANSFORM_ASYNC_UNLOCK, TRUE),
                                "unlock asynchronous H.264 encoder");
                require_hresult(transform_.As(&events_), "read H.264 encoder events");
            }
            static_cast<void>(attributes->SetUINT32(MF_LOW_LATENCY, TRUE));
        }
        static_cast<void>(transform_->QueryInterface(IID_ICodecAPI, reinterpret_cast<void**>(codec_.GetAddressOf())));
        // Rate control and latency first: several encoders accept them only
        // before the media types are set.
        apply_static_properties();
        set_output_type();
        set_input_type();
        // Some encoders take the bitrate only once the types are known.
        static_cast<void>(set_codec_value(codec_.Get(), CODECAPI_AVEncCommonMeanBitRate,
                                          settings_.bitrate_kbps * 1000U));
        require_hresult(transform_->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0),
                        "begin H.264 encoder streaming");
        require_hresult(transform_->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0),
                        "start H.264 encoder stream");
        streaming_ = true;
    }

    // Ends streaming, shuts an asynchronous MFT down, and releases what its
    // activation object created (for hardware encoders), success or not.
    void shutdown() noexcept {
        if (std::exchange(streaming_, false)) {
            static_cast<void>(transform_->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0));
            static_cast<void>(transform_->ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0));
        }
        if (events_) {
            ComPtr<IMFShutdown> closing;
            if (SUCCEEDED(transform_.As(&closing))) static_cast<void>(closing->Shutdown());
            events_.Reset();
        }
        codec_.Reset();
        transform_.Reset();
        if (activation_) {
            static_cast<void>(activation_->ShutdownObject());
            activation_.Reset();
        }
    }

    // The NV12 sample for `frame`, converted straight into the MF buffer.
    ComPtr<IMFSample> input_sample(const desktop::RawFrame& frame, const bool force_keyframe) {
        validate_nv12_source(frame);
        const auto luma = static_cast<std::size_t>(frame.width) * frame.height;
        const auto size = static_cast<DWORD>(luma + luma / 2U);
        ComPtr<IMFMediaBuffer> buffer;
        require_hresult(MFCreateMemoryBuffer(size, &buffer), "create NV12 buffer");
        BYTE* destination{};
        DWORD capacity{};
        require_hresult(buffer->Lock(&destination, &capacity, nullptr), "lock NV12 buffer");
        if (capacity < size) {
            static_cast<void>(buffer->Unlock());
            throw std::runtime_error("NV12 buffer is undersized");
        }
        write_nv12_bt709(frame, destination);
        require_hresult(buffer->Unlock(), "unlock NV12 buffer");
        require_hresult(buffer->SetCurrentLength(size), "set NV12 length");
        ComPtr<IMFSample> sample;
        require_hresult(MFCreateSample(&sample), "create NV12 sample");
        require_hresult(sample->AddBuffer(buffer.Get()), "add NV12 buffer");
        // Contiguous timestamps, one frame interval apart, whatever the
        // capture times: video pauses while the picture is exact and resumes
        // seconds later, and a CBR rate control that saw the pause would
        // spend it as credit on the first frames after it.
        const LONGLONG duration = 10'000'000LL / settings_.frames_per_second;
        const auto time = last_time_ < 0 ? 0 : last_time_ + duration;
        last_time_ = time;
        require_hresult(sample->SetSampleTime(time), "set NV12 sample time");
        require_hresult(sample->SetSampleDuration(duration), "set NV12 sample duration");
        const bool keyframe_due = force_keyframe || first_frame_ ||
                                  frames_since_keyframe_ + 1U >= settings_.keyframe_interval;
        if (keyframe_due) {
            static_cast<void>(set_codec_value(codec_.Get(), CODECAPI_AVEncVideoForceKeyFrame, 1));
            // Some encoders read the request from the sample instead.
            static_cast<void>(sample->SetUINT32(MFSampleExtension_CleanPoint, TRUE));
        }
        first_frame_ = false;
        return sample;
    }

    void apply_static_properties() {
        auto* api = codec_.Get();
        static_cast<void>(set_codec_bool(api, CODECAPI_AVLowLatencyMode, true));
        static_cast<void>(set_codec_value(api, CODECAPI_AVEncCommonRateControlMode,
                                          eAVEncCommonRateControlMode_CBR));
        static_cast<void>(set_codec_value(api, CODECAPI_AVEncCommonMeanBitRate, settings_.bitrate_kbps * 1000U));
        // About two frames of buffer: bounds how far one frame may overshoot.
        static_cast<void>(set_codec_value(api, CODECAPI_AVEncCommonBufferSize,
                                          settings_.bitrate_kbps * 1000U * 2U / settings_.frames_per_second));
        static_cast<void>(set_codec_value(api, CODECAPI_AVEncMPVDefaultBPictureCount, 0));
        static_cast<void>(set_codec_value(api, CODECAPI_AVEncMPVGOPSize, settings_.keyframe_interval));
        if (video_codec_ == desktop::VideoCodec::h264)
            static_cast<void>(set_codec_bool(api, CODECAPI_AVEncH264CABACEnable, true));
        static_cast<void>(set_codec_value(api, CODECAPI_AVEncCommonQualityVsSpeed, 50));
    }

    void set_output_type() {
        ComPtr<IMFMediaType> type;
        require_hresult(MFCreateMediaType(&type), "create H.264 output type");
        require_hresult(type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video), "set H.264 major type");
        require_hresult(type->SetGUID(MF_MT_SUBTYPE, video_subtype(video_codec_)), "set video subtype");
        require_hresult(type->SetUINT32(MF_MT_AVG_BITRATE, settings_.bitrate_kbps * 1000U), "set H.264 bitrate");
        require_hresult(MFSetAttributeSize(type.Get(), MF_MT_FRAME_SIZE, settings_.width, settings_.height),
                        "set H.264 frame size");
        require_hresult(MFSetAttributeRatio(type.Get(), MF_MT_FRAME_RATE, settings_.frames_per_second, 1),
                        "set H.264 frame rate");
        require_hresult(MFSetAttributeRatio(type.Get(), MF_MT_PIXEL_ASPECT_RATIO, 1, 1), "set H.264 aspect");
        require_hresult(type->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive),
                        "set H.264 progressive mode");
        require_hresult(type->SetUINT32(MF_MT_MPEG2_PROFILE,
                                        video_codec_ == desktop::VideoCodec::hevc
                                            ? static_cast<UINT32>(eAVEncH265VProfile_Main_420_8)
                                            : static_cast<UINT32>(eAVEncH264VProfile_Main)),
                        "set video profile");
        static_cast<void>(type->SetUINT32(MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT709));
        static_cast<void>(type->SetUINT32(MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_16_235));
        static_cast<void>(type->SetUINT32(MF_MT_VIDEO_PRIMARIES, MFVideoPrimaries_BT709));
        static_cast<void>(type->SetUINT32(MF_MT_TRANSFER_FUNCTION, MFVideoTransFunc_709));
        require_hresult(transform_->SetOutputType(0, type.Get(), 0), "set H.264 encoder output");
    }

    void set_input_type() {
        const auto describe = [&](IMFMediaType* type) {
            require_hresult(MFSetAttributeSize(type, MF_MT_FRAME_SIZE, settings_.width, settings_.height),
                            "set NV12 frame size");
            require_hresult(MFSetAttributeRatio(type, MF_MT_FRAME_RATE, settings_.frames_per_second, 1),
                            "set NV12 frame rate");
            require_hresult(type->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive),
                            "set NV12 progressive mode");
            static_cast<void>(MFSetAttributeRatio(type, MF_MT_PIXEL_ASPECT_RATIO, 1, 1));
            static_cast<void>(type->SetUINT32(MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT709));
            static_cast<void>(type->SetUINT32(MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_16_235));
            static_cast<void>(type->SetUINT32(MF_MT_DEFAULT_STRIDE, settings_.width));
        };
        ComPtr<IMFMediaType> type;
        require_hresult(MFCreateMediaType(&type), "create NV12 input type");
        require_hresult(type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video), "set NV12 major type");
        require_hresult(type->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_NV12), "set NV12 subtype");
        describe(type.Get());
        if (SUCCEEDED(transform_->SetInputType(0, type.Get(), 0))) return;
        // Some hardware encoders accept only a type of their own listing.
        for (DWORD index = 0;; ++index) {
            ComPtr<IMFMediaType> available;
            const auto result = transform_->GetInputAvailableType(0, index, &available);
            if (result == MF_E_NO_MORE_TYPES) break;
            require_hresult(result, "enumerate H.264 encoder inputs");
            GUID subtype{};
            if (FAILED(available->GetGUID(MF_MT_SUBTYPE, &subtype)) || subtype != MFVideoFormat_NV12) continue;
            describe(available.Get());
            if (SUCCEEDED(transform_->SetInputType(0, available.Get(), 0))) return;
        }
        throw std::runtime_error("H.264 encoder does not accept NV12 at this size");
    }

    // Software (synchronous) encoders: every output ready now.
    void drain() {
        for (int guard = 0; guard < 8; ++guard) {
            if (!take_output()) return;
        }
    }

    // Asynchronous encoders: reads the pending events, then takes every
    // output they announced. True when there was any event.
    bool pump_events() {
        const bool any = poll_events();
        while (have_output_ > 0) {
            --have_output_;
            static_cast<void>(take_output());
        }
        return any;
    }

    // One ProcessOutput; a picture it gives becomes one queued access unit.
    // False when the encoder needs more input.
    bool take_output() {
        MFT_OUTPUT_STREAM_INFO info{};
        require_hresult(transform_->GetOutputStreamInfo(0, &info), "read H.264 encoder output requirements");
        const bool supplies = (info.dwFlags &
                               (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES)) == 0;
        if (supplies) prepare_output_sample(info.cbSize);
        MFT_OUTPUT_DATA_BUFFER data{
            .dwStreamID = 0, .pSample = supplies ? output_sample_.Get() : nullptr, .dwStatus = 0, .pEvents = nullptr};
        DWORD status{};
        const auto result = transform_->ProcessOutput(0, 1, &data, &status);
        if (data.pEvents != nullptr) data.pEvents->Release();
        ComPtr<IMFSample> produced;
        if (data.pSample != nullptr) {
            if (data.pSample == output_sample_.Get()) produced = output_sample_;
            else produced.Attach(data.pSample);
        }
        if (result == MF_E_TRANSFORM_NEED_MORE_INPUT) return false;
        if (result == MF_E_TRANSFORM_STREAM_CHANGE) {
            // The encoder renegotiated its output; take its new type.
            ComPtr<IMFMediaType> type;
            require_hresult(transform_->GetOutputAvailableType(0, 0, &type), "read changed H.264 output");
            require_hresult(transform_->SetOutputType(0, type.Get(), 0), "accept changed H.264 output");
            return true;
        }
        require_hresult(result, "encode H.264 output");
        if (produced == nullptr) return true;
        AccessUnit unit;
        UINT32 clean_point{};
        if (SUCCEEDED(produced->GetUINT32(MFSampleExtension_CleanPoint, &clean_point)) && clean_point != 0)
            unit.keyframe = true;
        ComPtr<IMFMediaBuffer> contiguous;
        require_hresult(produced->ConvertToContiguousBuffer(&contiguous), "read H.264 output buffer");
        BYTE* bytes{};
        DWORD length{};
        require_hresult(contiguous->Lock(&bytes, nullptr, &length), "lock H.264 output");
        const auto* first = reinterpret_cast<const std::byte*>(bytes);
        unit.bytes.assign(first, first + length);
        static_cast<void>(contiguous->Unlock());
        if (unit.bytes.size() > desktop::maximum_encoded_frame_size)
            throw std::runtime_error("H.264 access unit exceeds the RWV2 bound");
        if (!unit.bytes.empty()) ready_.push_back(std::move(unit));
        return true;
    }

    // The output sample is allocated once and reused: no w x h x 1.5 buffer
    // per picture. Attributes the encoder set last time are cleared.
    void prepare_output_sample(const DWORD minimum) {
        const auto size = std::max<DWORD>(minimum, settings_.width * settings_.height * 3U / 2U);
        if (!output_sample_ || output_capacity_ < size) {
            output_sample_.Reset();
            output_buffer_.Reset();
            require_hresult(MFCreateSample(&output_sample_), "create H.264 output sample");
            require_hresult(MFCreateMemoryBuffer(size, &output_buffer_), "create H.264 output buffer");
            require_hresult(output_sample_->AddBuffer(output_buffer_.Get()), "add H.264 output buffer");
            output_capacity_ = size;
            return;
        }
        require_hresult(output_sample_->DeleteAllItems(), "reset H.264 output sample");
        require_hresult(output_buffer_->SetCurrentLength(0), "reset H.264 output buffer");
    }

    void prepend_sequence_header(std::vector<std::byte>& output) {
        ComPtr<IMFMediaType> type;
        if (FAILED(transform_->GetOutputCurrentType(0, &type))) return;
        UINT32 size{};
        if (FAILED(type->GetBlobSize(MF_MT_MPEG_SEQUENCE_HEADER, &size)) || size == 0) return;
        std::vector<std::byte> header(size);
        if (FAILED(type->GetBlob(MF_MT_MPEG_SEQUENCE_HEADER, reinterpret_cast<UINT8*>(header.data()), size, nullptr)))
            return;
        if (!annex_b_has_parameter_sets(header, video_codec_)) return;
        output.insert(output.begin(), header.begin(), header.end());
    }

    // Asynchronous encoders: count the events without blocking.
    bool poll_events() {
        bool any = false;
        while (true) {
            ComPtr<IMFMediaEvent> event;
            const auto result = events_->GetEvent(MF_EVENT_FLAG_NO_WAIT, &event);
            if (result == MF_E_NO_EVENTS_AVAILABLE) return any;
            require_hresult(result, "read H.264 encoder event");
            MediaEventType type{};
            require_hresult(event->GetType(&type), "read H.264 encoder event type");
            HRESULT status{};
            if (SUCCEEDED(event->GetStatus(&status))) require_hresult(status, "H.264 encoder event");
            if (type == METransformNeedInput) ++need_input_;
            else if (type == METransformHaveOutput) ++have_output_;
            any = true;
        }
    }

    ComPtr<IMFTransform> transform_;
    ComPtr<IMFActivate> activation_;
    ComPtr<IMFMediaEventGenerator> events_;
    ComPtr<ICodecAPI> codec_;
    ComPtr<IMFSample> output_sample_;
    ComPtr<IMFMediaBuffer> output_buffer_;
    DWORD output_capacity_{};
    std::deque<AccessUnit> ready_;
    std::string name_;
    WindowsH264EncoderKind kind_;
    desktop::VideoCodec video_codec_;
    desktop::VideoSettings settings_;
    LONGLONG last_time_{-1};
    std::uint32_t frames_since_keyframe_{};
    int need_input_{};
    int have_output_{};
    bool first_frame_{true};
    bool streaming_{};
    bool started_{};
};

std::unique_ptr<ConfiguredEncoder> open_hardware(const desktop::VideoSettings& settings, const desktop::VideoCodec codec,
                                                 std::string& errors) {
    MFT_REGISTER_TYPE_INFO input{MFMediaType_Video, MFVideoFormat_NV12};
    MFT_REGISTER_TYPE_INFO output{MFMediaType_Video, video_subtype(codec)};
    IMFActivate** activations{};
    UINT32 count{};
    if (FAILED(MFTEnumEx(MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
                         &input, &output, &activations, &count)))
        return nullptr;
    std::unique_ptr<ConfiguredEncoder> chosen;
    for (UINT32 index = 0; index < count; ++index) {
        ComPtr<IMFActivate> activation;
        activation.Attach(activations[index]);
        if (chosen) continue;
        std::string name = codec == desktop::VideoCodec::hevc ? "hardware H.265 encoder" : "hardware H.264 encoder";
        WCHAR* friendly{};
        UINT32 length{};
        if (SUCCEEDED(activation->GetAllocatedString(MFT_FRIENDLY_NAME_Attribute, &friendly, &length))) {
            name = narrow({friendly, length});
            CoTaskMemFree(friendly);
        }
        try {
            ComPtr<IMFTransform> transform;
            require_hresult(activation->ActivateObject(IID_PPV_ARGS(&transform)), "activate hardware video encoder");
            chosen = std::make_unique<ConfiguredEncoder>(std::move(transform), name,
                                                         WindowsH264EncoderKind::hardware, settings, codec, activation);
        } catch (const std::exception& error) {
            static_cast<void>(activation->ShutdownObject());
            errors += name + ": " + error.what() + "; ";
        }
    }
    CoTaskMemFree(activations);
    return chosen;
}

std::unique_ptr<ConfiguredEncoder> open_software(const desktop::VideoSettings& settings, std::string& errors) {
    try {
        ComPtr<IMFTransform> transform;
        require_hresult(CoCreateInstance(CLSID_CMSH264EncoderMFT, nullptr, CLSCTX_INPROC_SERVER,
                                         IID_PPV_ARGS(&transform)),
                        "create Microsoft H.264 encoder");
        return std::make_unique<ConfiguredEncoder>(std::move(transform), "Microsoft H.264 Video Encoder MFT",
                                                   WindowsH264EncoderKind::software, settings,
                                                   desktop::VideoCodec::h264);
    } catch (const std::exception& error) {
        errors += std::string("software: ") + error.what() + "; ";
        return nullptr;
    }
}

}  // namespace

bool windows_h264_settings_supported(const desktop::VideoSettings& settings) noexcept {
    return settings.width >= 16 && settings.height >= 16 && settings.width % 2 == 0 &&
           settings.height % 2 == 0 && settings.width <= desktop::maximum_video_width &&
           settings.height <= desktop::maximum_video_height && settings.frames_per_second >= 1 &&
           settings.frames_per_second <= 120 && settings.bitrate_kbps >= 100 &&
           settings.bitrate_kbps <= 100'000 && settings.keyframe_interval >= 1 &&
           settings.keyframe_interval <= 100'000;
}

std::vector<std::byte> convert_bgra_to_nv12_bt709(const desktop::RawFrame& frame) {
    validate_nv12_source(frame);
    const auto luma_size = static_cast<std::size_t>(frame.width) * frame.height;
    std::vector<std::byte> nv12(luma_size + luma_size / 2U);
    write_nv12_bt709(frame, reinterpret_cast<std::uint8_t*>(nv12.data()));
    return nv12;
}

bool h264_annex_b_has_nal(const std::span<const std::byte> stream, const unsigned nal_type) noexcept {
    for (std::size_t i = 0; i + 3 < stream.size(); ++i) {
        if (stream[i] != std::byte{0} || stream[i + 1] != std::byte{0}) continue;
        std::size_t header{};
        if (stream[i + 2] == std::byte{1}) header = i + 3;
        else if (stream[i + 2] == std::byte{0} && i + 4 < stream.size() && stream[i + 3] == std::byte{1})
            header = i + 4;
        else continue;
        if ((std::to_integer<unsigned>(stream[header]) & 0x1fU) == nal_type) return true;
        i = header;
    }
    return false;
}


bool hevc_annex_b_has_nal(const std::span<const std::byte> stream, const unsigned nal_type) noexcept {
    for (std::size_t i = 0; i + 3 < stream.size(); ++i) {
        if (stream[i] != std::byte{0} || stream[i + 1] != std::byte{0}) continue;
        std::size_t header{};
        if (stream[i + 2] == std::byte{1}) header = i + 3;
        else if (stream[i + 2] == std::byte{0} && i + 4 < stream.size() && stream[i + 3] == std::byte{1})
            header = i + 4;
        else continue;
        if (((std::to_integer<unsigned>(stream[header]) >> 1U) & 0x3fU) == nal_type) return true;
        i = header;
    }
    return false;
}

bool windows_hardware_video_encoder_available(const desktop::VideoCodec codec) noexcept {
    if (!media_foundation_available()) return false;
    // Any COM apartment will do for an enumeration: a thread that already
    // joined a single-threaded one keeps it.
    const auto com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool uninitialize = SUCCEEDED(com);
    const auto done = [&](const bool result) {
        if (uninitialize) CoUninitialize();
        return result;
    };
    try {
        MFT_REGISTER_TYPE_INFO input{MFMediaType_Video, MFVideoFormat_NV12};
        MFT_REGISTER_TYPE_INFO output{MFMediaType_Video, video_subtype(codec)};
        IMFActivate** activations{};
        UINT32 count{};
        if (FAILED(MFTEnumEx(MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
                             &input, &output, &activations, &count)))
            return done(false);
        for (UINT32 index = 0; index < count; ++index) activations[index]->Release();
        CoTaskMemFree(activations);
        return done(count > 0);
    } catch (...) {
        return done(false);
    }
}
class WindowsMediaFoundationH264Encoder::Impl {
public:
    Impl(const desktop::VideoSettings& settings, const WindowsH264EncoderOptions options) : options_(options) {
        validate_settings(settings);
        open(settings);
    }

    desktop::VideoFrame encode(const desktop::RawFrame& frame, const desktop::VideoSettings& settings,
                               const bool force_keyframe) {
        validate_settings(settings);
        if (frame.width != settings.width || frame.height != settings.height)
            throw std::invalid_argument("frame does not match the H.264 encoder size");
        const auto& current = encoder_->settings();
        if (settings.width != current.width || settings.height != current.height ||
            settings.frames_per_second != current.frames_per_second ||
            settings.keyframe_interval != current.keyframe_interval) {
            encoder_.reset();
            open(settings);
        }
        encoder_->set_bitrate(settings.bitrate_kbps);
        auto unit = encoder_->encode(frame, force_keyframe);
        const bool keyframe = unit && unit->keyframe;
        auto encoded = unit ? std::move(unit->bytes) : std::vector<std::byte>{};
        return desktop::VideoFrame{
            .frame_id = frame.frame_id,
            .representation_epoch = 1,
            .captured_at_us = frame.captured_at_us,
            .width = frame.width,
            .height = frame.height,
            .codec = options_.codec,
            .keyframe = keyframe && !encoded.empty(),
            .encoded = std::move(encoded),
        };
    }

    [[nodiscard]] WindowsH264EncoderKind kind() const noexcept { return encoder_->kind(); }
    [[nodiscard]] std::string name() const { return encoder_->name(); }

private:
    void open(const desktop::VideoSettings& settings) {
        std::string errors;
        const bool hevc = options_.codec == desktop::VideoCodec::hevc;
        if (options_.allow_hardware) encoder_ = open_hardware(settings, options_.codec, errors);
        if (!encoder_ && options_.allow_software && !hevc) encoder_ = open_software(settings, errors);
        if (!encoder_)
            throw std::runtime_error(std::string(hevc ? "no H.265" : "no H.264") + " encoder could be started: " + errors);
    }

    MediaFoundationScope media_foundation_;
    WindowsH264EncoderOptions options_;
    std::unique_ptr<ConfiguredEncoder> encoder_;
};

WindowsMediaFoundationH264Encoder::WindowsMediaFoundationH264Encoder(const desktop::VideoSettings& settings,
                                                                     const WindowsH264EncoderOptions options)
    : impl_(std::make_unique<Impl>(settings, options)) {}
WindowsMediaFoundationH264Encoder::~WindowsMediaFoundationH264Encoder() = default;

desktop::VideoFrame WindowsMediaFoundationH264Encoder::encode(const desktop::RawFrame& frame,
                                                              const desktop::VideoSettings& settings,
                                                              const bool force_keyframe) {
    return impl_->encode(frame, settings, force_keyframe);
}

WindowsH264EncoderKind WindowsMediaFoundationH264Encoder::kind() const noexcept { return impl_->kind(); }
std::string WindowsMediaFoundationH264Encoder::name() const { return impl_->name(); }

}  // namespace rwn::platform::windows

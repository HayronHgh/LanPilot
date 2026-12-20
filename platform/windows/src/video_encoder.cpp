#include "rwn/platform/windows/video_encoder.hpp"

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

// One COM apartment and Media Foundation start per encoder, like the decoder.
class MediaFoundationScope {
public:
    MediaFoundationScope() {
        const auto com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (com == RPC_E_CHANGED_MODE)
            throw std::runtime_error("H.264 encoder thread uses an incompatible COM apartment");
        require_hresult(com, "CoInitializeEx");
        const auto started = MFStartup(MF_VERSION, MFSTARTUP_LITE);
        if (FAILED(started)) {
            CoUninitialize();
            require_hresult(started, "MFStartup");
        }
    }
    ~MediaFoundationScope() {
        MFShutdown();
        CoUninitialize();
    }
    MediaFoundationScope(const MediaFoundationScope&) = delete;
    MediaFoundationScope& operator=(const MediaFoundationScope&) = delete;
};

// One configured MFT. Throws from the constructor when the transform cannot
// take these settings; the caller then tries the next candidate.
class ConfiguredEncoder {
public:
    ConfiguredEncoder(ComPtr<IMFTransform> transform, std::string name, const WindowsH264EncoderKind kind,
                      const desktop::VideoSettings& settings)
        : transform_(std::move(transform)), name_(std::move(name)), kind_(kind), settings_(settings) {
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

    ~ConfiguredEncoder() {
        if (streaming_) {
            static_cast<void>(transform_->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0));
            static_cast<void>(transform_->ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0));
        }
        if (events_) {
            ComPtr<IMFShutdown> shutdown;
            if (SUCCEEDED(transform_.As(&shutdown))) static_cast<void>(shutdown->Shutdown());
        }
    }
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

    // NV12 in; Annex B out (empty when the encoder holds the frame back).
    std::vector<std::byte> encode(const std::vector<std::byte>& nv12, const std::uint64_t timestamp_us,
                                  const bool force_keyframe, bool& keyframe) {
        keyframe = false;
        ComPtr<IMFMediaBuffer> buffer;
        require_hresult(MFCreateMemoryBuffer(static_cast<DWORD>(nv12.size()), &buffer), "create NV12 buffer");
        BYTE* destination{};
        DWORD capacity{};
        require_hresult(buffer->Lock(&destination, &capacity, nullptr), "lock NV12 buffer");
        if (capacity < nv12.size()) {
            static_cast<void>(buffer->Unlock());
            throw std::runtime_error("NV12 buffer is undersized");
        }
        std::memcpy(destination, nv12.data(), nv12.size());
        require_hresult(buffer->Unlock(), "unlock NV12 buffer");
        require_hresult(buffer->SetCurrentLength(static_cast<DWORD>(nv12.size())), "set NV12 length");
        ComPtr<IMFSample> sample;
        require_hresult(MFCreateSample(&sample), "create NV12 sample");
        require_hresult(sample->AddBuffer(buffer.Get()), "add NV12 buffer");
        // Strictly increasing 100 ns timestamps; the duration is one frame.
        const auto time = std::max<LONGLONG>(static_cast<LONGLONG>(timestamp_us) * 10, last_time_ + 1);
        last_time_ = time;
        require_hresult(sample->SetSampleTime(time), "set NV12 sample time");
        require_hresult(sample->SetSampleDuration(10'000'000LL / settings_.frames_per_second),
                        "set NV12 sample duration");
        const bool keyframe_due = force_keyframe || first_frame_ ||
                                  frames_since_keyframe_ + 1U >= settings_.keyframe_interval;
        if (keyframe_due) {
            static_cast<void>(set_codec_value(codec_.Get(), CODECAPI_AVEncVideoForceKeyFrame, 1));
            // Some encoders read the request from the sample instead.
            static_cast<void>(sample->SetUINT32(MFSampleExtension_CleanPoint, TRUE));
        }
        first_frame_ = false;
        std::vector<std::byte> output;
        if (events_) {
            wait_for_event(METransformNeedInput, std::chrono::milliseconds{500});
            require_hresult(transform_->ProcessInput(0, sample.Get(), 0), "encode NV12 input");
            --need_input_;
            // Hardware encoders deliver asynchronously; low latency gives one
            // output per input shortly after.
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{250};
            while (output.empty() && std::chrono::steady_clock::now() < deadline) {
                if (have_output_ == 0 && !poll_events()) {
                    std::this_thread::sleep_for(std::chrono::microseconds{500});
                    continue;
                }
                while (have_output_ > 0) {
                    --have_output_;
                    append_output(output, keyframe);
                }
            }
        } else {
            auto result = transform_->ProcessInput(0, sample.Get(), 0);
            if (result == MF_E_NOTACCEPTING) {
                drain(output, keyframe);
                result = transform_->ProcessInput(0, sample.Get(), 0);
            }
            require_hresult(result, "encode NV12 input");
            drain(output, keyframe);
        }
        if (!output.empty()) {
            if (!keyframe) keyframe = h264_annex_b_has_nal(output, 5);
            if (keyframe) {
                frames_since_keyframe_ = 0;
                if (!h264_annex_b_has_nal(output, 7)) prepend_sequence_header(output);
            } else {
                ++frames_since_keyframe_;
            }
        }
        return output;
    }

private:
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
        static_cast<void>(set_codec_bool(api, CODECAPI_AVEncH264CABACEnable, true));
        static_cast<void>(set_codec_value(api, CODECAPI_AVEncCommonQualityVsSpeed, 50));
    }

    void set_output_type() {
        ComPtr<IMFMediaType> type;
        require_hresult(MFCreateMediaType(&type), "create H.264 output type");
        require_hresult(type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video), "set H.264 major type");
        require_hresult(type->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_H264), "set H.264 subtype");
        require_hresult(type->SetUINT32(MF_MT_AVG_BITRATE, settings_.bitrate_kbps * 1000U), "set H.264 bitrate");
        require_hresult(MFSetAttributeSize(type.Get(), MF_MT_FRAME_SIZE, settings_.width, settings_.height),
                        "set H.264 frame size");
        require_hresult(MFSetAttributeRatio(type.Get(), MF_MT_FRAME_RATE, settings_.frames_per_second, 1),
                        "set H.264 frame rate");
        require_hresult(MFSetAttributeRatio(type.Get(), MF_MT_PIXEL_ASPECT_RATIO, 1, 1), "set H.264 aspect");
        require_hresult(type->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive),
                        "set H.264 progressive mode");
        require_hresult(type->SetUINT32(MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Main), "set H.264 profile");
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
    void drain(std::vector<std::byte>& output, bool& keyframe) {
        for (int guard = 0; guard < 8; ++guard) {
            if (!append_output(output, keyframe)) return;
        }
    }

    // One ProcessOutput. False when the encoder needs more input.
    bool append_output(std::vector<std::byte>& output, bool& keyframe) {
        MFT_OUTPUT_STREAM_INFO info{};
        require_hresult(transform_->GetOutputStreamInfo(0, &info), "read H.264 encoder output requirements");
        ComPtr<IMFSample> supplied;
        if ((info.dwFlags & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES)) == 0) {
            ComPtr<IMFMediaBuffer> buffer;
            const auto size = std::max<DWORD>(info.cbSize, settings_.width * settings_.height * 3U / 2U);
            require_hresult(MFCreateSample(&supplied), "create H.264 output sample");
            require_hresult(MFCreateMemoryBuffer(size, &buffer), "create H.264 output buffer");
            require_hresult(supplied->AddBuffer(buffer.Get()), "add H.264 output buffer");
        }
        MFT_OUTPUT_DATA_BUFFER data{.dwStreamID = 0, .pSample = supplied.Get(), .dwStatus = 0, .pEvents = nullptr};
        DWORD status{};
        const auto result = transform_->ProcessOutput(0, 1, &data, &status);
        if (data.pEvents != nullptr) data.pEvents->Release();
        ComPtr<IMFSample> produced;
        if (data.pSample != nullptr) {
            if (data.pSample == supplied.Get()) produced = supplied;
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
        UINT32 clean_point{};
        if (SUCCEEDED(produced->GetUINT32(MFSampleExtension_CleanPoint, &clean_point)) && clean_point != 0)
            keyframe = true;
        ComPtr<IMFMediaBuffer> contiguous;
        require_hresult(produced->ConvertToContiguousBuffer(&contiguous), "read H.264 output buffer");
        BYTE* bytes{};
        DWORD length{};
        require_hresult(contiguous->Lock(&bytes, nullptr, &length), "lock H.264 output");
        const auto* first = reinterpret_cast<const std::byte*>(bytes);
        output.insert(output.end(), first, first + length);
        static_cast<void>(contiguous->Unlock());
        if (output.size() > desktop::maximum_encoded_frame_size)
            throw std::runtime_error("H.264 access unit exceeds the RWV2 bound");
        return true;
    }

    void prepend_sequence_header(std::vector<std::byte>& output) {
        ComPtr<IMFMediaType> type;
        if (FAILED(transform_->GetOutputCurrentType(0, &type))) return;
        UINT32 size{};
        if (FAILED(type->GetBlobSize(MF_MT_MPEG_SEQUENCE_HEADER, &size)) || size == 0) return;
        std::vector<std::byte> header(size);
        if (FAILED(type->GetBlob(MF_MT_MPEG_SEQUENCE_HEADER, reinterpret_cast<UINT8*>(header.data()), size, nullptr)))
            return;
        if (!h264_annex_b_has_nal(header, 7)) return;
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

    void wait_for_event(const MediaEventType wanted, const std::chrono::milliseconds timeout) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while ((wanted == METransformNeedInput ? need_input_ : have_output_) <= 0) {
            if (!poll_events()) {
                if (std::chrono::steady_clock::now() >= deadline)
                    throw std::runtime_error("H.264 encoder did not ask for input");
                std::this_thread::sleep_for(std::chrono::microseconds{500});
            }
        }
    }

    ComPtr<IMFTransform> transform_;
    ComPtr<IMFMediaEventGenerator> events_;
    ComPtr<ICodecAPI> codec_;
    std::string name_;
    WindowsH264EncoderKind kind_;
    desktop::VideoSettings settings_;
    LONGLONG last_time_{-1};
    std::uint32_t frames_since_keyframe_{};
    int need_input_{};
    int have_output_{};
    bool first_frame_{true};
    bool streaming_{};
};

std::unique_ptr<ConfiguredEncoder> open_hardware(const desktop::VideoSettings& settings, std::string& errors) {
    MFT_REGISTER_TYPE_INFO input{MFMediaType_Video, MFVideoFormat_NV12};
    MFT_REGISTER_TYPE_INFO output{MFMediaType_Video, MFVideoFormat_H264};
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
        std::string name = "hardware H.264 encoder";
        WCHAR* friendly{};
        UINT32 length{};
        if (SUCCEEDED(activation->GetAllocatedString(MFT_FRIENDLY_NAME_Attribute, &friendly, &length))) {
            name = narrow({friendly, length});
            CoTaskMemFree(friendly);
        }
        try {
            ComPtr<IMFTransform> transform;
            require_hresult(activation->ActivateObject(IID_PPV_ARGS(&transform)), "activate hardware H.264 encoder");
            chosen = std::make_unique<ConfiguredEncoder>(std::move(transform), name,
                                                         WindowsH264EncoderKind::hardware, settings);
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
                                                   WindowsH264EncoderKind::software, settings);
    } catch (const std::exception& error) {
        errors += std::string("software: ") + error.what() + "; ";
        return nullptr;
    }
}

}  // namespace

bool windows_h264_settings_supported(const desktop::VideoSettings& settings) noexcept {
    return settings.width >= 16 && settings.height >= 16 && settings.width % 2 == 0 &&
           settings.height % 2 == 0 && settings.width <= desktop::maximum_preview_width &&
           settings.height <= desktop::maximum_preview_height && settings.frames_per_second >= 1 &&
           settings.frames_per_second <= 120 && settings.bitrate_kbps >= 100 &&
           settings.bitrate_kbps <= 100'000 && settings.keyframe_interval >= 1 &&
           settings.keyframe_interval <= 100'000;
}

std::vector<std::byte> convert_bgra_to_nv12_bt709(const desktop::RawFrame& frame) {
    const auto width = frame.width;
    const auto height = frame.height;
    if (width == 0 || height == 0 || width % 2 != 0 || height % 2 != 0 || frame.row_stride < width * 4U ||
        frame.bgra.size() < static_cast<std::size_t>(frame.row_stride) * height)
        throw std::invalid_argument("BGRA frame cannot be converted to NV12");
    const auto luma_size = static_cast<std::size_t>(width) * height;
    std::vector<std::byte> nv12(luma_size + luma_size / 2U);
    auto* y_plane = reinterpret_cast<std::uint8_t*>(nv12.data());
    auto* uv_plane = y_plane + luma_size;
    const auto* source = reinterpret_cast<const std::uint8_t*>(frame.bgra.data());
    // BT.709, limited range, 8-bit fixed point (x256).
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
            uv[x] = static_cast<std::uint8_t>(std::clamp(128 + ((-26 * r - 87 * g + 112 * b + 128) >> 8), 16, 240));
            uv[x + 1] = static_cast<std::uint8_t>(std::clamp(128 + ((112 * r - 102 * g - 10 * b + 128) >> 8), 16, 240));
        }
    }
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
        const auto nv12 = convert_bgra_to_nv12_bt709(frame);
        bool keyframe{};
        auto encoded = encoder_->encode(nv12, frame.captured_at_us, force_keyframe, keyframe);
        return desktop::VideoFrame{
            .frame_id = frame.frame_id,
            .representation_epoch = 1,
            .captured_at_us = frame.captured_at_us,
            .width = frame.width,
            .height = frame.height,
            .codec = desktop::VideoCodec::h264,
            .keyframe = keyframe && !encoded.empty(),
            .encoded = std::move(encoded),
        };
    }

    [[nodiscard]] WindowsH264EncoderKind kind() const noexcept { return encoder_->kind(); }
    [[nodiscard]] std::string name() const { return encoder_->name(); }

private:
    void open(const desktop::VideoSettings& settings) {
        std::string errors;
        if (options_.allow_hardware) encoder_ = open_hardware(settings, errors);
        if (!encoder_ && options_.allow_software) encoder_ = open_software(settings, errors);
        if (!encoder_) throw std::runtime_error("no H.264 encoder could be started: " + errors);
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

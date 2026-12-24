// A Windows without Media Foundation: the N and KN editions until their Media
// Feature Pack is installed, a Windows Server without the feature of that
// name. The programs load mfplat.dll late, and a call into a DLL that is not
// there ends a program past every catch. What asks for video has to be told
// that there is none, so that the picture goes as exact pixels.
#include "rwn/platform/windows/desktop_runtime.hpp"
#include "rwn/platform/windows/video_encoder.hpp"
#include "test_support.hpp"

#include <windows.h>

#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

namespace {

using rwn::desktop::VideoCodec;
using rwn::test::require;
namespace win = rwn::platform::windows;

// While it lives, this thread finds no mfplat.dll: a manifest says that the
// file is in a folder where it is not.
class WithoutMedia {
public:
    WithoutMedia() {
        std::filesystem::create_directories(folder_);
        const auto manifest = folder_ / L"without-media.manifest";
        std::ofstream(manifest, std::ios::binary)
            << R"(<?xml version="1.0" encoding="UTF-8" standalone="yes"?>)"
               R"(<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">)"
               R"(<assemblyIdentity type="win32" name="LanPilot.WithoutMedia" version="1.0.0.0"/>)"
               R"(<file name="mfplat.dll"/></assembly>)";
        ACTCTXW request{};
        request.cbSize = sizeof(request);
        request.lpSource = manifest.c_str();
        context_ = CreateActCtxW(&request);
        require(context_ != INVALID_HANDLE_VALUE, "the manifest is read");
        require(ActivateActCtx(context_, &cookie_) != 0, "the manifest counts for this thread");
        require(LoadLibraryExW(L"mfplat.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32) == nullptr &&
                    GetModuleHandleW(L"mfplat.dll") == nullptr,
                "mfplat.dll is not to be found");
    }
    ~WithoutMedia() {
        if (cookie_ != 0) DeactivateActCtx(0, cookie_);
        if (context_ != INVALID_HANDLE_VALUE) ReleaseActCtx(context_);
        std::error_code ignored;
        std::filesystem::remove_all(folder_, ignored);
    }
    WithoutMedia(const WithoutMedia&) = delete;
    WithoutMedia& operator=(const WithoutMedia&) = delete;

private:
    std::filesystem::path folder_ = std::filesystem::temp_directory_path() /
                                    (L"lanpilot-without-media-" + std::to_wstring(GetCurrentProcessId()));
    HANDLE context_{INVALID_HANDLE_VALUE};
    ULONG_PTR cookie_{};
};

template <typename Action>
void refused(Action&& action, const char* const what) {
    try {
        action();
    } catch (const std::exception& error) {
        require(std::string(error.what()).find("Media Foundation") != std::string::npos, "the error says what is missing");
        return;
    }
    require(false, what);
}

void video_is_said_not_to_be_there() {
    const WithoutMedia without;
    for (const auto codec : {VideoCodec::h264, VideoCodec::hevc}) {
        require(!win::windows_hardware_video_encoder_available(codec), "no encoder is offered");
        require(!win::windows_video_decoder_available(codec), "no decoder is offered");
        refused([&] { win::WindowsMediaFoundationH264Decoder decoder(nullptr, codec); }, "a decoder cannot be made");
        refused([&] {
            win::WindowsMediaFoundationH264Encoder encoder({.width = 640, .height = 360, .frames_per_second = 30,
                                                            .bitrate_kbps = 2000, .keyframe_interval = 60},
                                                           {.codec = codec});
        }, "an encoder cannot be made");
    }
    const auto found = win::probe_h264_capabilities();
    require(!found.hardware_encoder && !found.hardware_decoder, "nothing is found");
}

}  // namespace

int main() {
    try {
        video_is_said_not_to_be_there();
        std::cout << "windows_without_media=PASS\n";
        return 0;
    } catch (const std::exception& error) {
        std::cout << "windows_without_media=FAIL " << error.what() << '\n';
        return 1;
    }
}

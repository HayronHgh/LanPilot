#pragma once

#include "rwn/desktop/desktop.hpp"

#include <d3d11.h>
#include <wrl/client.h>

#include <memory>
#include <span>
#include <string>

namespace rwn::platform::windows {

struct WindowsNv12Frame {
    std::uint64_t frame_id{};
    std::uint64_t representation_epoch{1};
    bool keyframe{};
    std::uint64_t captured_at_us{};
    std::uint32_t width{};
    std::uint32_t height{};
    std::uint32_t row_stride{};
    std::vector<std::byte> nv12;
    Microsoft::WRL::ComPtr<ID3D11Texture2D> d3d11_texture;
    std::uint32_t d3d11_subresource{};
    // Media Foundation values; zero means absent/unspecified.
    std::uint32_t nominal_range{};
    std::uint32_t yuv_matrix{};

    [[nodiscard]] bool gpu_backed() const noexcept {
        return d3d11_texture != nullptr;
    }
};

[[nodiscard]] std::vector<std::byte> repack_padded_nv12(
    std::span<const std::byte> source,
    std::uint32_t width,
    std::uint32_t height,
    std::uint32_t source_stride,
    std::uint32_t source_luma_rows);

[[nodiscard]] std::optional<std::uint32_t>
map_windows_raw_keyboard_to_hid_usage(
    std::uint16_t make_code,
    std::uint16_t flags,
    std::uint16_t virtual_key) noexcept;

// Builds the keyboard input used by the host without sending an event.
[[nodiscard]] std::optional<KEYBDINPUT> make_windows_raw_key_input(
    std::uint32_t hid_usage, bool pressed) noexcept;

struct WindowsH264QueueDepths {
    std::size_t compressed_lineage{};
    std::size_t decoded_ready{};
    bool low_latency_enabled{};
    bool d3d11_output_active{};
};

// ---- Desktop following (the SYSTEM host helper) ------------------------------
// The name (UOI_NAME) of the calling thread's desktop, e.g. Default or Winlogon.
[[nodiscard]] std::wstring thread_desktop_name();
// Moves the calling thread to the input desktop when its name differs from
// the thread's desktop. True when it moved. Throws std::system_error when
// the input desktop cannot be opened (a process that may not use the secure
// desktop, or during a switch) or the thread cannot move (it owns a window
// or a hook on its desktop).
bool follow_input_desktop();

class WindowsDesktopCaptureBackend final : public desktop::CaptureBackend {
public:
    // With follow_input_desktop, every capture first checks (at most every
    // 100 ms) whether the input desktop changed; on a change the capturing
    // thread moves to it and the duplication is recreated. DXGI_ERROR_ACCESS_LOST
    // is handled the same way. A desktop other than Default (Winlogon, UAC) is
    // captured with GDI BitBlt; on Default, GDI also bridges a duplication that
    // cannot be recreated yet, for at most 10 s.
    explicit WindowsDesktopCaptureBackend(bool follow_input_desktop = false);
    ~WindowsDesktopCaptureBackend() override;
    WindowsDesktopCaptureBackend(const WindowsDesktopCaptureBackend&) = delete;
    WindowsDesktopCaptureBackend& operator=(const WindowsDesktopCaptureBackend&) = delete;

    [[nodiscard]] std::optional<desktop::RawFrame> capture(
        std::chrono::milliseconds timeout) override;
    // The latest separate DXGI pointer on the captured primary output.
    [[nodiscard]] std::optional<desktop::VisualCursorPosition> separate_pointer() const noexcept;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

class WindowsMediaFoundationH264Decoder final
    : public desktop::VideoDecoder {
public:
    WindowsMediaFoundationH264Decoder();
    explicit WindowsMediaFoundationH264Decoder(ID3D11Device* device);
    ~WindowsMediaFoundationH264Decoder() override;
    WindowsMediaFoundationH264Decoder(
        const WindowsMediaFoundationH264Decoder&) = delete;
    WindowsMediaFoundationH264Decoder& operator=(
        const WindowsMediaFoundationH264Decoder&) = delete;

    [[nodiscard]] desktop::RawFrame decode(
        const desktop::VideoFrame& frame) override;
    [[nodiscard]] std::optional<desktop::RawFrame> submit(
        const desktop::VideoFrame& frame);
    [[nodiscard]] std::optional<WindowsNv12Frame> submit_nv12(
        const desktop::VideoFrame& frame);
    void flush_representation();
    // Non-blocking output pump, without submitting a new compressed sample.
    [[nodiscard]] std::optional<WindowsNv12Frame> poll_nv12();
    [[nodiscard]] std::optional<std::uint32_t> low_latency_readback() const;
    [[nodiscard]] WindowsH264QueueDepths queue_depths() const noexcept;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

class WindowsInputBackend final : public desktop::InputBackend {
public:
    // With follow_input_desktop, each event first moves the calling thread to
    // the input desktop when that changed, so input reaches the lock screen.
    explicit WindowsInputBackend(bool virtual_desktop = true, bool follow_input_desktop = false)
        : virtual_desktop_(virtual_desktop), follow_(follow_input_desktop) {}
    void raw_key(std::uint32_t hid_usage, bool pressed) override;
    void text_commit(std::string_view utf8) override;
    void pointer_move(std::uint16_t normalized_x, std::uint16_t normalized_y) override;
    void pointer_button(std::uint8_t button, bool pressed) override;
    void pointer_wheel(std::int32_t delta, bool horizontal) override;
private:
    void prepare() const;
    bool virtual_desktop_;
    bool follow_;
};

class WindowsClipboardBackend final : public desktop::ClipboardBackend {
public:
    explicit WindowsClipboardBackend(void* owner=nullptr):owner_(owner){}
    [[nodiscard]] std::uint64_t change_token() const;
    [[nodiscard]] std::optional<std::string> read_available_utf8_text();
    [[nodiscard]] std::string read_utf8_text() override;
    void write_utf8_text(std::string_view text) override;
private:
    void* owner_{};
};

class WindowsDesktopPermissionBackend final : public desktop::DesktopPermissionBackend {
public:
    [[nodiscard]] desktop::DesktopPermissionStatus status() const override;
    void request_capture() override;
    void request_input() override;
};

struct WindowsH264Capabilities {
    bool hardware_encoder{};
    bool hardware_decoder{};
};

[[nodiscard]] WindowsH264Capabilities probe_h264_capabilities();

}  // namespace rwn::platform::windows

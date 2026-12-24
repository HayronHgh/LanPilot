#include "rwn/platform/windows/desktop_runtime.hpp"
#include "rwn/platform/windows/debug_log.hpp"

#include <Windows.h>
#include <codecapi.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <mfapi.h>
#include <mferror.h>
#include <mfidl.h>
#include <mftransform.h>
#include <wmcodecdsp.h>
#include <wrl/client.h>
#include <wtsapi32.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cwchar>
#include <deque>
#include <future>
#include <limits>
#include <stdexcept>
#include <string>
#include <system_error>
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

std::wstring utf8_to_utf16(const std::string_view text) {
    if (!desktop::valid_utf8(text)) {
        throw std::invalid_argument("text is not valid UTF-8");
    }
    if (text.empty()) {
        return {};
    }
    if (text.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw std::length_error("UTF-8 text exceeds Windows conversion limit");
    }
    const auto source_size = static_cast<int>(text.size());
    const auto size = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), source_size, nullptr, 0);
    if (size <= 0) {
        throw std::runtime_error("UTF-8 to UTF-16 conversion failed");
    }
    std::wstring result(static_cast<std::size_t>(size), L'\0');
    if (MultiByteToWideChar(
            CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), source_size,
            result.data(), size) != size) {
        throw std::runtime_error("UTF-8 to UTF-16 conversion failed");
    }
    return result;
}

std::string utf16_to_utf8(const std::wstring_view text) {
    if (text.empty()) {
        return {};
    }
    if (text.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw std::length_error("UTF-16 text exceeds Windows conversion limit");
    }
    const auto source_size = static_cast<int>(text.size());
    const auto size = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), source_size,
        nullptr, 0, nullptr, nullptr);
    if (size <= 0) {
        throw std::runtime_error("UTF-16 to UTF-8 conversion failed");
    }
    std::string result(static_cast<std::size_t>(size), '\0');
    if (WideCharToMultiByte(
            CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), source_size,
            result.data(), size, nullptr, nullptr) != size) {
        throw std::runtime_error("UTF-16 to UTF-8 conversion failed");
    }
    return result;
}

struct HidKey {
    std::uint32_t usage;
    WORD virtual_key;
    bool extended{};
};

// Shared by Viewer capture and host injection. Raw Input resolves generic
// modifiers and ambiguous keypad events using their scan code before lookup.
constexpr HidKey hid_keys[] = {
    {0x27, '0'}, {0x28, VK_RETURN}, {0x29, VK_ESCAPE}, {0x2a, VK_BACK}, {0x2b, VK_TAB},
    {0x2c, VK_SPACE}, {0x2d, VK_OEM_MINUS}, {0x2e, VK_OEM_PLUS}, {0x2f, VK_OEM_4}, {0x30, VK_OEM_6},
    {0x31, VK_OEM_5}, {0x33, VK_OEM_1}, {0x34, VK_OEM_7}, {0x35, VK_OEM_3},
    {0x36, VK_OEM_COMMA}, {0x37, VK_OEM_PERIOD}, {0x38, VK_OEM_2}, {0x39, VK_CAPITAL},
    {0x46, VK_SNAPSHOT, true}, {0x47, VK_SCROLL}, {0x48, VK_PAUSE}, {0x49, VK_INSERT, true},
    {0x4a, VK_HOME, true}, {0x4b, VK_PRIOR, true}, {0x4c, VK_DELETE, true}, {0x4d, VK_END, true},
    {0x4e, VK_NEXT, true}, {0x4f, VK_RIGHT, true}, {0x50, VK_LEFT, true}, {0x51, VK_DOWN, true},
    {0x52, VK_UP, true}, {0x53, VK_NUMLOCK}, {0x54, VK_DIVIDE, true}, {0x55, VK_MULTIPLY},
    {0x56, VK_SUBTRACT}, {0x57, VK_ADD}, {0x59, VK_NUMPAD1}, {0x5a, VK_NUMPAD2}, {0x5b, VK_NUMPAD3},
    {0x5c, VK_NUMPAD4}, {0x5d, VK_NUMPAD5}, {0x5e, VK_NUMPAD6}, {0x5f, VK_NUMPAD7},
    {0x60, VK_NUMPAD8}, {0x61, VK_NUMPAD9}, {0x62, VK_NUMPAD0}, {0x63, VK_DECIMAL},
    {0x64, VK_OEM_102}, {0x65, VK_APPS, true}, {0x7f, VK_VOLUME_MUTE, true},
    {0x80, VK_VOLUME_UP, true}, {0x81, VK_VOLUME_DOWN, true}, {0xe0, VK_LCONTROL},
    {0xe1, VK_LSHIFT}, {0xe2, VK_LMENU}, {0xe3, VK_LWIN, true}, {0xe4, VK_RCONTROL, true},
    {0xe5, VK_RSHIFT}, {0xe6, VK_RMENU, true}, {0xe7, VK_RWIN, true},
};


// ---- Desktop following --------------------------------------------------------

std::wstring desktop_object_name(const HDESK desktop) {
    DWORD needed{};
    static_cast<void>(GetUserObjectInformationW(desktop, UOI_NAME, nullptr, 0, &needed));
    if (needed == 0 || needed > 1024)
        throw std::system_error(static_cast<int>(GetLastError()), std::system_category(), "desktop name unavailable");
    std::wstring name(needed / sizeof(wchar_t) + 1U, L'\0');
    if (!GetUserObjectInformationW(desktop, UOI_NAME, name.data(), needed, &needed))
        throw std::system_error(static_cast<int>(GetLastError()), std::system_category(), "desktop name unavailable");
    name.resize(std::wcslen(name.c_str()));
    return name;
}

bool same_desktop_name(const std::wstring& left, const std::wstring& right) {
    return CompareStringOrdinal(left.c_str(), static_cast<int>(left.size()), right.c_str(),
                                static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

// The desktop this thread was moved to; closed when the thread moves again.
struct FollowedDesktop {
    HDESK value{};
    ~FollowedDesktop() {
        if (value) static_cast<void>(CloseDesktop(value));
    }
};
thread_local FollowedDesktop followed_desktop;

bool has_hardware_transform(const GUID& category) {
    IMFActivate** activations{};
    UINT32 count{};
    const auto result = MFTEnumEx(
        category, MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
        nullptr, nullptr, &activations, &count);
    if (FAILED(result)) {
        return false;
    }
    for (UINT32 index = 0; index < count; ++index) {
        activations[index]->Release();
    }
    CoTaskMemFree(activations);
    return count != 0;
}

}  // namespace

std::optional<KEYBDINPUT> make_windows_raw_key_input(
    const std::uint32_t usage, const bool pressed) noexcept {
    KEYBDINPUT input{};
    input.dwFlags = pressed ? 0U : KEYEVENTF_KEYUP;
    // The keypad scan code and its E0 flag distinguish the two Enter keys.
    if (usage == 0x58U) {
        input.wScan = 0x1c;
        input.dwFlags |= KEYEVENTF_SCANCODE | KEYEVENTF_EXTENDEDKEY;
        return input;
    }
    if (usage >= 0x04U && usage <= 0x1dU) input.wVk = static_cast<WORD>('A' + usage - 0x04U);
    else if (usage >= 0x1eU && usage <= 0x26U) input.wVk = static_cast<WORD>('1' + usage - 0x1eU);
    else if (usage >= 0x3aU && usage <= 0x45U) input.wVk = static_cast<WORD>(VK_F1 + usage - 0x3aU);
    else if (usage >= 0x68U && usage <= 0x6fU) input.wVk = static_cast<WORD>(VK_F13 + usage - 0x68U);
    else {
        const auto key = std::ranges::find(hid_keys, usage, &HidKey::usage);
        if (key == std::end(hid_keys)) return std::nullopt;
        input.wVk = key->virtual_key;
        if (key->extended) input.dwFlags |= KEYEVENTF_EXTENDEDKEY;
    }
    input.wScan = static_cast<WORD>(MapVirtualKeyW(input.wVk, MAPVK_VK_TO_VSC));
    return input;
}

std::optional<std::uint32_t> map_windows_raw_keyboard_to_hid_usage(
    const std::uint16_t make_code,
    const std::uint16_t flags,
    const std::uint16_t virtual_key) noexcept {
    const auto extended = (flags & RI_KEY_E0) != 0;
    if (virtual_key == 0 || virtual_key == 0xffU) return std::nullopt;
    if (virtual_key >= 'A' && virtual_key <= 'Z') {
        return 0x04U + virtual_key - 'A';
    }
    if (virtual_key >= '1' && virtual_key <= '9') {
        return 0x1eU + virtual_key - '1';
    }
    if (virtual_key >= VK_F1 && virtual_key <= VK_F12) {
        return 0x3aU + virtual_key - VK_F1;
    }
    if (virtual_key >= VK_F13 && virtual_key <= VK_F20) {
        return 0x68U + virtual_key - VK_F13;
    }
    if (!extended) {
        switch (make_code) {
            case 0x52: return 0x62U;  // Keypad 0
            case 0x4f: return 0x59U;  // Keypad 1
            case 0x50: return 0x5aU;  // Keypad 2
            case 0x51: return 0x5bU;  // Keypad 3
            case 0x4b: return 0x5cU;  // Keypad 4
            case 0x4c: return 0x5dU;  // Keypad 5
            case 0x4d: return 0x5eU;  // Keypad 6
            case 0x47: return 0x5fU;  // Keypad 7
            case 0x48: return 0x60U;  // Keypad 8
            case 0x49: return 0x61U;  // Keypad 9
            case 0x53: return 0x63U;  // Keypad decimal
            case 0x37: return 0x55U;  // Keypad multiply
            case 0x4a: return 0x56U;  // Keypad subtract
            case 0x4e: return 0x57U;  // Keypad add
            default: break;
        }
    }
    switch (virtual_key) {
        case VK_RETURN: return extended ? 0x58U : 0x28U;
        case VK_SHIFT: return make_code == 0x36U ? 0xe5U : 0xe1U;
        case VK_CONTROL: return extended ? 0xe4U : 0xe0U;
        case VK_MENU: return extended ? 0xe6U : 0xe2U;
        default: break;
    }
    const auto key = std::ranges::find(hid_keys, virtual_key, &HidKey::virtual_key);
    if (key == std::end(hid_keys)) return std::nullopt;
    return key->usage;
}

std::vector<std::byte> repack_padded_nv12(
    const std::span<const std::byte> source,
    const std::uint32_t width,
    const std::uint32_t height,
    const std::uint32_t source_stride,
    const std::uint32_t source_luma_rows) {
    if (width == 0 || height == 0 || (width & 1U) != 0 ||
        (height & 1U) != 0 || source_stride < width ||
        source_luma_rows < height || source_luma_rows > height + 64U) {
        throw std::invalid_argument("invalid padded NV12 layout");
    }
    const auto y_bytes = static_cast<std::size_t>(source_stride) *
        source_luma_rows;
    const auto uv_bytes = static_cast<std::size_t>(source_stride) *
        (height / 2U);
    if (y_bytes > source.size() || uv_bytes > source.size() - y_bytes) {
        throw std::invalid_argument("padded NV12 source is undersized");
    }
    std::vector<std::byte> packed(
        static_cast<std::size_t>(width) * height * 3U / 2U);
    for (std::uint32_t row = 0; row < height; ++row) {
        std::copy_n(
            source.data() + static_cast<std::size_t>(row) * source_stride,
            width,
            packed.data() + static_cast<std::size_t>(row) * width);
    }
    const auto packed_uv = static_cast<std::size_t>(width) * height;
    for (std::uint32_t row = 0; row < height / 2U; ++row) {
        std::copy_n(
            source.data() + y_bytes +
                static_cast<std::size_t>(row) * source_stride,
            width,
            packed.data() + packed_uv +
                static_cast<std::size_t>(row) * width);
    }
    return packed;
}

class WindowsDesktopCaptureBackend::Impl {
public:
    explicit Impl(const bool follow) : follow_(follow) {
        if (!follow_) {
            open_duplication();
            return;
        }
        static_cast<void>(follow_input_desktop());
        enter_desktop(Clock::now());
    }

    void open_duplication() {
        duplication_.Reset();
        staging_.Reset();
        context_.Reset();
        device_.Reset();
        width_ = 0;
        height_ = 0;
        // The primary monitor may belong to an adapter other than the default.
        const auto primary = MonitorFromPoint({0, 0}, MONITOR_DEFAULTTOPRIMARY);
        ComPtr<IDXGIFactory1> factory;
        require_hresult(CreateDXGIFactory1(IID_PPV_ARGS(&factory)), "create DXGI factory");
        ComPtr<IDXGIAdapter1> adapter;
        ComPtr<IDXGIOutput> output;
        for (UINT index = 0; !output; ++index) {
            const auto adapter_status = factory->EnumAdapters1(index, &adapter);
            if (adapter_status == DXGI_ERROR_NOT_FOUND) break;
            require_hresult(adapter_status, "enumerate capture adapter");
            for (UINT screen = 0;; ++screen) {
                ComPtr<IDXGIOutput> candidate;
                const auto output_status = adapter->EnumOutputs(screen, &candidate);
                if (output_status == DXGI_ERROR_NOT_FOUND) break;
                require_hresult(output_status, "enumerate capture output");
                DXGI_OUTPUT_DESC description{};
                require_hresult(candidate->GetDesc(&description), "query capture output");
                if (description.AttachedToDesktop && description.Monitor == primary) {
                    if (description.Rotation != DXGI_MODE_ROTATION_IDENTITY)
                        throw std::runtime_error("Windows capture requires an unrotated primary display");
                    initial_width_ = description.DesktopCoordinates.right - description.DesktopCoordinates.left;
                    initial_height_ = description.DesktopCoordinates.bottom - description.DesktopCoordinates.top;
                    monitor_ = primary;
                    output = std::move(candidate);
                    break;
                }
            }
        }
        if (!output) throw std::runtime_error("Windows primary capture output not found");
        D3D_FEATURE_LEVEL feature_level{};
        require_hresult(
            D3D11CreateDevice(
                adapter.Get(), D3D_DRIVER_TYPE_UNKNOWN, nullptr,
                D3D11_CREATE_DEVICE_BGRA_SUPPORT, nullptr, 0,
                D3D11_SDK_VERSION, &device_, &feature_level, &context_),
            "D3D11CreateDevice");
        ComPtr<IDXGIOutput1> output1;
        require_hresult(output.As(&output1), "query IDXGIOutput1");
        require_hresult(
            output1->DuplicateOutput(device_.Get(), &duplication_),
            "duplicate desktop output");
    }

    std::optional<desktop::RawFrame> capture(
        const std::chrono::milliseconds timeout) {
        if (timeout < std::chrono::milliseconds::zero() ||
            timeout.count() > std::numeric_limits<DWORD>::max()) {
            throw std::invalid_argument("capture timeout exceeds Windows limit");
        }
        if (!follow_) return capture_once(timeout);
        try {
            auto frame = capture_once(timeout);
            // What follows a failure is a full frame.
            if (frame) failing_since_.reset();
            return frame;
        } catch (const std::runtime_error&) {
            // The display changes under the capture: its driver restarted, a
            // monitor went, the desktop is switching. Start over.
            const auto now = Clock::now();
            if (!failing_since_) failing_since_ = now;
            if (now - *failing_since_ > desktop_recovery_budget) throw;
            Sleep(static_cast<DWORD>(std::min<std::chrono::milliseconds::rep>(timeout.count(), 100)));
            try {
                enter_desktop(now);
            } catch (const std::runtime_error&) {
                // The next capture tries again.
            }
            return std::nullopt;
        }
    }

    std::optional<desktop::RawFrame> capture_once(
        const std::chrono::milliseconds timeout) {
        if (follow_) refresh_desktop();
        if (!duplication_) {
            // GDI: another desktop (Winlogon, UAC), or Default while the
            // duplication cannot be recreated yet.
            if (on_default_ && retry_.due(Clock::now()) && try_open_duplication()) force_full_ = true;
            if (!duplication_) {
                Sleep(static_cast<DWORD>(std::min<std::chrono::milliseconds::rep>(timeout.count(), 100)));
                return capture_initial_desktop();
            }
        }
        DXGI_OUTDUPL_FRAME_INFO frame_info{};
        ComPtr<IDXGIResource> resource;
        const auto acquired = duplication_->AcquireNextFrame(
            static_cast<UINT>(timeout.count()), &frame_info, &resource);
        if (FAILED(acquired) && acquired != DXGI_ERROR_WAIT_TIMEOUT && follow_) {
            // A desktop switch, a mode change, a full-screen app or a display
            // driver that restarted: move to the input desktop if it changed,
            // recreate, and send a full frame.
            static_cast<void>(follow_input_desktop());
            enter_desktop(Clock::now());
            return std::nullopt;
        }
        if (acquired == DXGI_ERROR_WAIT_TIMEOUT) {
            // An idle display may have no duplication update after admission
            // or after the duplication was recreated.
            if (frame_id_ != 0 && !force_full_) return std::nullopt;
            auto frame = capture_initial_desktop();
            force_full_ = false;
            return frame;
        }
        require_hresult(acquired, "acquire duplicated frame");
        try {
            if (frame_info.LastMouseUpdateTime.QuadPart != 0) {
                pointer_ = pointer_position(frame_info.PointerPosition.Position,
                    frame_info.PointerPosition.Visible != FALSE);
            }
            // A pointer-only acquisition does not change the exact BGRA base.
            if (width_ != 0 && frame_info.LastPresentTime.QuadPart == 0) {
                duplication_->ReleaseFrame();
                return std::nullopt;
            }
            ComPtr<ID3D11Texture2D> texture;
            require_hresult(resource.As(&texture), "query captured texture");
            D3D11_TEXTURE2D_DESC description{};
            texture->GetDesc(&description);
            if (description.Width == 0 || description.Height == 0 ||
                description.Width > 7680 || description.Height > 4320) {
                throw std::runtime_error("captured desktop dimensions exceed limit");
            }
            if (!staging_ || width_ != description.Width || height_ != description.Height) {
                description.Usage = D3D11_USAGE_STAGING;
                description.BindFlags = 0;
                description.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
                description.MiscFlags = 0;
                require_hresult(
                    device_->CreateTexture2D(&description, nullptr, &staging_),
                    "create capture staging texture");
                width_ = description.Width;
                height_ = description.Height;
            }
            context_->CopyResource(staging_.Get(), texture.Get());
            D3D11_MAPPED_SUBRESOURCE mapped{};
            require_hresult(
                context_->Map(staging_.Get(), 0, D3D11_MAP_READ, 0, &mapped),
                "map capture staging texture");
            const auto row_size = static_cast<std::size_t>(width_) * 4U;
            desktop::RawFrame frame{
                .frame_id = ++frame_id_,
                .captured_at_us = timestamp_us(),
                .width = width_,
                .height = height_,
                .row_stride = static_cast<std::uint32_t>(row_size),
                .bgra = std::vector<std::byte>(
                    row_size * static_cast<std::size_t>(height_)),
            };
            for (std::uint32_t row = 0; row < height_; ++row) {
                const auto* source = static_cast<const std::byte*>(mapped.pData) +
                                     static_cast<std::size_t>(mapped.RowPitch) * row;
                auto* destination = frame.bgra.data() + row_size * row;
                std::copy_n(source, row_size, destination);
            }
            context_->Unmap(staging_.Get(), 0);
            duplication_->ReleaseFrame();
            return frame;
        } catch (...) {
            duplication_->ReleaseFrame();
            throw;
        }
    }

    std::optional<desktop::VisualCursorPosition> separate_pointer() const noexcept { return pointer_; }
    HMONITOR captured_monitor() const noexcept { return monitor_.load(); }

private:
    using Clock = std::chrono::steady_clock;
    static constexpr auto desktop_check_interval = std::chrono::milliseconds{100};
    static constexpr auto desktop_recovery_budget = std::chrono::seconds{10};

    // Try once; GDI bridges a failure (see capture).
    bool try_open_duplication() {
        try {
            open_duplication();
            retry_.recovered();
            return true;
        } catch (const std::exception&) {
            duplication_.Reset();
            retry_.failed(Clock::now());
            measure_primary();  // may have been the reason
            return false;
        }
    }

    // What GDI captures.
    void measure_primary() {
        const auto primary = MonitorFromPoint({0, 0}, MONITOR_DEFAULTTOPRIMARY);
        MONITORINFO monitor{};
        monitor.cbSize = sizeof(monitor);
        if (!GetMonitorInfoW(primary, &monitor)) throw std::runtime_error("Windows primary display unavailable");
        initial_width_ = monitor.rcMonitor.right - monitor.rcMonitor.left;
        initial_height_ = monitor.rcMonitor.bottom - monitor.rcMonitor.top;
        monitor_ = primary;
    }

    // The thread is on a new desktop: Default gets a new duplication; any
    // other desktop is captured with GDI.
    void enter_desktop(const Clock::time_point now) {
        on_default_ = thread_desktop_name() == L"Default";
        duplication_.Reset();
        staging_.Reset();
        width_ = 0;
        height_ = 0;
        force_full_ = true;
        if (on_default_) {
            if (retry_.due(now)) static_cast<void>(try_open_duplication());
            else measure_primary();
        } else {
            retry_.recovered();
            measure_primary();
        }
    }

    // At most every 100 ms: compare the input desktop with this thread's, and
    // the primary monitor with the captured one (when another one becomes the
    // primary, the duplication of the old one may go on without an error).
    void refresh_desktop() {
        const auto now = Clock::now();
        if (now < next_desktop_check_) return;
        next_desktop_check_ = now + desktop_check_interval;
        bool moved{};
        try {
            moved = follow_input_desktop();
            follow_failed_since_.reset();
        } catch (const std::system_error&) {
            // The input desktop cannot be opened while a switch is under way:
            // keep the current one, for at most 10 s.
            if (!follow_failed_since_) follow_failed_since_ = now;
            if (now - *follow_failed_since_ > desktop_recovery_budget) throw;
            return;
        }
        if (moved || MonitorFromPoint({0, 0}, MONITOR_DEFAULTTOPRIMARY) != monitor_.load()) enter_desktop(now);
    }

    desktop::VisualCursorPosition pointer_position(const POINT position, const bool visible) const noexcept {
        return {
            .x = static_cast<std::uint32_t>(std::clamp(position.x, 0L, std::max(0L, initial_width_ - 1))),
            .y = static_cast<std::uint32_t>(std::clamp(position.y, 0L, std::max(0L, initial_height_ - 1))),
            .visible = visible,
        };
    }

    [[nodiscard]] desktop::RawFrame capture_initial_desktop() {
        const auto width = initial_width_;
        const auto height = initial_height_;
        if (width <= 0 || height <= 0 || width > 7680 || height > 4320)
            throw std::runtime_error("initial Windows desktop dimensions exceed limit");
        struct ScreenDc {
            HDC value{GetDC(nullptr)};
            ~ScreenDc() { if (value) ReleaseDC(nullptr, value); }
        } screen;
        if (!screen.value) throw std::runtime_error("open Windows desktop DC failed");
        struct MemoryDc {
            HDC value;
            ~MemoryDc() { if (value) DeleteDC(value); }
        } memory{CreateCompatibleDC(screen.value)};
        if (!memory.value) throw std::runtime_error("create Windows desktop capture DC failed");
        BITMAPINFO info{};
        info.bmiHeader.biSize = sizeof(info.bmiHeader);
        info.bmiHeader.biWidth = width;
        info.bmiHeader.biHeight = -height;
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        info.bmiHeader.biCompression = BI_RGB;
        void* pixels{};
        struct Bitmap {
            HBITMAP value;
            ~Bitmap() { if (value) DeleteObject(value); }
        } bitmap{CreateDIBSection(screen.value, &info, DIB_RGB_COLORS, &pixels, nullptr, 0)};
        if (!bitmap.value || !pixels) throw std::runtime_error("create initial desktop bitmap failed");
        auto old_bitmap = SelectObject(memory.value, bitmap.value);
        if (!old_bitmap || old_bitmap == HGDI_ERROR)
            throw std::runtime_error("select initial desktop bitmap failed");
        const auto copied = BitBlt(memory.value, 0, 0, width, height, screen.value, 0, 0, SRCCOPY | CAPTUREBLT);
        const auto flushed = GdiFlush();
        SelectObject(memory.value, old_bitmap);
        if (!copied || !flushed) throw std::runtime_error("copy initial Windows desktop failed");
        // BitBlt captures pixels only. The primary display starts at (0, 0).
        CURSORINFO cursor{};
        cursor.cbSize = sizeof(cursor);
        if (GetCursorInfo(&cursor)) {
            const auto point = cursor.ptScreenPos;
            const bool on_primary = point.x >= 0 && point.x < width && point.y >= 0 && point.y < height;
            pointer_ = pointer_position(point, on_primary && (cursor.flags & CURSOR_SHOWING) != 0);
        }
        const auto stride = static_cast<std::uint32_t>(width) * 4U;
        const auto size = static_cast<std::size_t>(stride) * static_cast<std::uint32_t>(height);
        const auto* begin = static_cast<const std::byte*>(pixels);
        return {++frame_id_, timestamp_us(), static_cast<std::uint32_t>(width),
                static_cast<std::uint32_t>(height), stride, {begin, begin + size}};
    }

    static std::uint64_t timestamp_us() {
        LARGE_INTEGER counter{};
        LARGE_INTEGER frequency{};
        QueryPerformanceCounter(&counter);
        QueryPerformanceFrequency(&frequency);
        return static_cast<std::uint64_t>(
            counter.QuadPart * 1000000LL / frequency.QuadPart);
    }

    ComPtr<ID3D11Device> device_;
    ComPtr<ID3D11DeviceContext> context_;
    ComPtr<IDXGIOutputDuplication> duplication_;
    ComPtr<ID3D11Texture2D> staging_;
    LONG initial_width_{};
    LONG initial_height_{};
    std::uint32_t width_{};
    std::uint32_t height_{};
    std::uint64_t frame_id_{};
    std::optional<desktop::VisualCursorPosition> pointer_;
    bool follow_{};
    bool on_default_{true};
    bool force_full_{};
    Clock::time_point next_desktop_check_{};
    DuplicationRetry retry_;
    std::optional<Clock::time_point> failing_since_;
    std::atomic<HMONITOR> monitor_{};
    std::optional<Clock::time_point> follow_failed_since_;
};

WindowsDesktopCaptureBackend::WindowsDesktopCaptureBackend(const bool follow_input_desktop)
    : impl_(std::make_unique<Impl>(follow_input_desktop)) {}

WindowsDesktopCaptureBackend::~WindowsDesktopCaptureBackend() = default;

std::optional<desktop::RawFrame> WindowsDesktopCaptureBackend::capture(
    const std::chrono::milliseconds timeout) {
    return impl_->capture(timeout);
}

std::optional<desktop::VisualCursorPosition>
WindowsDesktopCaptureBackend::separate_pointer() const noexcept {
    return impl_->separate_pointer();
}

HMONITOR WindowsDesktopCaptureBackend::captured_monitor() const noexcept {
    return impl_->captured_monitor();
}

class WindowsMediaFoundationH264Decoder::Impl {
public:
    Impl(ID3D11Device* device, const desktop::VideoCodec codec) : codec_(codec) {
        const auto com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (com == RPC_E_CHANGED_MODE) {
            throw std::runtime_error(
                "H.264 decoder thread uses an incompatible COM apartment");
        }
        require_hresult(com, "CoInitializeEx");
        com_initialized_ = true;
        try {
            if (!media_foundation_available())
                throw std::runtime_error("this Windows has no Media Foundation (Media Feature Pack)");
            require_hresult(
                MFStartup(MF_VERSION, MFSTARTUP_LITE), "MFStartup");
            media_foundation_started_ = true;
            if (device != nullptr) {
                require_hresult(
                    MFCreateDXGIDeviceManager(
                        &dxgi_reset_token_, &dxgi_manager_),
                    "create Media Foundation DXGI device manager");
                require_hresult(
                    dxgi_manager_->ResetDevice(device, dxgi_reset_token_),
                    "bind Direct3D device to Media Foundation");
            }
            create_transform();
        } catch (...) {
            shutdown();
            throw;
        }
    }

    ~Impl() { shutdown(); }

    std::optional<WindowsNv12Frame> submit(
        const desktop::VideoFrame& frame) {
        if (frame.codec != codec_ ||
            frame.frame_id == 0 || frame.captured_at_us == 0 ||
            frame.width == 0 || frame.height == 0 ||
            frame.width > desktop::maximum_video_width ||
            frame.height > desktop::maximum_video_height ||
            frame.encoded.empty() ||
            frame.encoded.size() > desktop::maximum_encoded_frame_size) {
            throw std::invalid_argument("invalid H.264 preview frame");
        }
        if (frame.width != width_ || frame.height != height_) {
            configure(frame.width, frame.height);
        }

        ComPtr<IMFSample> input;
        ComPtr<IMFMediaBuffer> input_buffer;
        require_hresult(MFCreateSample(&input), "create H.264 input sample");
        require_hresult(
            MFCreateMemoryBuffer(
                static_cast<DWORD>(frame.encoded.size()), &input_buffer),
            "create H.264 input buffer");
        BYTE* destination{};
        DWORD capacity{};
        require_hresult(
            input_buffer->Lock(&destination, &capacity, nullptr),
            "lock H.264 input buffer");
        if (capacity < frame.encoded.size()) {
            input_buffer->Unlock();
            throw std::runtime_error("H.264 input buffer is undersized");
        }
        std::copy(
            frame.encoded.begin(), frame.encoded.end(),
            reinterpret_cast<std::byte*>(destination));
        require_hresult(input_buffer->Unlock(), "unlock H.264 input buffer");
        require_hresult(
            input_buffer->SetCurrentLength(
                static_cast<DWORD>(frame.encoded.size())),
            "set H.264 input length");
        require_hresult(input->AddBuffer(input_buffer.Get()), "add H.264 input");
        // A time of its own for every input, not the capture's: it comes back
        // with the picture and tells which input that was. The host sends a
        // capture more than once.
        const auto sample_time = next_sample_time_;
        next_sample_time_ += sample_interval;
        require_hresult(input->SetSampleTime(sample_time), "set H.264 input time");
        auto input_result = decoder_->ProcessInput(0, input.Get(), 0);
        while (input_result == MF_E_NOTACCEPTING) {
            auto decoded = take_output();
            if (!decoded) {
                throw std::runtime_error(
                    "H.264 decoder rejected input without pending output");
            }
            ready_.push_back(std::move(*decoded));
            input_result = decoder_->ProcessInput(0, input.Get(), 0);
        }
        require_hresult(input_result, "decode H.264 input");
        pending_.push_back({
            .sample_time = sample_time,
            .frame = {
                .frame_id = frame.frame_id,
                .representation_epoch = frame.representation_epoch,
                .captured_at_us = frame.captured_at_us,
                .width = frame.width,
                .height = frame.height,
                .codec = frame.codec,
                .keyframe = frame.keyframe,
                .encoded = {},
            },
        });
        if (auto decoded = take_output()) {
            ready_.push_back(std::move(*decoded));
        }
        if (ready_.empty()) return std::nullopt;
        auto ready = std::move(ready_.front());
        ready_.pop_front();
        return ready;
    }

    WindowsH264QueueDepths queue_depths() const noexcept {
        return {
            .compressed_lineage = pending_.size(),
            .decoded_ready = ready_.size(),
            .low_latency_enabled = low_latency_enabled_,
            .d3d11_output_active = d3d11_output_active_,
        };
    }

    std::optional<WindowsNv12Frame> poll_nv12() {
        if (!ready_.empty()) {
            auto frame = std::move(ready_.front());
            ready_.pop_front();
            return frame;
        }
        if (pending_.empty()) return std::nullopt;
        return take_output();
    }

    std::optional<std::uint32_t> low_latency_readback() const {
        ComPtr<ICodecAPI> api;
        if (FAILED(decoder_->QueryInterface(IID_ICodecAPI,
                reinterpret_cast<void**>(api.GetAddressOf())))) return std::nullopt;
        VARIANT value{};
        const auto status = api->GetValue(&CODECAPI_AVLowLatencyMode, &value);
        std::optional<std::uint32_t> result;
        if (SUCCEEDED(status)) {
            if (value.vt == VT_UI4) result = value.ulVal;
            else if (value.vt == VT_BOOL) result = value.boolVal != VARIANT_FALSE ? 1U : 0U;
        }
        VariantClear(&value);
        return result;
    }

    void flush_representation() {
        require_hresult(
            decoder_->ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0),
            "flush H.264 representation");
        forget_inputs();
        require_hresult(
            decoder_->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0),
            "restart H.264 representation stream");
    }

private:
    // The first synchronous H.265 decoder Media Foundation lists (Microsoft's
    // HEVC Video Extensions); like the H.264 decoder, it uses the GPU through
    // the Direct3D manager when it has one.
    void create_listed_hevc_decoder() {
        MFT_REGISTER_TYPE_INFO input{MFMediaType_Video, MFVideoFormat_HEVC};
        MFT_REGISTER_TYPE_INFO output{MFMediaType_Video, MFVideoFormat_NV12};
        IMFActivate** activations{};
        UINT32 count{};
        require_hresult(
            MFTEnumEx(MFT_CATEGORY_VIDEO_DECODER,
                      MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_LOCALMFT | MFT_ENUM_FLAG_SORTANDFILTER,
                      &input, &output, &activations, &count),
            "list H.265 decoders");
        std::string errors;
        for (UINT32 index = 0; index < count; ++index) {
            ComPtr<IMFActivate> activation;
            activation.Attach(activations[index]);
            if (decoder_ != nullptr) continue;
            const auto activated = activation->ActivateObject(IID_PPV_ARGS(&decoder_));
            if (SUCCEEDED(activated)) {
                activation_ = activation;
            } else {
                decoder_.Reset();
                errors += " " + std::to_string(static_cast<unsigned long>(activated));
            }
        }
        CoTaskMemFree(activations);
        if (decoder_ == nullptr)
            throw std::runtime_error(count == 0 ? "no H.265 decoder is installed (HEVC Video Extensions)"
                                                : "no H.265 decoder could be started:" + errors);
    }

    void create_transform() {
        if (codec_ == desktop::VideoCodec::hevc) {
            create_listed_hevc_decoder();
        } else {
            require_hresult(
                CoCreateInstance(
                    CLSID_CMSH264DecoderMFT, nullptr, CLSCTX_INPROC_SERVER,
                    IID_PPV_ARGS(&decoder_)),
                "create Windows H.264 decoder");
        }
        if (dxgi_manager_ != nullptr) {
            require_hresult(
                decoder_->ProcessMessage(
                    MFT_MESSAGE_SET_D3D_MANAGER,
                    reinterpret_cast<ULONG_PTR>(dxgi_manager_.Get())),
                "set Media Foundation Direct3D manager");
        }
        ComPtr<ICodecAPI> codec_api;
        const auto queried = decoder_->QueryInterface(
            IID_ICodecAPI, reinterpret_cast<void**>(codec_api.GetAddressOf()));
        // The H.265 decoder (HEVC Video Extensions) has no ICodecAPI: its
        // low-latency switch is the MF_LOW_LATENCY attribute alone.
        if (codec_ == desktop::VideoCodec::h264 || SUCCEEDED(queried)) {
            require_hresult(queried, "query Windows video codec API");
            VARIANT low_latency{};
            low_latency.vt = VT_UI4;
            low_latency.ulVal = 1;
            require_hresult(
                codec_api->SetValue(&CODECAPI_AVLowLatencyMode, &low_latency),
                "enable Windows video decoder low latency");
        }
        ComPtr<IMFAttributes> attributes;
        const bool has_attributes = SUCCEEDED(decoder_->GetAttributes(&attributes));
        if (has_attributes) {
            require_hresult(
                attributes->SetUINT32(MF_LOW_LATENCY, TRUE),
                "set Windows video decoder low-latency attribute");
        } else if (codec_ == desktop::VideoCodec::hevc) {
            throw std::runtime_error("the H.265 decoder cannot be set to low latency");
        }
        low_latency_enabled_ = true;
    }

    void configure(
        const std::uint32_t width, const std::uint32_t height) {
        if (decoder_ != nullptr) {
            static_cast<void>(
                decoder_->ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0));
        }
        width_ = width;
        height_ = height;
        ComPtr<IMFMediaType> input_type;
        require_hresult(MFCreateMediaType(&input_type), "create H.264 media type");
        require_hresult(
            input_type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video),
            "set H.264 major type");
        require_hresult(
            input_type->SetGUID(MF_MT_SUBTYPE, codec_ == desktop::VideoCodec::hevc
                                                   ? MFVideoFormat_HEVC : MFVideoFormat_H264),
            "set video subtype");
        require_hresult(
            MFSetAttributeSize(input_type.Get(), MF_MT_FRAME_SIZE, width, height),
            "set H.264 frame size");
        require_hresult(
            input_type->SetUINT32(
                MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive),
            "set H.264 progressive mode");
        require_hresult(
            decoder_->SetInputType(0, input_type.Get(), 0),
            "set H.264 decoder input");
        select_nv12_output();
        require_hresult(
            decoder_->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0),
            "begin H.264 decoder streaming");
        require_hresult(
            decoder_->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0),
            "start H.264 decoder stream");
        forget_inputs();
    }

    // What was submitted so far is over: its pictures are dropped, also the
    // ones the decoder still hands out later.
    void forget_inputs() noexcept {
        pending_.clear();
        ready_.clear();
        first_sample_time_ = next_sample_time_;
    }

    void select_nv12_output() {
        for (DWORD index = 0;; ++index) {
            ComPtr<IMFMediaType> output_type;
            const auto result =
                decoder_->GetOutputAvailableType(0, index, &output_type);
            if (result == MF_E_NO_MORE_TYPES) break;
            require_hresult(result, "enumerate H.264 output types");
            GUID subtype{};
            if (SUCCEEDED(output_type->GetGUID(MF_MT_SUBTYPE, &subtype)) &&
                subtype == MFVideoFormat_NV12 &&
                SUCCEEDED(decoder_->SetOutputType(
                    0, output_type.Get(), 0))) {
                UINT32 stride{};
                nominal_range_ = 0;
                yuv_matrix_ = 0;
                static_cast<void>(output_type->GetUINT32(MF_MT_VIDEO_NOMINAL_RANGE, &nominal_range_));
                static_cast<void>(output_type->GetUINT32(MF_MT_YUV_MATRIX, &yuv_matrix_));
                if (SUCCEEDED(output_type->GetUINT32(
                        MF_MT_DEFAULT_STRIDE, &stride)) && stride != 0) {
                    output_stride_ = stride;
                } else {
                    LONG calculated{};
                    require_hresult(
                        MFGetStrideForBitmapInfoHeader(
                            MFVideoFormat_NV12.Data1, width_, &calculated),
                        "calculate NV12 output stride");
                    if (calculated <= 0) {
                        throw std::runtime_error(
                            "Windows H.264 decoder returned invalid NV12 stride");
                    }
                    output_stride_ = static_cast<std::uint32_t>(calculated);
                }
                return;
            }
        }
        throw std::runtime_error("Windows H.264 decoder has no NV12 output");
    }

    std::optional<WindowsNv12Frame> take_output() {
        for (int type_changes = 0; type_changes < 3;) {
            MFT_OUTPUT_STREAM_INFO stream_info{};
            require_hresult(
                decoder_->GetOutputStreamInfo(0, &stream_info),
                "read H.264 output requirements");
            ComPtr<IMFSample> supplied_sample;
            if ((stream_info.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES) == 0 &&
                (stream_info.dwFlags & MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES) == 0) {
                ComPtr<IMFMediaBuffer> output_buffer;
                require_hresult(
                    MFCreateSample(&supplied_sample),
                    "create H.264 output sample");
                require_hresult(
                    MFCreateMemoryBuffer(
                        std::max<DWORD>(
                            stream_info.cbSize,
                            width_ * height_ * 3U / 2U),
                        &output_buffer),
                    "create H.264 output buffer");
                require_hresult(
                    supplied_sample->AddBuffer(output_buffer.Get()),
                    "add H.264 output buffer");
            }
            MFT_OUTPUT_DATA_BUFFER output{
                .dwStreamID = 0,
                .pSample = supplied_sample.Get(),
                .dwStatus = 0,
                .pEvents = nullptr,
            };
            DWORD status{};
            const auto result = decoder_->ProcessOutput(
                0, 1, &output, &status);
            if (output.pEvents != nullptr) output.pEvents->Release();
            if (result == MF_E_TRANSFORM_STREAM_CHANGE) {
                ++type_changes;
                select_nv12_output();
                continue;
            }
            if (result == MF_E_TRANSFORM_NEED_MORE_INPUT) {
                return std::nullopt;
            }
            require_hresult(result, "decode H.264 output");
            ComPtr<IMFSample> decoded;
            if (output.pSample != nullptr) {
                if (output.pSample == supplied_sample.Get()) {
                    decoded = supplied_sample;
                } else {
                    decoded.Attach(output.pSample);
                }
            }
            if (decoded == nullptr) {
                throw std::runtime_error("H.264 decoder returned no sample");
            }
            LONGLONG output_time{};
            const bool timed = SUCCEEDED(decoded->GetSampleTime(&output_time));
            // From before a flush.
            if (timed && output_time < first_sample_time_) continue;
            if (pending_.empty()) {
                throw std::runtime_error(
                    "H.264 decoder output has no input lineage");
            }
            auto matched = pending_.begin();
            if (timed) {
                matched = std::ranges::find(pending_, output_time, &PendingInput::sample_time);
                if (matched == pending_.end()) {
                    throw std::runtime_error(
                        "H.264 decoder output timestamp has no input lineage");
                }
            }
            const auto frame = std::move(matched->frame);
            pending_.erase(pending_.begin(), std::next(matched));
            return copy_nv12(frame, decoded.Get());
        }
        throw std::runtime_error("H.264 decoder output type did not stabilize");
    }

    WindowsNv12Frame copy_nv12(
        const desktop::VideoFrame& frame, IMFSample* sample) {
        ComPtr<IMFMediaBuffer> buffer;
        require_hresult(
            sample->GetBufferByIndex(0, &buffer),
            "read Media Foundation NV12 buffer");
        ComPtr<IMFDXGIBuffer> dxgi_buffer;
        if (SUCCEEDED(buffer.As(&dxgi_buffer))) {
            ComPtr<ID3D11Texture2D> texture;
            require_hresult(
                dxgi_buffer->GetResource(IID_PPV_ARGS(&texture)),
                "read Media Foundation Direct3D texture");
            UINT subresource{};
            require_hresult(
                dxgi_buffer->GetSubresourceIndex(&subresource),
                "read Media Foundation Direct3D subresource");
            D3D11_TEXTURE2D_DESC description{};
            texture->GetDesc(&description);
            if (description.Format != DXGI_FORMAT_NV12 ||
                description.Width < width_ || description.Height < height_) {
                throw std::runtime_error(
                    "Media Foundation returned an invalid NV12 texture");
            }
            d3d11_output_active_ = true;
            return WindowsNv12Frame{
                .frame_id = frame.frame_id,
                .representation_epoch = frame.representation_epoch,
                .keyframe = frame.keyframe,
                .captured_at_us = frame.captured_at_us,
                .width = width_,
                .height = height_,
                .row_stride = 0,
                .nv12 = {},
                .d3d11_texture = std::move(texture),
                .d3d11_subresource = subresource,
                .nominal_range = nominal_range_,
                .yuv_matrix = yuv_matrix_,
            };
        }
        buffer.Reset();
        require_hresult(
            sample->ConvertToContiguousBuffer(&buffer),
            "read contiguous NV12 frame");
        BYTE* bytes{};
        DWORD length{};
        require_hresult(
            buffer->Lock(&bytes, nullptr, &length), "lock NV12 frame");
        const auto stride = output_stride_ == 0 ? width_ : output_stride_;
        auto source_luma_rows = height_;
        const auto twice_length = static_cast<std::uint64_t>(length) * 2U;
        const auto layout_denominator =
            static_cast<std::uint64_t>(stride) * 3U;
        if (layout_denominator != 0 &&
            twice_length % layout_denominator == 0) {
            const auto candidate = twice_length / layout_denominator;
            if (candidate >= height_ && candidate <= height_ + 64U) {
                source_luma_rows = static_cast<std::uint32_t>(candidate);
            }
        }
        const auto required = static_cast<std::size_t>(stride) *
            source_luma_rows +
            static_cast<std::size_t>(stride) * (height_ / 2U);
        if (length < required) {
            buffer->Unlock();
            throw std::runtime_error("decoded NV12 frame is undersized");
        }
        std::vector<std::byte> packed;
        try {
            packed = repack_padded_nv12(
                std::span{
                    reinterpret_cast<const std::byte*>(bytes),
                    static_cast<std::size_t>(length)},
                width_, height_, stride, source_luma_rows);
        } catch (...) {
            static_cast<void>(buffer->Unlock());
            throw;
        }
        WindowsNv12Frame result{
            .frame_id = frame.frame_id,
            .representation_epoch = frame.representation_epoch,
            .keyframe = frame.keyframe,
            .captured_at_us = frame.captured_at_us,
            .width = width_,
            .height = height_,
            .row_stride = width_,
            .nv12 = std::move(packed),
            .d3d11_texture = {},
            .d3d11_subresource = 0,
            .nominal_range = nominal_range_,
            .yuv_matrix = yuv_matrix_,
        };
        require_hresult(buffer->Unlock(), "unlock NV12 frame");
        return result;
    }

    void shutdown() noexcept {
        if (decoder_ != nullptr) {
            static_cast<void>(
                decoder_->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0));
            static_cast<void>(
                decoder_->ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0));
            decoder_.Reset();
        }
        if (activation_ != nullptr) {
            static_cast<void>(activation_->ShutdownObject());
            activation_.Reset();
        }
        if (media_foundation_started_) {
            MFShutdown();
            media_foundation_started_ = false;
        }
        if (com_initialized_) {
            CoUninitialize();
            com_initialized_ = false;
        }
    }

    desktop::VideoCodec codec_;
    ComPtr<IMFTransform> decoder_;
    // The listed (H.265) decoder came from an activation object, shut down last.
    ComPtr<IMFActivate> activation_;
    ComPtr<IMFDXGIDeviceManager> dxgi_manager_;
    UINT dxgi_reset_token_{};
    std::uint32_t width_{};
    std::uint32_t height_{};
    std::uint32_t output_stride_{};
    UINT32 nominal_range_{};
    UINT32 yuv_matrix_{};
    // Submitted and not returned yet, in order.
    struct PendingInput {
        LONGLONG sample_time{};
        desktop::VideoFrame frame;
    };
    std::deque<PendingInput> pending_;
    std::deque<WindowsNv12Frame> ready_;
    static constexpr LONGLONG sample_interval = 166'667;
    LONGLONG next_sample_time_{};
    // The first input since the last flush.
    LONGLONG first_sample_time_{};
    bool com_initialized_{};
    bool media_foundation_started_{};
    bool low_latency_enabled_{};
    bool d3d11_output_active_{};
};

WindowsMediaFoundationH264Decoder::WindowsMediaFoundationH264Decoder()
    : WindowsMediaFoundationH264Decoder(nullptr) {}
WindowsMediaFoundationH264Decoder::WindowsMediaFoundationH264Decoder(
    ID3D11Device* device)
    : WindowsMediaFoundationH264Decoder(device, desktop::VideoCodec::h264) {}
WindowsMediaFoundationH264Decoder::WindowsMediaFoundationH264Decoder(
    ID3D11Device* device, const desktop::VideoCodec codec)
    : impl_(std::make_unique<Impl>(device, codec)) {}
WindowsMediaFoundationH264Decoder::~WindowsMediaFoundationH264Decoder() = default;
desktop::RawFrame WindowsMediaFoundationH264Decoder::decode(
    const desktop::VideoFrame& frame) {
    auto decoded = submit(frame);
    if (!decoded) {
        throw std::runtime_error("H.264 decoder needs more input");
    }
    return std::move(*decoded);
}
std::optional<desktop::RawFrame>
WindowsMediaFoundationH264Decoder::submit(
    const desktop::VideoFrame& frame) {
    auto decoded = impl_->submit(frame);
    if (!decoded) return std::nullopt;
    desktop::RawFrame result{
        .frame_id = decoded->frame_id,
        .captured_at_us = decoded->captured_at_us,
        .width = decoded->width,
        .height = decoded->height,
        .row_stride = decoded->width * 4U,
        .bgra = std::vector<std::byte>(
            static_cast<std::size_t>(decoded->width) * decoded->height * 4U),
    };
    const auto* y_plane = reinterpret_cast<const BYTE*>(decoded->nv12.data());
    const auto* uv_plane = y_plane +
        static_cast<std::size_t>(decoded->row_stride) * decoded->height;
    const auto clamp_channel = [](const int value) {
        return static_cast<std::byte>(std::clamp(value, 0, 255));
    };
    for (std::uint32_t y = 0; y < decoded->height; ++y) {
        for (std::uint32_t x = 0; x < decoded->width; ++x) {
            const auto luma = static_cast<int>(
                y_plane[static_cast<std::size_t>(y) * decoded->row_stride + x]);
            const auto uv_offset =
                static_cast<std::size_t>(y / 2U) * decoded->row_stride +
                (x & ~1U);
            const auto u = static_cast<int>(uv_plane[uv_offset]) - 128;
            const auto v = static_cast<int>(uv_plane[uv_offset + 1U]) - 128;
            const auto c = std::max(0, luma - 16);
            const auto offset =
                (static_cast<std::size_t>(y) * decoded->width + x) * 4U;
            result.bgra[offset] =
                clamp_channel((298 * c + 516 * u + 128) >> 8);
            result.bgra[offset + 1U] =
                clamp_channel((298 * c - 100 * u - 208 * v + 128) >> 8);
            result.bgra[offset + 2U] =
                clamp_channel((298 * c + 409 * v + 128) >> 8);
            result.bgra[offset + 3U] = std::byte{0xff};
        }
    }
    return result;
}
std::optional<WindowsNv12Frame>
WindowsMediaFoundationH264Decoder::submit_nv12(
    const desktop::VideoFrame& frame) {
    return impl_->submit(frame);
}
void WindowsMediaFoundationH264Decoder::flush_representation() {
    impl_->flush_representation();
}
std::optional<WindowsNv12Frame>
WindowsMediaFoundationH264Decoder::poll_nv12() {
    return impl_->poll_nv12();
}
std::optional<std::uint32_t>
WindowsMediaFoundationH264Decoder::low_latency_readback() const {
    return impl_->low_latency_readback();
}
WindowsH264QueueDepths
WindowsMediaFoundationH264Decoder::queue_depths() const noexcept {
    return impl_->queue_depths();
}

std::wstring thread_desktop_name() {
    const HDESK current = GetThreadDesktop(GetCurrentThreadId());
    if (!current)
        throw std::system_error(static_cast<int>(GetLastError()), std::system_category(), "thread desktop unavailable");
    return desktop_object_name(current);
}

bool follow_input_desktop() {
    const HDESK input = OpenInputDesktop(0, FALSE, MAXIMUM_ALLOWED);
    if (!input)
        throw std::system_error(static_cast<int>(GetLastError()), std::system_category(), "input desktop unavailable");
    try {
        if (same_desktop_name(desktop_object_name(input), thread_desktop_name())) {
            CloseDesktop(input);
            return false;
        }
    } catch (...) {
        CloseDesktop(input);
        throw;
    }
    if (!SetThreadDesktop(input)) {
        const auto error = GetLastError();
        CloseDesktop(input);
        throw std::system_error(static_cast<int>(error), std::system_category(), "thread cannot follow the input desktop");
    }
    if (followed_desktop.value) static_cast<void>(CloseDesktop(followed_desktop.value));
    followed_desktop.value = input;
    return true;
}

bool input_desktop_is_default() noexcept {
    const HDESK input = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!input) return false;
    bool result = false;
    try {
        result = same_desktop_name(desktop_object_name(input), L"Default");
    } catch (...) {
        result = false;
    }
    CloseDesktop(input);
    return result;
}

WindowsInputBackend::WindowsInputBackend(const bool virtual_desktop, const bool follow)
    : virtual_desktop_(virtual_desktop),
      follow_(follow),
      following_([] { return follow_input_desktop(); },
                 [](INPUT& input) { return SendInput(1, &input, sizeof(input)) == 1; }) {}

bool WindowsInputBackend::deliver(INPUT input) {
    if (follow_) return following_.deliver(input, FollowingInput::Clock::now());
    if (SendInput(1, &input, sizeof(input)) != 1) throw std::runtime_error("SendInput failed");
    return true;
}

void WindowsInputBackend::raw_key(
    const std::uint32_t hid_usage, const bool pressed) {
    const auto keyboard = make_windows_raw_key_input(hid_usage, pressed);
    if (!keyboard) throw std::invalid_argument("unsupported HID keyboard usage");
    INPUT input{};
    input.type = INPUT_KEYBOARD;
    input.ki = *keyboard;
    static_cast<void>(deliver(input));
}

void WindowsInputBackend::text_commit(const std::string_view utf8) {
    const auto code_units = utf8_to_utf16(utf8);
    // Follows even for empty text; nothing is typed while unreachable.
    if (follow_ && !following_.reachable(FollowingInput::Clock::now())) return;
    for (const auto code_unit : code_units) {
        INPUT down{};
        down.type = INPUT_KEYBOARD;
        down.ki.wScan = code_unit;
        down.ki.dwFlags = KEYEVENTF_UNICODE;
        if (!deliver(down)) return;
        INPUT up = down;
        up.ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
        if (!deliver(up)) return;
    }
}

void WindowsInputBackend::pointer_move(
    const std::uint16_t normalized_x, const std::uint16_t normalized_y) {
    INPUT input{};
    input.type = INPUT_MOUSE;
    input.mi.dx = normalized_x;
    input.mi.dy = normalized_y;
    input.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE;
    if (virtual_desktop_) input.mi.dwFlags |= MOUSEEVENTF_VIRTUALDESK;
    static_cast<void>(deliver(input));
}

void WindowsInputBackend::pointer_button(
    const std::uint8_t button, const bool pressed) {
    DWORD down{};
    DWORD up{};
    switch (button) {
        case 1: down = MOUSEEVENTF_LEFTDOWN; up = MOUSEEVENTF_LEFTUP; break;
        case 2: down = MOUSEEVENTF_RIGHTDOWN; up = MOUSEEVENTF_RIGHTUP; break;
        case 3: down = MOUSEEVENTF_MIDDLEDOWN; up = MOUSEEVENTF_MIDDLEUP; break;
        default: throw std::invalid_argument("unsupported pointer button");
    }
    INPUT input{};
    input.type = INPUT_MOUSE;
    input.mi.dwFlags = pressed ? down : up;
    static_cast<void>(deliver(input));
}

void WindowsInputBackend::pointer_wheel(
    const std::int32_t delta, const bool horizontal) {
    if (delta == 0) {
        throw std::invalid_argument("pointer wheel delta is zero");
    }
    INPUT input{};
    input.type = INPUT_MOUSE;
    input.mi.mouseData = static_cast<DWORD>(delta);
    input.mi.dwFlags = horizontal ? MOUSEEVENTF_HWHEEL : MOUSEEVENTF_WHEEL;
    static_cast<void>(deliver(input));
}

std::string WindowsClipboardBackend::read_utf8_text() {
    return read_available_utf8_text().value_or(std::string{});
}

std::uint64_t WindowsClipboardBackend::change_token() const {
    return GetClipboardSequenceNumber();
}

void put_session_first() noexcept {
    const auto self = GetCurrentProcess();
    const auto now = GetPriorityClass(self);
    if (now == HIGH_PRIORITY_CLASS || now == REALTIME_PRIORITY_CLASS) return;
    if (!SetPriorityClass(self, ABOVE_NORMAL_PRIORITY_CLASS))
        debug_log("Windows did not put the session ahead of other programs (error " + std::to_string(GetLastError()) + ")");
}

std::string windows_clipboard_refusal() {
    LPWSTR answer{};
    DWORD size{};
    if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSSessionInfoEx, &answer, &size)) {
        const auto* session = reinterpret_cast<const WTSINFOEXW*>(answer);
        const bool locked = size >= sizeof(*session) && session->Level == 1 &&
            session->Data.WTSInfoExLevel1.SessionFlags == WTS_SESSIONSTATE_LOCK;
        WTSFreeMemory(answer);
        if (locked) return "the screen is locked";
    }
    std::string program = "another program";
    DWORD process{};
    const auto window = GetOpenClipboardWindow(); // None when it was opened without one.
    if (window != nullptr) static_cast<void>(GetWindowThreadProcessId(window, &process));
    if (process == 0) return program + " has it open";
    if (const auto handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process)) {
        wchar_t path[MAX_PATH]{};
        DWORD length = MAX_PATH;
        if (QueryFullProcessImageNameW(handle, 0, path, &length)) {
            const std::wstring_view full(path, length);
            program = utf16_to_utf8(std::wstring(full.substr(full.find_last_of(L'\\') + 1U)));
        }
        CloseHandle(handle);
    }
    return program + " has it open";
}

std::optional<std::string> WindowsClipboardBackend::read_available_utf8_text() {
    if (!OpenClipboard(nullptr)) {
        throw std::runtime_error("OpenClipboard failed (error " + std::to_string(GetLastError()) + ")");
    }
    try {
        const auto excluded=RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing");
        if(IsClipboardFormatAvailable(CF_HDROP) || (excluded && IsClipboardFormatAvailable(excluded))){
            CloseClipboard();return std::nullopt;
        }
        const auto handle = GetClipboardData(CF_UNICODETEXT);
        if (handle == nullptr) {
            CloseClipboard();
            return std::nullopt;
        }
        const auto bytes=GlobalSize(handle);
        if(bytes>(desktop::maximum_clipboard_text_size+1)*sizeof(wchar_t))
            throw std::length_error("clipboard text longer than shared"); // Not worth a retry.
        if(bytes<sizeof(wchar_t) || bytes%sizeof(wchar_t))
            throw std::runtime_error("clipboard text allocation outside bounds");
        const auto* text = static_cast<const wchar_t*>(GlobalLock(handle));
        if (text == nullptr) {
            throw std::runtime_error("GlobalLock clipboard data failed");
        }
        const auto count=bytes/sizeof(wchar_t);
        const auto end=std::find(text,text+count,L'\0');
        if(end==text+count){GlobalUnlock(handle);throw std::runtime_error("unterminated clipboard text");}
        const std::wstring value(text,end);
        GlobalUnlock(handle);
        CloseClipboard();
        return utf16_to_utf8(value);
    } catch (...) {
        CloseClipboard();
        throw;
    }
}

void WindowsClipboardBackend::write_utf8_text(const std::string_view text) {
    if(!owner_ || !IsWindow(static_cast<HWND>(owner_)) || text.size()>desktop::maximum_clipboard_text_size ||
       !desktop::valid_utf8(text) || text.find('\0')!=std::string_view::npos)
        throw std::invalid_argument("clipboard requires valid owner and bounded UTF-8 text");
    const auto wide = utf8_to_utf16(text);
    const auto bytes = (wide.size() + 1U) * sizeof(wchar_t);
    const auto handle = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (handle == nullptr) {
        throw std::runtime_error("GlobalAlloc clipboard data failed");
    }
    auto* destination = static_cast<wchar_t*>(GlobalLock(handle));
    if (destination == nullptr) {
        GlobalFree(handle);
        throw std::runtime_error("GlobalLock clipboard data failed");
    }
    std::copy(wide.begin(), wide.end(), destination);
    destination[wide.size()] = L'\0';
    GlobalUnlock(handle);
    if (!OpenClipboard(static_cast<HWND>(owner_))) {
        const auto error = GetLastError();
        GlobalFree(handle);
        throw std::runtime_error("OpenClipboard failed (error " + std::to_string(error) + ")");
    }
    if (!EmptyClipboard() || SetClipboardData(CF_UNICODETEXT, handle) == nullptr) {
        CloseClipboard();
        GlobalFree(handle);
        throw std::runtime_error("SetClipboardData failed");
    }
    CloseClipboard();
}

WindowsClipboardOwner::WindowsClipboardOwner() {
    std::promise<HWND> created;
    auto result = created.get_future();
    thread_ = std::thread([created = std::move(created)]() mutable {
        const HWND window = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr,
                                            GetModuleHandleW(nullptr), nullptr);
        created.set_value(window);
        if (window == nullptr) return;
        MSG message{};
        while (GetMessageW(&message, nullptr, 0, 0) > 0) {
            if (message.hwnd == window && message.message == WM_CLOSE) break;
            DispatchMessageW(&message);
        }
        DestroyWindow(window);
    });
    window_ = result.get();
    if (window_ == nullptr) {
        thread_.join();
        throw std::runtime_error("create clipboard owner window failed");
    }
}

WindowsClipboardOwner::~WindowsClipboardOwner() {
    PostMessageW(static_cast<HWND>(window_), WM_CLOSE, 0, 0);
    thread_.join();
}

desktop::DesktopPermissionStatus WindowsDesktopPermissionBackend::status() const {
    return {
        .capture = desktop::PermissionState::granted,
        .input = desktop::PermissionState::granted,
    };
}

void WindowsDesktopPermissionBackend::request_capture() {}
void WindowsDesktopPermissionBackend::request_input() {}

bool media_foundation_available() noexcept {
    // The programs load mfplat.dll late (System32Only.cmake). A call into it
    // where it is missing ends them, past every catch: whoever is about to
    // make the first one asks here before. It stays loaded.
    static const bool available = LoadLibraryExW(L"mfplat.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32) != nullptr;
    return available;
}

WindowsH264Capabilities probe_h264_capabilities() {
    if (!media_foundation_available()) return {};
    require_hresult(MFStartup(MF_VERSION, MFSTARTUP_LITE), "MFStartup");
    const WindowsH264Capabilities result{
        .hardware_encoder = has_hardware_transform(MFT_CATEGORY_VIDEO_ENCODER),
        .hardware_decoder = has_hardware_transform(MFT_CATEGORY_VIDEO_DECODER),
    };
    MFShutdown();
    return result;
}


bool windows_video_decoder_available(const desktop::VideoCodec codec) noexcept {
    if (!media_foundation_available()) return false;
    if (codec == desktop::VideoCodec::h264) return true;  // part of it
    const auto com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool uninitialize = SUCCEEDED(com);
    MFT_REGISTER_TYPE_INFO input{MFMediaType_Video, MFVideoFormat_HEVC};
    MFT_REGISTER_TYPE_INFO output{MFMediaType_Video, MFVideoFormat_NV12};
    IMFActivate** activations{};
    UINT32 count{};
    const bool listed =
        SUCCEEDED(MFTEnumEx(MFT_CATEGORY_VIDEO_DECODER,
                            MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_LOCALMFT | MFT_ENUM_FLAG_SORTANDFILTER,
                            &input, &output, &activations, &count));
    if (listed) {
        for (UINT32 index = 0; index < count; ++index) activations[index]->Release();
        CoTaskMemFree(activations);
    }
    if (uninitialize) CoUninitialize();
    return listed && count > 0;
}
}  // namespace rwn::platform::windows

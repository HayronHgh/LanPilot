#pragma once

#include "rwn/desktop/desktop.hpp"

#include <d3d11.h>
#include <wrl/client.h>

#include <algorithm>
#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <thread>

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
// Whether the input desktop is the interactive Default desktop. False on the
// lock screen or another secure desktop (Winlogon, UAC), and when the input
// desktop cannot be opened or named.
[[nodiscard]] bool input_desktop_is_default() noexcept;

// Task 9 fix M4: how the input thread follows the input desktop. It checks
// (follow_input_desktop) at most every 100 ms. While a check or a send
// fails (a desktop switch under way), events are dropped, one at a time,
// rather than ending the session; only 10 s of failures end it, as for
// capture. The failure run ends only when an event is delivered (N1): a
// successful check while every send still fails does not restart it. Not
// thread-safe: one per input thread.
class InputDesktopFollower {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr auto check_interval = std::chrono::milliseconds{100};
    static constexpr auto failure_budget = std::chrono::seconds{10};

    // Before one event. True to send it, false to drop it. Rethrows the
    // check's std::system_error once failures have lasted over the budget.
    template <class Follow>
    [[nodiscard]] bool before_event(const Clock::time_point now, Follow&& follow) {
        if (next_check_ && now < *next_check_) return reachable_;
        next_check_ = now + check_interval;
        try {
            static_cast<void>(follow());
        } catch (const std::system_error&) {
            reachable_ = false;
            if (!failed_since_) failed_since_ = now;
            if (now - *failed_since_ > failure_budget) throw;
            return false;
        }
        reachable_ = true;
        return true;
    }

    // An event was delivered: the failure run (if any) is over.
    void after_send_succeeded() noexcept { failed_since_.reset(); }

    // A send failed: the desktop may have switched since the last check.
    // The event is dropped and the next one checks again. Throws
    // std::system_error once failures have lasted over the budget.
    void after_send_failed(const Clock::time_point now) {
        next_check_.reset();
        if (!failed_since_) failed_since_ = now;
        if (now - *failed_since_ > failure_budget)
            throw std::system_error(std::make_error_code(std::errc::permission_denied),
                                    "input cannot reach the input desktop");
    }

private:
    std::optional<Clock::time_point> next_check_;
    std::optional<Clock::time_point> failed_since_;
    bool reachable_{};
};

// Task 9 fix N2: presses delivered and not yet released, each kept as the
// release that undoes it, so a desktop switch never leaves a key or button
// held (Ctrl stuck on the lock screen). At most `maximum` entries.
class HeldInputs {
public:
    static constexpr std::size_t maximum = 256;
    enum class Kind { press, release, other };

    [[nodiscard]] static Kind kind(const INPUT& event) noexcept {
        if (event.type == INPUT_KEYBOARD)
            return (event.ki.dwFlags & KEYEVENTF_KEYUP) != 0 ? Kind::release : Kind::press;
        if (event.type != INPUT_MOUSE) return Kind::other;
        if ((event.mi.dwFlags & (MOUSEEVENTF_LEFTUP | MOUSEEVENTF_RIGHTUP | MOUSEEVENTF_MIDDLEUP)) != 0)
            return Kind::release;
        if ((event.mi.dwFlags & (MOUSEEVENTF_LEFTDOWN | MOUSEEVENTF_RIGHTDOWN | MOUSEEVENTF_MIDDLEDOWN)) != 0)
            return Kind::press;
        return Kind::other;
    }

    // An event was delivered: remember a press, forget what a release undoes.
    void delivered(const INPUT& event) {
        const auto which = kind(event);
        if (which == Kind::other) return;
        const auto release = which == Kind::press ? release_of(event) : event;
        const auto found = std::find_if(held_.begin(), held_.end(),
                                        [&](const INPUT& held) { return same(held, release); });
        if (which == Kind::release) {
            if (found != held_.end()) held_.erase(found);
        } else if (found == held_.end() && held_.size() < maximum) {
            held_.push_back(release);
        }
    }
    // Keeps a release that could not be delivered.
    void keep(const INPUT& release) {
        if (held_.size() < maximum) held_.push_back(release);
    }
    // Every release still owed, oldest first; none is held afterwards.
    [[nodiscard]] std::vector<INPUT> take() { return std::exchange(held_, {}); }
    [[nodiscard]] std::size_t size() const noexcept { return held_.size(); }

private:
    [[nodiscard]] static INPUT release_of(const INPUT& press) noexcept {
        INPUT release{};
        release.type = press.type;
        if (press.type == INPUT_KEYBOARD) {
            release.ki = press.ki;
            release.ki.dwFlags |= KEYEVENTF_KEYUP;
            release.ki.time = 0;
            return release;
        }
        const auto down = press.mi.dwFlags;
        release.mi.dwFlags = (down & MOUSEEVENTF_LEFTDOWN) != 0    ? MOUSEEVENTF_LEFTUP
                             : (down & MOUSEEVENTF_RIGHTDOWN) != 0 ? MOUSEEVENTF_RIGHTUP
                                                                   : MOUSEEVENTF_MIDDLEUP;
        return release;
    }
    [[nodiscard]] static bool same(const INPUT& a, const INPUT& b) noexcept {
        if (a.type != b.type) return false;
        if (a.type == INPUT_KEYBOARD)
            return a.ki.wVk == b.ki.wVk && a.ki.wScan == b.ki.wScan && a.ki.dwFlags == b.ki.dwFlags;
        return a.mi.dwFlags == b.mi.dwFlags;
    }
    std::vector<INPUT> held_;
};

// How WindowsInputBackend delivers one event while following the input
// desktop (M4, N1, N2). `follow` is follow_input_desktop (true: the thread
// moved), `send` is one SendInput (true: delivered). While the input desktop
// cannot be reached a press or a move is dropped, but a release is still
// sent, and one that fails is kept. After a check that moved the thread, or
// that succeeds while a release is owed, everything held is released first.
class FollowingInput {
public:
    using Clock = InputDesktopFollower::Clock;
    FollowingInput(std::function<bool()> follow, std::function<bool(INPUT&)> send)
        : follow_(std::move(follow)), send_(std::move(send)) {}

    // Follows the input desktop (at most every 100 ms). False while it
    // cannot be reached. Throws std::system_error past the failure budget.
    [[nodiscard]] bool reachable(const Clock::time_point now) {
        bool checked = false;
        bool moved = false;
        const bool reached = follower_.before_event(now, [&] {
            checked = true;
            moved = follow_();
            return moved;
        });
        if (reached && checked && (moved || release_owed_)) release_held();
        return reached;
    }

    // One event. True when it was delivered.
    [[nodiscard]] bool deliver(INPUT event, const Clock::time_point now) {
        const auto which = HeldInputs::kind(event);
        if (!reachable(now) && which != HeldInputs::Kind::release) return false;
        if (send_(event)) {
            held_.delivered(event);
            follower_.after_send_succeeded();
            return true;
        }
        if (which == HeldInputs::Kind::release) release_owed_ = true;
        follower_.after_send_failed(now);
        return false;
    }

    [[nodiscard]] std::size_t held() const noexcept { return held_.size(); }

private:
    void release_held() {
        release_owed_ = false;
        for (auto release : held_.take()) {
            const auto kept = release;
            if (!send_(release)) {
                held_.keep(kept);
                release_owed_ = true;
            }
        }
    }

    std::function<bool()> follow_;
    std::function<bool(INPUT&)> send_;
    InputDesktopFollower follower_;
    HeldInputs held_;
    bool release_owed_{};
};

// When a desktop duplication that was lost is made again; GDI shows the
// screen until then. At first at every capture, because a mode change or a
// desktop switch is over within a second. After 10 s only every 2 s: each try
// costs a Direct3D device, and what keeps it away may last (a display driver
// being updated, a monitor turned to portrait).
class DuplicationRetry {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr std::chrono::seconds eager{10};
    static constexpr std::chrono::seconds patient_interval{2};

    [[nodiscard]] bool due(const Clock::time_point now) const noexcept { return !next_ || now >= *next_; }
    void failed(const Clock::time_point now) noexcept {
        if (!since_) since_ = now;
        next_ = now - *since_ < eager ? now : now + patient_interval;
    }
    void recovered() noexcept {
        since_.reset();
        next_.reset();
    }

private:
    std::optional<Clock::time_point> since_;
    std::optional<Clock::time_point> next_;
};

class WindowsDesktopCaptureBackend final : public desktop::CaptureBackend {
public:
    // With follow_input_desktop, every capture first checks (at most every
    // 100 ms) whether the input desktop changed; on a change the capturing
    // thread moves to it and the duplication is recreated. A duplication that
    // was lost or failed (a mode change, a full-screen app, a display driver
    // that restarted) is handled the same way. A desktop other than Default
    // (Winlogon, UAC) is captured with GDI BitBlt; on Default, GDI also
    // bridges a duplication that cannot be recreated yet (DuplicationRetry).
    // Only a display that gave no picture at all for 10 s is an error.
    explicit WindowsDesktopCaptureBackend(bool follow_input_desktop = false);
    ~WindowsDesktopCaptureBackend() override;
    WindowsDesktopCaptureBackend(const WindowsDesktopCaptureBackend&) = delete;
    WindowsDesktopCaptureBackend& operator=(const WindowsDesktopCaptureBackend&) = delete;

    [[nodiscard]] std::optional<desktop::RawFrame> capture(
        std::chrono::milliseconds timeout) override;
    // The latest separate DXGI pointer on the captured primary output.
    [[nodiscard]] std::optional<desktop::VisualCursorPosition> separate_pointer() const noexcept;
    // The monitor in the pictures. Any thread.
    [[nodiscard]] HMONITOR captured_monitor() const noexcept;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

class WindowsMediaFoundationH264Decoder final
    : public desktop::VideoDecoder {
public:
    WindowsMediaFoundationH264Decoder();
    explicit WindowsMediaFoundationH264Decoder(ID3D11Device* device);
    // hevc uses the H.265 decoder Media Foundation lists (the HEVC Video
    // Extensions); throws std::runtime_error when there is none. A frame of
    // the other codec is refused with std::invalid_argument.
    WindowsMediaFoundationH264Decoder(ID3D11Device* device, desktop::VideoCodec codec);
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
    // With follow_input_desktop, events first move the calling thread to the
    // input desktop when that changed (FollowingInput: at most every
    // 100 ms), so input reaches the lock screen; during a switch presses are
    // dropped but releases are not, whatever is held is released after it,
    // and only 10 s of failures end the session.
    explicit WindowsInputBackend(bool virtual_desktop = true, bool follow_input_desktop = false);
    void raw_key(std::uint32_t hid_usage, bool pressed) override;
    void text_commit(std::string_view utf8) override;
    void pointer_move(std::uint16_t normalized_x, std::uint16_t normalized_y) override;
    void pointer_button(std::uint8_t button, bool pressed) override;
    void pointer_wheel(std::int32_t delta, bool horizontal) override;
private:
    // True when delivered; without following, a failure throws.
    bool deliver(INPUT input);
    bool virtual_desktop_;
    bool follow_;
    FollowingInput following_;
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

// For a program that carries a session: goes ahead of ordinary programs, so
// that pictures, input and the connection go on while another program keeps
// every processor busy. One step only: Windows' own work and sound stay ahead.
// A program that was started higher stays there.
void put_session_first() noexcept;

// Why no clipboard can be opened now, for a log: "the screen is locked", or the
// program that has it open. Never what is on it.
[[nodiscard]] std::string windows_clipboard_refusal();

// A hidden window that can own the clipboard, for a program with no window of
// its own. Its thread answers the messages Windows sends to the owner, so
// another program's copy never waits for this one.
class WindowsClipboardOwner {
public:
    WindowsClipboardOwner();
    ~WindowsClipboardOwner();
    WindowsClipboardOwner(const WindowsClipboardOwner&) = delete;
    WindowsClipboardOwner& operator=(const WindowsClipboardOwner&) = delete;
    [[nodiscard]] void* window() const noexcept { return window_; }
private:
    void* window_{};
    std::thread thread_;
};

class WindowsDesktopPermissionBackend final : public desktop::DesktopPermissionBackend {
public:
    [[nodiscard]] desktop::DesktopPermissionStatus status() const override;
    void request_capture() override;
    void request_input() override;
};

// Whether this Windows has Media Foundation: the N and KN editions only with
// their Media Feature Pack, a Windows Server only with the feature of that
// name. Without it there is no video, and the picture goes as exact pixels.
[[nodiscard]] bool media_foundation_available() noexcept;

struct WindowsH264Capabilities {
    bool hardware_encoder{};
    bool hardware_decoder{};
};

[[nodiscard]] WindowsH264Capabilities probe_h264_capabilities();
// Whether Media Foundation lists a decoder for `codec` (NV12 out).
[[nodiscard]] bool windows_video_decoder_available(desktop::VideoCodec codec) noexcept;

}  // namespace rwn::platform::windows

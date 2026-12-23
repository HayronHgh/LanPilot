#pragma once

// The two ends of the desktop sound channel (fixed 20 ms PCM frames over
// TLS), without the operating system or the socket: how sending outlives a
// lost output device, and how playing stays close to live after the network
// or the computer paused.

#include "rwn/audio/audio.hpp"

#include <chrono>
#include <condition_variable>
#include <deque>
#include <exception>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>

namespace rwn::audio {

// How long one frame may wait for the socket. Not a latency target: a write
// that fails ends the sound for the whole session, so only a dead connection
// may reach it: the same 20 s as the picture and the input
// (transport::connection_stall_limit). What the device captured meanwhile is
// dropped by the device.
inline constexpr std::chrono::milliseconds desktop_pcm_io_timeout{20'000};

// Captures from `open()` and hands every frame to `write` until `stopped()`.
// A capture that fails (no output device, the default one changed or was
// unplugged) is closed and opened again after `retry`; each new reason is
// reported once. What `write` throws ends the stream.
template <class Open, class Write, class Stopped, class Report>
void stream_desktop_pcm(Open&& open, Write&& write, Stopped&& stopped, Report&& report,
                        const std::chrono::milliseconds retry = std::chrono::seconds{1}) {
    decltype(open()) capture{};
    std::string reported;
    while (!stopped()) {
        std::optional<CapturedPcmFrame> frame;
        try {
            if (!capture) capture = open();
            frame = capture->capture(std::chrono::milliseconds{40});
        } catch (const std::exception& error) {
            capture.reset();
            if (reported != error.what()) {
                reported = error.what();
                report(std::string_view(reported));
            }
            const auto until = std::chrono::steady_clock::now() + retry;
            while (!stopped() && std::chrono::steady_clock::now() < until)
                std::this_thread::sleep_for(std::chrono::milliseconds{10});
            continue;
        }
        if (!frame) continue;
        reported.clear();
        write(frame->frame);
    }
}

// Between the socket and the speaker. It waits for `prebuffer` frames before
// a sound starts, so that ordinary jitter does not break it up, and keeps at
// most `limit`: past that the oldest go, down to `prebuffer`, so that sound
// held up on the way is skipped instead of played late from then on.
class PcmPlayoutQueue {
public:
    static constexpr std::size_t prebuffer = 3;   // 60 ms
    static constexpr std::size_t limit = 12;      // 240 ms

    void push(PcmFrame frame) {
        {
            std::lock_guard lock(mutex_);
            frames_.push_back(std::move(frame));
            if (frames_.size() > limit)
                while (frames_.size() > prebuffer) {
                    frames_.pop_front();
                    ++dropped_;
                }
            if (frames_.size() >= prebuffer) started_ = true;
        }
        ready_.notify_one();
    }

    // The next frame to play, or none within `timeout`. A sound shorter than
    // the prebuffer plays once nothing more came for `timeout`.
    [[nodiscard]] std::optional<PcmFrame> pop(const std::chrono::milliseconds timeout) {
        std::unique_lock lock(mutex_);
        static_cast<void>(ready_.wait_for(lock, timeout, [&] { return closed_ || (started_ && !frames_.empty()); }));
        if (closed_ || frames_.empty()) {
            started_ = false;
            return std::nullopt;
        }
        started_ = true;
        auto frame = std::move(frames_.front());
        frames_.pop_front();
        return frame;
    }

    void close() {
        {
            std::lock_guard lock(mutex_);
            closed_ = true;
        }
        ready_.notify_all();
    }

    [[nodiscard]] std::uint64_t dropped() const {
        std::lock_guard lock(mutex_);
        return dropped_;
    }

private:
    mutable std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<PcmFrame> frames_;
    std::uint64_t dropped_{};
    bool started_{};
    bool closed_{};
};

// Plays what `queue` holds until `stopped()`. A speaker that fails is opened
// again after `retry`; meanwhile the sound is dropped, not kept.
template <class Open, class Stopped, class Report>
std::uint64_t play_desktop_pcm(PcmPlayoutQueue& queue, Open&& open, Stopped&& stopped, Report&& report,
                               const std::chrono::milliseconds retry = std::chrono::seconds{1}) {
    decltype(open()) playback{};
    std::string reported;
    std::uint64_t played{};
    auto open_after = std::chrono::steady_clock::time_point{};
    while (!stopped()) {
        const auto frame = queue.pop(std::chrono::milliseconds{100});
        if (!frame || (!playback && std::chrono::steady_clock::now() < open_after)) continue;
        try {
            if (!playback) playback = open();
            playback->play(*frame, std::chrono::milliseconds{200});
            reported.clear();
            ++played;
        } catch (const std::exception& error) {
            playback.reset();
            open_after = std::chrono::steady_clock::now() + retry;
            if (reported != error.what()) {
                reported = error.what();
                report(std::string_view(reported));
            }
        }
    }
    return played;
}

}  // namespace rwn::audio

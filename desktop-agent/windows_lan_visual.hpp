#pragma once

// What the Windows host sends on the visual channel, free of sockets and
// capture so that it can be tested with synthetic frames.
//
// The representation policy is the one both hosts share,
// rwn::desktop::HybridVisualController (desktop/hybrid_visual.hpp): H.264
// while the screen moves, a full exact snapshot once it has been quiet, exact
// RAW_RECT transactions for small changes after that, and back to video
// (STATE_RESET + IDR, then a cooldown) for a large change. The Windows parts
// are thin:
//  - the exact source is a CPU tile diff of the DXGI captures
//    (desktop::CpuHybridExactSource: the Mac analyzer's tiles, ratio, merge
//    and limits);
//  - the video producer is the Media Foundation encoder, called on the visual
//    loop itself (WindowsHybridVideo), paced to the frame-rate cap, with the
//    Mac's tail repeats after the last change. It is made on a thread of its
//    own: until it is there, a Viewer that takes patches gets the picture as
//    those;
//  - Windows tuning is HybridVisualPolicy values (windows_hybrid_policy).
//
// Without H.264 (an older Viewer, a Viewer that declined, or no encoder) the
// same controller runs exact-only, as the Mac's exact-only mode: a snapshot,
// then RAW_RECT transactions, every one acknowledged. An encoder that cannot
// start or fails switches the session to exact-only; that never ends it.

#include "rwn/desktop/desktop.hpp"
#include "rwn/desktop/activity_mode.hpp"
#include "rwn/desktop/hybrid_visual.hpp"

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace rwn::preview {

using VisualClock = std::chrono::steady_clock;

// Makes the H.264 encoder for a surface. Returning null or throwing means no
// encoder: the session continues exact-only.
using WindowsVideoEncoderFactory =
    std::function<std::unique_ptr<desktop::VideoEncoder>(const desktop::VideoSettings&)>;
class EncoderThreads;

// What a Windows host offers the Viewer: H.264 always, H.265 when it has a
// hardware H.265 encoder. exact_restore is not offered: after video the
// shared policy refreshes with a full snapshot.
[[nodiscard]] inline std::uint32_t windows_host_visual_offer(const bool hevc_encoder,
                                                                    const bool clipboard = false) noexcept {
    return desktop::visual_capability_h264 | (hevc_encoder ? desktop::visual_capability_h265 : 0U) |
           desktop::visual_capability_progressive | desktop::visual_capability_objects |
           desktop::visual_capability_coded | desktop::visual_capability_whole_pictures |
           desktop::visual_capability_return | (clipboard ? desktop::visual_capability_clipboard : 0U);
}

// A visual_receipt from the Viewer: only once it answered the offer with
// progressive patches; any other ends the session.
[[nodiscard]] inline std::uint64_t windows_accept_visual_receipt(const std::uint32_t offered,
                                                                const std::optional<std::uint32_t>& answer,
                                                                const std::span<const std::byte> payload) {
    if (!answer || (desktop::negotiate_visual_capabilities(desktop::VisualCapabilityOffer{offered}, *answer) &
                    desktop::visual_capability_progressive) == 0U)
        throw std::invalid_argument("Windows visual receipt without progressive patches");
    return desktop::decode_visual_receipt(payload);
}

// The shared policy with the Windows host's values. The Windows host serves
// any IP link, VPNs (Radmin VPN and the like) and relays included, where the
// Mac's LAN timeouts are too short, and every ACK timeout costs a full
// snapshot:
//  - a RAW_RECT ACK gets 1 s (Mac: 100 ms);
//  - a snapshot ACK gets at least 4 s, and as long as its bytes need at
//    1 MiB/s (a 1080p snapshot 7.9 s, 1440p 14 s; Mac: a fixed 1 s). The
//    buffered tail of an 8-15 MB snapshot plus the Viewer's digest can
//    outlast a fixed second on such a link, and the snapshot would then
//    repeat forever.
// With progressive patches (the Viewer took them) there is no snapshot and
// nothing to refine: the patches keep within the link's window instead.
[[nodiscard]] inline desktop::HybridVisualPolicy windows_hybrid_policy(const bool h264,
                                                                    const bool progressive = false,
                                                                    const bool objects = false,
                                                                    const bool coded = false,
                                                                    const bool whole_pictures = false) noexcept {
    auto policy = desktop::HybridVisualPolicy::defaults(!h264, true);
    policy.rect_ack_timeout_us = 1'000'000U;
    policy.snapshot_ack_timeout_us = 4'000'000U;
    policy.snapshot_ack_bytes_per_second = 1024U * 1024U;
    // Relays and VPNs: a caret does not throw a snapshot away, cancels back
    // off, and a snapshot the link would need over 1.5 s for is not sent:
    // the video picture is refined instead (field case: a DERP relay at
    // ~1 MB/s with an 8 MB snapshot and a blinking caret).
    policy.snapshot_survives_small_changes = true;
    policy.reentry_cooldown_max_us = 8'000'000U;
    policy.snapshot_transfer_limit_us = 1'500'000U;
    if (progressive) {
        policy.progressive = true;
        policy.objects = objects;
        policy.coded = coded;
        policy.whole_pictures = whole_pictures;
        policy.snapshot_transfer_limit_us = 0;
    }
    return policy;
}

struct WindowsVideoTuning {
    // The work-mode rate; rapid and playback may pace up to the maximum. The
    // encoder always runs configured at the maximum, its bitrate scaled to
    // the paced rate, so a mode change never reopens it (no IDR).
    std::uint32_t frames_per_second{30};
    std::uint32_t maximum_frames_per_second{60};
    std::uint32_t keyframe_interval{600};
    std::uint32_t minimum_bitrate_kbps{500};
    // Scaled by pixel count for other sizes (at least 1.5 Mbps).
    std::uint32_t maximum_bitrate_kbps_1080p{8000};
    // After an IDR request, frames an asynchronous encoder still held are
    // dropped until the IDR; this many in a row means it ignores requests.
    unsigned maximum_frames_before_idr{8};
    // Inputs in a row without any output before the encoder counts as stuck.
    unsigned maximum_empty_outputs{30};
    // An encoder that worked and then fails is replaced this many times
    // without a calm stretch between.
    unsigned maximum_encoder_restarts{3};
    unsigned calm_outputs{600};
    // Encoders are made by these threads (a hardware one takes a second or
    // more, several on a busy computer). Meanwhile a Viewer that takes
    // patches gets the picture as those. Null: the visual loop makes them.
    EncoderThreads* encoder_threads{};
};

// The video bitrate for the link. There is no video ACK in RWV2, so the
// signal is TCP back-pressure: when handing one access unit to the socket
// takes more than half a frame interval, the socket buffer is full and the
// link is the limit. The bitrate then drops towards what the link took;
// after a calm second it climbs again, up to the cap.
class VideoRateController {
public:
    VideoRateController(const std::uint32_t start_kbps, const std::uint32_t floor_kbps,
                        const std::uint32_t cap_kbps, const VisualClock::time_point now)
        : floor_(floor_kbps), cap_(std::max(floor_kbps, cap_kbps)),
          current_(std::clamp(start_kbps, floor_, cap_)), calm_since_(now), changed_at_(now) {}

    void on_frame(const std::size_t bytes, const std::chrono::microseconds write_time,
                  const std::chrono::microseconds frame_interval, const bool keyframe,
                  const VisualClock::time_point now) {
        using namespace std::chrono_literals;
        // An IDR is large by nature; judge the link by ordinary frames.
        if (!keyframe && write_time > frame_interval / 2) {
            calm_since_ = now;
            if (now - changed_at_ < 250ms) return;
            const auto micros = std::max<std::int64_t>(1, write_time.count());
            const auto achieved_kbps = static_cast<std::uint64_t>(bytes) * 8U * 1000U /
                                       static_cast<std::uint64_t>(micros);
            const auto target = std::min<std::uint64_t>(current_ * 3ULL / 4ULL, achieved_kbps * 9ULL / 10ULL);
            current_ = static_cast<std::uint32_t>(std::clamp<std::uint64_t>(target, floor_, cap_));
            changed_at_ = now;
            return;
        }
        if (now - calm_since_ >= 1s && now - changed_at_ >= 1s && current_ < cap_) {
            current_ = std::min(cap_, current_ + std::max(current_ / 8U, 100U));
            changed_at_ = now;
        }
    }
    [[nodiscard]] std::uint32_t bitrate_kbps() const noexcept { return current_; }
    [[nodiscard]] std::uint32_t cap_kbps() const noexcept { return cap_; }

private:
    std::uint32_t floor_;
    std::uint32_t cap_;
    std::uint32_t current_;
    VisualClock::time_point calm_since_;
    VisualClock::time_point changed_at_;
};

struct WindowsVideoCounters {
    std::uint64_t video_frames{};
    std::uint64_t keyframes{};
    std::uint64_t tail_repeats{};
    // Slow-link refines (repeats of a quiet picture instead of a snapshot).
    std::uint64_t refines{};
    // Frames an asynchronous encoder delivered after an IDR request but
    // before the IDR: dropped, they predate the transition.
    std::uint64_t dropped_before_idr{};
    std::uint64_t video_bytes{};
    std::uint64_t exact_bytes{};
    std::uint64_t messages{};
    // An encoder failed and a new one took over.
    std::uint64_t encoder_restarts{};
    bool encoder_failed{};
};

// Makes encoders on threads of their own, one encoder at a time. Whoever
// serves sessions keeps one of these for all of them: a session that ends does
// not wait for its encoder, the end of this object does. It has to come before
// main() returns: such a thread is loading the graphics driver, and in a
// program on its way out that driver gets thread-local slots which the C++
// runtime has given back but still clears (a crash).
class EncoderThreads {
    struct Job {
        std::mutex mutex;
        bool wanted{true};
        bool over{};
        std::unique_ptr<desktop::VideoEncoder> encoder;
        std::exception_ptr failure;
    };

public:
    // An encoder on its way. Closed as soon as it is there when nobody took
    // it.
    class Making {
    public:
        Making() = default;
        explicit Making(std::shared_ptr<Job> job) : job_(std::move(job)) {}
        ~Making() { drop(); }
        Making(Making&& other) noexcept : job_(std::move(other.job_)) {}
        Making& operator=(Making&& other) noexcept {
            drop();
            job_ = std::move(other.job_);
            return *this;
        }
        [[nodiscard]] bool running() const noexcept { return job_ != nullptr; }
        [[nodiscard]] bool done() const {
            std::lock_guard lock(job_->mutex);
            return job_->over;
        }
        // Once done(): the encoder, or what the factory threw.
        [[nodiscard]] std::unique_ptr<desktop::VideoEncoder> take() {
            const auto job = std::move(job_);
            if (job->failure) std::rethrow_exception(job->failure);
            return std::move(job->encoder);
        }

    private:
        void drop() noexcept {
            if (!job_) return;
            std::unique_ptr<desktop::VideoEncoder> unused;
            {
                std::lock_guard lock(job_->mutex);
                job_->wanted = false;
                unused = std::move(job_->encoder);
            }
            job_.reset();
        }

        std::shared_ptr<Job> job_;
    };

    EncoderThreads() = default;
    EncoderThreads(const EncoderThreads&) = delete;
    EncoderThreads& operator=(const EncoderThreads&) = delete;

    // `replaced` is closed on that thread too, first.
    [[nodiscard]] Making make(WindowsVideoEncoderFactory factory, const desktop::VideoSettings& settings,
                              std::unique_ptr<desktop::VideoEncoder> replaced) {
        auto job = std::make_shared<Job>();
        std::lock_guard lock(mutex_);
        std::erase_if(threads_, [](const Thread& thread) {
            std::lock_guard job_lock(thread.job->mutex);
            return thread.job->over;
        });
        threads_.push_back({job, std::jthread([this, job, factory = std::move(factory), settings,
                                               replaced = std::move(replaced)]() mutable {
            replaced.reset();
            run(*job, factory, settings);
        })});
        return Making(std::move(job));
    }

private:
    struct Thread {
        std::shared_ptr<Job> job;
        std::jthread thread;
    };

    void run(Job& job, const WindowsVideoEncoderFactory& factory, const desktop::VideoSettings& settings) {
        const auto wanted = [&] {
            std::lock_guard lock(job.mutex);
            return job.wanted;
        };
        std::lock_guard one_at_a_time(making_);
        std::unique_ptr<desktop::VideoEncoder> encoder;
        std::exception_ptr failure;
        if (wanted()) {
            try {
                encoder = factory(settings);
                if (!encoder) throw std::runtime_error("no video encoder");
            } catch (...) {
                failure = std::current_exception();
            }
        }
        if (!wanted()) encoder.reset();
        std::unique_lock lock(job.mutex);
        if (job.wanted) job.encoder = std::move(encoder);
        job.failure = failure;
        job.over = true;
        lock.unlock();
    }

    std::mutex mutex_;
    std::mutex making_;
    std::vector<Thread> threads_;  // last: its end joins them
};

// The Media Foundation encoder as the hybrid controller's video producer.
// It encodes on the visual loop, so there is nothing to lock and no queue:
// the controller's epoch is the epoch of every frame it returns.
class WindowsHybridVideo final : public desktop::HybridVideoControl {
public:
    explicit WindowsHybridVideo(const WindowsVideoTuning tuning = {}) : tuning_(tuning) {
        if (tuning_.frames_per_second == 0 || tuning_.keyframe_interval == 0 ||
            tuning_.maximum_frames_per_second < tuning_.frames_per_second)
            throw std::invalid_argument("invalid Windows video settings");
        paced_ = tuning_.frames_per_second;
    }

    void lock() override {}
    void unlock() override {}
    void set_submissions_enabled(const bool enabled) override { submissions_ = enabled; }
    void set_liveness_enabled(bool) override {}
    void force_next_idr() override {
        idr_ = true;
        idr_requested_ = false;
    }
    void publish_epoch(const std::uint64_t epoch) override { epoch_ = epoch; }
    // A slow link refines the picture instead of a snapshot: the stream
    // repeats the latest frame again (tail repeats), which a static picture
    // makes small P-frames that converge on it.
    void request_refine() override { refine_ = true; }
    [[nodiscard]] bool take_refine() noexcept { return std::exchange(refine_, false); }
    [[nodiscard]] desktop::HybridEncoderQueue queue() const override { return {}; }

    void use_encoder(WindowsVideoEncoderFactory factory) { factory_ = std::move(factory); }
    [[nodiscard]] bool available() const noexcept { return factory_ != nullptr && !failure_ && !waiting_; }
    // Sees to an encoder for this surface, made by one of `threads`. Until it
    // is there (true) video is not available(). Called before every encode()
    // from the first time on.
    [[nodiscard]] bool prepare(EncoderThreads& threads, const std::uint32_t width, const std::uint32_t height,
                               const VisualClock::time_point now) {
        if (!factory_ || failure_) return false;
        in_background_ = true;
        try {
            if (making_.running() && making_.done()) {
                encoder_ = making_.take();
                outputs_ = 0;
                width_ = making_width_;
                height_ = making_height_;
                std::cerr << "Windows video encoder ready after "
                          << std::chrono::duration_cast<std::chrono::milliseconds>(VisualClock::now() - making_since_).count()
                          << " ms\n";
            }
            waiting_ = !encoder_ || width_ != width || height_ != height;
            if (waiting_ && !making_.running() && now >= make_at_) {
                making_width_ = width;
                making_height_ = height;
                making_since_ = VisualClock::now();
                idr_requested_ = false;
                making_ = threads.make(factory_, settings(width, height, now), std::move(encoder_ ? encoder_ : retired_));
            }
        } catch (const std::exception& error) {
            // A graphics driver that restarts takes some seconds.
            if (replace(error.what())) make_at_ = now + std::chrono::seconds{restarts_};
        }
        return available();
    }
    [[nodiscard]] bool submissions_enabled() const noexcept { return submissions_; }
    [[nodiscard]] bool idr_pending() const noexcept { return idr_; }
    [[nodiscard]] const std::optional<std::string>& failure() const noexcept { return failure_; }
    // Video is meant to be, now or once its encoder is there.
    [[nodiscard]] bool wanted() const noexcept { return factory_ != nullptr && !failure_; }
    // An encoder exists for another surface size.
    [[nodiscard]] bool size_changed(const std::uint32_t width, const std::uint32_t height) const noexcept {
        return encoder_ && (width != width_ || height != height_);
    }
    // A new encoder starts with an IDR of its own; the next input asks again.
    void reset_encoder() noexcept {
        encoder_.reset();
        idr_requested_ = false;
    }
    // The paced rate (the activity mode's), between the work rate and the maximum.
    void set_paced_frames_per_second(const std::uint32_t fps) noexcept {
        paced_ = std::clamp(fps, tuning_.frames_per_second, tuning_.maximum_frames_per_second);
    }
    [[nodiscard]] std::uint32_t paced_frames_per_second() const noexcept { return paced_; }
    [[nodiscard]] std::chrono::microseconds frame_interval() const noexcept {
        return std::chrono::microseconds{1'000'000 / paced_};
    }
    // True once after the rate controller cut the bitrate (the link pushed back).
    [[nodiscard]] bool take_back_pressure() noexcept { return std::exchange(back_pressure_, false); }

    // One input. The access unit to send, or nothing: the encoder held the
    // frame back, or it was a frame from before a requested IDR. On failure
    // failure() is set and the encoder is gone.
    [[nodiscard]] std::optional<desktop::VideoFrame> encode(const desktop::RawFrame& source,
                                                            const std::uint64_t frame_id,
                                                            const VisualClock::time_point now) {
        if (failure_) return std::nullopt;
        desktop::VideoFrame frame;
        while (true) {
            try {
                if (!encoder_) {
                    encoder_ = factory_(settings(source.width, source.height, now));
                    if (!encoder_) throw std::runtime_error("no H.264 encoder");
                    outputs_ = 0;
                    width_ = source.width;
                    height_ = source.height;
                }
                // The IDR is asked for once per transition: an asynchronous MFT
                // returns it some inputs later, and asking again at each input
                // would force several IDRs in a row.
                const bool force = (idr_ && !idr_requested_) || sequence_ % tuning_.keyframe_interval == 0;
                frame = encoder_->encode(source, settings(source.width, source.height, now), force);
                if (force) idr_requested_ = true;
                ++sequence_;
                break;
            } catch (const std::exception& error) {
                // The same picture again, with the new one.
                if (!replace(error.what()) || in_background_) return std::nullopt;
            }
        }
        if (frame.encoded.empty()) {
            if (++empty_outputs_ >= tuning_.maximum_empty_outputs)
                static_cast<void>(replace("the encoder produced no output"));
            return std::nullopt;
        }
        empty_outputs_ = 0;
        if (++outputs_ >= tuning_.calm_outputs) restarts_ = 0;
        if (idr_ && !frame.keyframe) {
            ++counters.dropped_before_idr;
            if (++frames_before_idr_ >= tuning_.maximum_frames_before_idr)
                static_cast<void>(replace("the encoder ignored keyframe requests"));
            return std::nullopt;
        }
        frames_before_idr_ = 0;
        if (frame.keyframe) idr_ = false;
        frame.frame_id = frame_id;
        frame.representation_epoch = epoch_;
        if (frame.captured_at_us == 0) frame.captured_at_us = source.captured_at_us;
        frame.width = source.width;
        frame.height = source.height;
        return frame;
    }

    // One access unit was handed to the socket in `write_time`.
    void written(const std::size_t bytes, const std::chrono::microseconds write_time, const bool keyframe,
                 const VisualClock::time_point now) {
        if (rate_) {
            const auto before = rate_->bitrate_kbps();
            rate_->on_frame(bytes, write_time, frame_interval(), keyframe, now);
            if (rate_->bitrate_kbps() < before) back_pressure_ = true;
        }
        ++counters.video_frames;
        if (keyframe) ++counters.keyframes;
    }

    // An encoder that worked may fail when the graphics card is busy for long
    // or its driver restarts: the next input starts another. False when that
    // is no use (it never gave a picture, or this keeps happening): failure()
    // is set.
    bool replace(const std::string_view reason) {
        if (outputs_ == 0 || restarts_ >= tuning_.maximum_encoder_restarts) {
            fail(reason);
            return false;
        }
        std::cerr << "Windows video encoder replaced: " << reason << '\n';
        ++restarts_;
        ++counters.encoder_restarts;
        if (in_background_) {
            // The next prepare() starts another and has this one closed.
            retired_ = std::move(encoder_);
            waiting_ = true;
        }
        reset_encoder();
        empty_outputs_ = 0;
        frames_before_idr_ = 0;
        return true;
    }

    void fail(const std::string_view reason) {
        failure_ = std::string(reason);
        encoder_.reset();
        counters.encoder_failed = true;
    }

    [[nodiscard]] std::uint32_t bitrate_kbps() const noexcept { return rate_ ? rate_->bitrate_kbps() : 0U; }

    WindowsVideoCounters counters;

private:
    desktop::VideoSettings settings(const std::uint32_t width, const std::uint32_t height,
                                    const VisualClock::time_point now) {
        if (!rate_ || rate_width_ != width || rate_height_ != height) {
            const auto pixels = static_cast<std::uint64_t>(width) * height;
            const auto cap = std::max<std::uint64_t>(
                1500U, tuning_.maximum_bitrate_kbps_1080p * pixels / (1920ULL * 1080ULL));
            const auto capped = static_cast<std::uint32_t>(std::min<std::uint64_t>(cap, 100'000U));
            rate_.emplace(capped / 2U, tuning_.minimum_bitrate_kbps, capped, now);
            rate_width_ = width;
            rate_height_ = height;
        }
        // Configured at the maximum rate: each frame gets bitrate / maximum, so
        // at a lower paced rate the bitrate is scaled up to keep kbps.
        const auto scaled = static_cast<std::uint64_t>(rate_->bitrate_kbps()) * tuning_.maximum_frames_per_second / paced_;
        return {.width = width, .height = height, .frames_per_second = tuning_.maximum_frames_per_second,
                .bitrate_kbps = static_cast<std::uint32_t>(std::min<std::uint64_t>(scaled, 100'000U)),
                .keyframe_interval = tuning_.keyframe_interval};
    }

    WindowsVideoTuning tuning_;
    WindowsVideoEncoderFactory factory_;
    std::unique_ptr<desktop::VideoEncoder> encoder_;
    std::uint32_t width_{};
    std::uint32_t height_{};
    // Encoders come from prepare(): one is not there yet, one failed.
    bool in_background_{};
    bool waiting_{};
    std::unique_ptr<desktop::VideoEncoder> retired_;
    EncoderThreads::Making making_;
    std::uint32_t making_width_{};
    std::uint32_t making_height_{};
    VisualClock::time_point making_since_{};
    VisualClock::time_point make_at_{};  // not before, after one could not be made
    std::optional<VideoRateController> rate_;
    std::uint32_t rate_width_{};
    std::uint32_t rate_height_{};
    bool submissions_{};
    // Waiting for an IDR: frames before it are dropped.
    bool idr_{};
    // That IDR was already asked of the encoder.
    bool idr_requested_{};
    bool refine_{};
    bool back_pressure_{};
    std::uint32_t paced_{30};
    std::uint64_t epoch_{1};
    std::uint64_t sequence_{};
    // Access units from this encoder; encoders replaced since a calm stretch.
    std::uint64_t outputs_{};
    unsigned restarts_{};
    unsigned empty_outputs_{};
    unsigned frames_before_idr_{};
    std::optional<std::string> failure_;
};

// The Windows host's visual stream: captures in, RWV2 messages out through
// `wire`, decided by the shared hybrid controller. The host calls pass() in
// its loop with each new capture, the Viewer's recovery request and the
// latest frame ACK it read.
class WindowsHybridVisualStream {
public:
    using Report = std::function<void(desktop::HybridReportKind, std::string_view)>;

    WindowsHybridVisualStream(desktop::HybridVisualWire& wire, const std::uint64_t generation,
                              std::function<std::uint64_t()> now_us, Report report = {},
                              const WindowsVideoTuning tuning = {})
        : now_us_(std::move(now_us)), report_(std::move(report)), video_(tuning),
          encoder_threads_(tuning.encoder_threads), counting_(wire, video_.counters),
          source_(now_us_),
          controller_(windows_hybrid_policy(false), generation, 1,
                      desktop::HybridVisualPorts{
                          .source = &source_,
                          .video = &video_,
                          .wire = &counting_,
                          .now_us = now_us_,
                          .lifecycle = nullptr,
                          .report = [this](const desktop::HybridReportKind kind, const std::string_view text) {
                              if (report_) report_(kind, text);
                          },
                          .bytes_written = [this] { return counting_.bytes(); },
                      }) {}

    // A video codec settled with the Viewer (negotiated_video_codec): the
    // shared policy with video from here on, its access units sent as that
    // codec's message type. Before anything was sent the stream starts on
    // video, as the Mac's does; otherwise the next representation change
    // goes to video.
    void use_h264(WindowsVideoEncoderFactory factory) { use_video(std::move(factory), desktop::VideoCodec::h264); }
    void use_video(WindowsVideoEncoderFactory factory, const desktop::VideoCodec codec) {
        if (!factory) return;
        video_message_ = desktop::visual_video_message_type(codec);
        video_.use_encoder(std::move(factory));
        controller_.set_policy(windows_hybrid_policy(true, progressive_, objects_, coded_, whole_pictures_));
        if (!started() && controller_.mode() == desktop::HybridVisualMode::video) {
            video_.set_submissions_enabled(true);
            video_.force_next_idr();
        }
    }

    // The Viewer took progressive patches (visual_capability_progressive):
    // exact pixels go out as LZ4 blocks against its retained picture.
    void use_progressive() {
        progressive_ = true;
        controller_.set_policy(windows_hybrid_policy(video_.available(), true, objects_, coded_, whole_pictures_));
    }

    // The Viewer took objects too (visual_capability_objects): moved blocks
    // are copied on its side, and commits do not wait for each ACK.
    void use_objects() {
        objects_ = true;
        use_progressive();
    }

    // The Viewer took coded batches too (visual_capability_coded): exact
    // pixels go as pixel_batch, a new page of text among them.
    void use_coded() {
        coded_ = true;
        use_progressive();
    }

    // The Viewer shows patched pictures when they are whole
    // (visual_capability_whole_pictures): it is told which message makes them
    // so, and gets one picture after the other.
    void use_whole_pictures() {
        whole_pictures_ = true;
        use_progressive();
    }

    // Where the pointer is on the captured surface: with a button held its
    // move is the guess for what a drag moved.
    void note_pointer(const std::int32_t x, const std::int32_t y) noexcept {
        controller_.hint_pointer(x, y, activity_.button_held());
    }

    // An input event the host received (at_us on the stream's clock): it
    // tells the activity mode, and a key, button or wheel lets the next
    // changed picture go out without waiting for the frame beat.
    void note_input(const desktop::InputKind kind, const bool pressed, const std::uint64_t at_us,
                    const std::uint32_t code = 0) {
        activity_.input(kind, pressed, at_us, code);
        if (desktop::ActivityClassifier::discrete(kind, pressed)) capture_on_input_ = true;
    }
    void note_release_all(const std::uint64_t at_us) { activity_.release_all(at_us); }
    [[nodiscard]] desktop::ActivityMode activity() const noexcept { return mode_; }

    void pass(std::optional<desktop::RawFrame> capture, const bool recovery,
              const std::optional<desktop::FrameCommitAck>& ack,
              const std::optional<std::uint64_t> receipt = std::nullopt) {
        if (receipt) controller_.receipt(*receipt);
        if (capture) {
            normalize(*capture);
            if (source_.update(std::move(*capture))) {
                fresh_ = true;
                activity_.frame(controller_.mode() == desktop::HybridVisualMode::video, now_us_());
            }
        }
        update_activity();
        prepare_video();
        // The per-interval samples (latencies) are kept for one second, as
        // the Mac clears them at each metrics line; the counters keep counting.
        if (const auto now = now_us_(); now - metrics_interval_started_us_ >= 1'000'000U) {
            controller_.reset_interval_metrics();
            metrics_interval_started_us_ = now;
        }
        if (!controller_.step(recovery, ack)) return;
        if (!produce_video()) controller_.video_idle();
        if (video_.take_back_pressure()) controller_.forget_link_capacity();
    }

    // How long the next capture may wait for a new picture: not at all while
    // a snapshot drains, briefly while an ACK is due, else until the next
    // video frame is due (at most 16 ms, so the timers stay prompt).
    [[nodiscard]] std::chrono::milliseconds capture_timeout() const {
        using namespace std::chrono_literals;
        switch (controller_.mode()) {
        case desktop::HybridVisualMode::sending:
            return 0ms;
        case desktop::HybridVisualMode::quiescing:
        case desktop::HybridVisualMode::awaiting_ack:
        case desktop::HybridVisualMode::awaiting_rect_ack:
        case desktop::HybridVisualMode::patching:
        case desktop::HybridVisualMode::awaiting_patch_ack:
            return 1ms;
        case desktop::HybridVisualMode::exact:
            return 16ms;
        case desktop::HybridVisualMode::video:
            break;
        }
        if (!video_.submissions_enabled() || !video_.available()) return 16ms;
        const auto now = now_us_();
        if (now >= next_video_at_us_) return (fresh_ || video_.idr_pending()) ? 0ms : 16ms;
        const auto wait = std::chrono::milliseconds{static_cast<std::int64_t>((next_video_at_us_ - now + 999U) / 1000U)};
        return std::clamp(wait, std::chrono::milliseconds{1}, std::chrono::milliseconds{16});
    }

    // The epoch of the latest representation; what cursor messages carry.
    [[nodiscard]] std::uint64_t epoch() const noexcept { return controller_.epoch(); }
    // Whether the Viewer has received anything yet.
    [[nodiscard]] bool started() const noexcept { return video_.counters.messages != 0; }
    [[nodiscard]] const desktop::HybridVisualController& controller() const noexcept { return controller_; }
    [[nodiscard]] const WindowsVideoCounters& counters() const noexcept { return video_.counters; }
    [[nodiscard]] bool h264_active() const noexcept { return video_.available(); }
    // A visual message the host wrote on the same channel past the stream (a
    // cursor position): counted with the stream's, as the Viewer's receipts
    // count every visual byte.
    void wrote_outside(const std::uint64_t bytes) noexcept { counting_.add(bytes); }
    [[nodiscard]] std::uint32_t bitrate_kbps() const noexcept { return video_.bitrate_kbps(); }

private:
    // Counts what goes out, by kind, on its way to the host's wire.
    class CountingWire final : public desktop::HybridVisualWire {
    public:
        CountingWire(desktop::HybridVisualWire& out, WindowsVideoCounters& counters)
            : out_(out), counters_(counters) {}
        void write(const desktop::VisualMessageType type, const std::uint8_t flags, const std::uint64_t epoch,
                   const std::uint64_t frame_id, const std::uint64_t captured_at_us,
                   const std::span<const std::byte> payload, const bool flush) override {
            out_.write(type, flags, epoch, frame_id, std::max<std::uint64_t>(captured_at_us, 1), payload, flush);
            const auto bytes = payload.size() + desktop::visual_message_header_size;
            if (type == desktop::VisualMessageType::h264_access_unit ||
                type == desktop::VisualMessageType::h265_access_unit)
                counters_.video_bytes += bytes;
            else counters_.exact_bytes += bytes;
            ++counters_.messages;
            bytes_ += bytes;
        }
        void flush() override { out_.flush(); }
        // Every visual byte written, headers included: what receipts count.
        [[nodiscard]] std::uint64_t bytes() const noexcept { return bytes_; }
        void add(const std::uint64_t bytes) noexcept { bytes_ += bytes; }

    private:
        desktop::HybridVisualWire& out_;
        WindowsVideoCounters& counters_;
        std::uint64_t bytes_{};
    };

    static void normalize(desktop::RawFrame& frame) {
        if (frame.bgra.size() > desktop::maximum_snapshot_total_bytes)
            throw std::runtime_error("Windows capture exceeds snapshot size limit");
        // DXGI leaves alpha undefined; the canonical surface is opaque. Eight
        // bytes (two pixels) at a time.
        static_assert(std::endian::native == std::endian::little, "BGRA alpha is the high byte of each pixel");
        constexpr std::uint64_t alpha = 0xff000000ff000000ULL;
        auto* bytes = frame.bgra.data();
        const auto size = frame.bgra.size();
        std::size_t i = 0;
        for (; i + 8U <= size; i += 8U) {
            std::uint64_t pair{};
            std::memcpy(&pair, bytes + i, 8U);
            pair |= alpha;
            std::memcpy(bytes + i, &pair, 8U);
        }
        for (i += 3U; i < size; i += 4U) bytes[i] = std::byte{255};
    }

    // Session-long: from here on exact-only, as if the Viewer had no H.264.
    void fall_back(const std::string_view reason) {
        std::cerr << "Windows video encoder unavailable, continuing with exact pixels: " << reason << '\n';
        if (!video_.failure()) video_.fail(reason);
        controller_.set_policy(windows_hybrid_policy(false, progressive_, objects_, coded_, whole_pictures_));
        controller_.resync(desktop::VisualStateResetReason::snapshot_required,
                           desktop::VisualFallbackReason::feature_disabled);
    }

    // Video only while there is an encoder for this surface: making one takes
    // a second or more, and the picture must not stand still for that. Exact
    // blocks carry it meanwhile, so only for a Viewer that takes those.
    void prepare_video() {
        if (encoder_threads_ == nullptr || !progressive_ || !video_.wanted()) return;
        const auto latest = source_.latest();
        if (!latest || ((latest->width | latest->height) & 1U) != 0U) return;
        const bool ready = video_.prepare(*encoder_threads_, latest->width, latest->height,
                                          VisualClock::time_point(std::chrono::microseconds{now_us_()}));
        if (const auto& failure = video_.failure())
            std::cerr << "Windows video encoder unavailable, continuing with exact pixels: " << *failure << '\n';
        if (ready == video_ready_) return;
        video_ready_ = ready;
        controller_.set_policy(windows_hybrid_policy(ready, progressive_, objects_, coded_, whole_pictures_));
        // From video to exact blocks: they start over. To video at once when
        // the picture is still on its way: all of it shows with the first
        // frame, and the blocks that are there stay.
        if (ready ? controller_.picture_unfinished() : started())
            controller_.resync(ready ? desktop::VisualStateResetReason::representation_transition
                                     : desktop::VisualStateResetReason::snapshot_required,
                               desktop::VisualFallbackReason::feature_disabled);
    }

    // The video producer's turn: encodes the latest capture when it is new,
    // an IDR is due or a tail repeat is due, at most at the frame rate.
    // True when an access unit went out.
    bool produce_video() {
        if (!video_.available() || !video_.submissions_enabled()) return false;
        const auto latest = source_.latest();
        if (!latest) return false;
        const auto now = now_us_();
        // A refine (slow link, quiet picture): the latest frame's repeats
        // start again.
        if (video_.take_refine() && !fresh_) {
            tail_frame_id_ = source_.latest_frame_id();
            tail_.publish_visual(tail_frame_id_, std::max<std::uint64_t>(now, 1));
            ++video_.counters.refines;
        }
        const bool tail = !fresh_ && !video_.idr_pending() && tail_.repeat_due(now);
        if (!fresh_ && !video_.idr_pending() && !tail) return false;
        // After a key, button or wheel a changed picture goes out at once, at
        // least early_gap_us after the frame before.
        // Only with room on the link: without it an extra frame only queues.
        const bool early = room_ && capture_on_input_ && fresh_ && (last_video_at_us_ == 0 || now - last_video_at_us_ >= early_gap_us);
        if (now < next_video_at_us_ && !early) return false;
        // H.264 needs even dimensions.
        if (((latest->width | latest->height) & 1U) != 0U) {
            fall_back("odd desktop size " + std::to_string(latest->width) + "x" + std::to_string(latest->height));
            return false;
        }
        // A new surface size: a new encoder, after a STATE_RESET. When a
        // transition is already waiting for its IDR (the controller just
        // resynced, say from exact), nothing of the old size went out in this
        // epoch and its STATE_RESET serves; otherwise resync for it.
        if (video_.size_changed(latest->width, latest->height)) {
            video_.reset_encoder();
            if (!video_.idr_pending())
                controller_.resync(desktop::VisualStateResetReason::representation_transition,
                                   desktop::VisualFallbackReason::newer_incompatible_source);
        }
        const auto frame_id = source_.latest_frame_id();
        const auto clock = VisualClock::time_point(std::chrono::microseconds{now});
        auto unit = video_.encode(*latest, frame_id, clock);
        if (const auto& failure = video_.failure()) {
            fall_back(*failure);
            return false;
        }
        next_video_at_us_ = now + static_cast<std::uint64_t>(video_.frame_interval().count());
        last_video_at_us_ = now;
        capture_on_input_ = false;
        if (fresh_) {
            fresh_ = false;
            tail_frame_id_ = frame_id;
            tail_.publish_visual(frame_id, std::max<std::uint64_t>(now, 1));
        } else if (tail) {
            tail_.repeat_completed(tail_frame_id_);
            ++video_.counters.tail_repeats;
        }
        if (!unit) return false;
        const auto payload = desktop::encode_visual_h264_access_unit({
            .width = unit->width, .height = unit->height, .encoded = std::move(unit->encoded)});
        // Write time on the stream's clock (steady time in a session), so that
        // a simulated link's back-pressure reaches the rate controller too.
        const auto started_at_us = now_us_();
        counting_.write(video_message_,
                        static_cast<std::uint8_t>(desktop::visual_flag_frame_final |
                                                  (unit->keyframe ? desktop::visual_flag_keyframe : 0U)),
                        unit->representation_epoch, unit->frame_id, unit->captured_at_us, payload, true);
        video_.written(payload.size(),
                       std::chrono::microseconds{static_cast<std::int64_t>(now_us_() - started_at_us)},
                       unit->keyframe, clock);
        return true;
    }

    static constexpr std::uint64_t early_gap_us = 8'000U;

    // The mode as of now, the frame rate it allows, and a line when it changes.
    void update_activity() {
        const auto now = now_us_();
        const auto mode = activity_.mode(now);
        if (mode != mode_) {
            mode_ = mode;
            if (report_)
                report_(desktop::HybridReportKind::status,
                        std::string("activity: ") + std::string(desktop::activity_mode_name(mode)));
        }
        // A game changes most of the picture every frame: no move search.
        controller_.set_object_detection(mode_ != desktop::ActivityMode::rapid);
        const auto capacity = controller_.link_capacity_bytes_per_second();
        room_ = desktop::link_has_room(capacity, video_.bitrate_kbps());
        video_.set_paced_frames_per_second(
            desktop::paced_frames_per_second(mode_, activity_.input_active(now), capacity, video_.bitrate_kbps()));
    }

    desktop::VisualMessageType video_message_{desktop::VisualMessageType::h264_access_unit};
    std::function<std::uint64_t()> now_us_;
    Report report_;
    WindowsHybridVideo video_;
    EncoderThreads* const encoder_threads_;
    // As the controller's policy has it.
    bool video_ready_{true};
    CountingWire counting_;
    desktop::CpuHybridExactSource source_;
    desktop::HybridVisualController controller_;
    desktop::VisualTailRefreshBudget tail_;
    std::uint64_t tail_frame_id_{};
    std::uint64_t next_video_at_us_{};
    std::uint64_t metrics_interval_started_us_{};
    bool fresh_{};
    bool progressive_{};
    bool objects_{};
    bool coded_{};
    bool whole_pictures_{};
    desktop::ActivityClassifier activity_;
    desktop::ActivityMode mode_{desktop::ActivityMode::work};
    bool capture_on_input_{};
    bool room_{};
    std::uint64_t last_video_at_us_{};
};

}  // namespace rwn::preview

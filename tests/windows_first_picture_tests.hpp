#pragma once
// The Windows host's first picture, and the first one of a new size: a
// hardware encoder takes a second or more to make (1 to 8 s on a busy
// computer), and nobody looks at a black window for that long.
#include "windows_hybrid_stream_tests.hpp"

#include <atomic>
#include <chrono>
#include <memory>
#include <stdexcept>
#include <thread>
#include <utility>

namespace windows_first_picture_tests {

using namespace std::chrono_literals;
using namespace windows_hybrid_stream_tests;

// Encoders that take as long to make as the test wants.
class SlowToMake {
public:
    struct State {
        std::atomic_bool open{};
        std::atomic_uint started{}, made{}, closed{};
        // The encoder throws at this input (0: never).
        std::atomic_uint fails_at{};
        std::atomic_bool cannot{};
        // The next so many cannot be made.
        std::atomic_uint refused{};
    };

    [[nodiscard]] rwn::preview::WindowsVideoEncoderFactory factory() const {
        class Encoder final : public rwn::desktop::VideoEncoder {
        public:
            Encoder(std::unique_ptr<rwn::desktop::VideoEncoder> inner, std::shared_ptr<State> state)
                : inner_(std::move(inner)), state_(std::move(state)) {}
            ~Encoder() override { ++state_->closed; }
            rwn::desktop::VideoFrame encode(const RawFrame& frame, const rwn::desktop::VideoSettings& settings,
                                            const bool force_keyframe) override {
                if (++inputs_ == state_->fails_at) {
                    state_->fails_at = 0;
                    throw std::runtime_error("the encoder did not ask for input");
                }
                return inner_->encode(frame, settings, force_keyframe);
            }

        private:
            std::unique_ptr<rwn::desktop::VideoEncoder> inner_;
            std::shared_ptr<State> state_;
            unsigned inputs_{};
        };
        return [state = state_](const rwn::desktop::VideoSettings& settings)
                   -> std::unique_ptr<rwn::desktop::VideoEncoder> {
            ++state->started;
            // Not for ever: who waits for it here has failed its test.
            const auto until = std::chrono::steady_clock::now() + 10s;
            while (!state->open && std::chrono::steady_clock::now() < until) std::this_thread::sleep_for(1ms);
            if (state->cannot) throw std::runtime_error("no encoder here");
            if (state->refused != 0U) {
                --state->refused;
                throw std::runtime_error("the graphics driver is starting");
            }
            auto encoder = std::make_unique<Encoder>(software_encoder()(settings), state);
            ++state->made;
            return encoder;
        };
    }
    [[nodiscard]] State& state() const noexcept { return *state_; }
    // `count` encoders were begun, `made` of them made: the threads take real
    // time.
    void require(const unsigned count, const unsigned made) const {
        const auto until = std::chrono::steady_clock::now() + 20s;
        while ((state_->started < count || state_->made < made) && std::chrono::steady_clock::now() < until)
            std::this_thread::sleep_for(1ms);
        RWN_CHECK(state_->started == count && state_->made == made);
    }

    [[nodiscard]] rwn::preview::EncoderThreads* threads() const noexcept { return threads_.get(); }
    // As the host's process does before it ends.
    void end_threads() { threads_.reset(); }

private:
    std::shared_ptr<State> state_ = std::make_shared<State>();
    std::unique_ptr<rwn::preview::EncoderThreads> threads_ = std::make_unique<rwn::preview::EncoderThreads>();
};

constexpr rwn::test::LinkShape lan{.bytes_per_second = 12'500'000U, .round_trip_us = 1'000U};

// A session with everything that a current Viewer takes; the host makes its
// encoders on threads of their own, as the real one.
inline std::unique_ptr<LinkedSession> current_session(const SlowToMake& slow, const rwn::test::LinkShape shape = lan) {
    rwn::preview::WindowsVideoTuning tuning;
    tuning.encoder_threads = slow.threads();
    auto session = std::make_unique<LinkedSession>(shape, slow.factory(), true, tuning);
    with_objects(*session);
    session->viewer.coded = true;
    session->stream.use_coded();
    session->stream.use_whole_pictures();
    return session;
}

// Passes until the stream has its encoder: that takes real time.
inline void until_video(LinkedSession& session, const std::uint64_t step_us = 1'000U) {
    const auto until = std::chrono::steady_clock::now() + 20s;
    while (!session.stream.h264_active()) {
        rwn::test::require(std::chrono::steady_clock::now() < until, "the encoder joins the session");
        std::this_thread::sleep_for(1ms);
        session.clock_us += step_us;
        session.pass(std::nullopt);
    }
}

inline void the_first_picture_does_not_wait_for_the_encoder() {
    const SlowToMake slow;
    const auto session = current_session(slow);
    session->pass(page_frame(0));
    RWN_CHECK(session->until_exact(page_frame(0), 1'000'000U).has_value());
    // Nor do the ones after it.
    session->pass(page_frame(600));
    RWN_CHECK(session->until_exact(page_frame(600), 1'000'000U).has_value());
    slow.require(1, 0);
    RWN_CHECK(session->viewer.video_frames == 0U);
    slow.state().open = true;
    until_video(*session);
    slow.require(1, 1);
    // It was exact: having an encoder changes nothing until video pays.
    RWN_CHECK(session->viewer.video_frames == 0U && session->viewer.shows_exact(page_frame(600)));
    std::uint32_t seed{};
    RWN_CHECK(busy_for(*session, 1'000'000U, false, seed) > 10U);
    RWN_CHECK(session->until_exact(opaque(busy_frame(640, 360, seed)), 3'000'000U).has_value());
}

inline void a_new_size_does_not_wait_for_its_encoder() {
    const SlowToMake slow;
    slow.state().open = true;
    const auto session = current_session(slow);
    session->pass(page_frame(0));
    until_video(*session);
    std::uint32_t seed{};
    RWN_CHECK(busy_for(*session, 500'000U, false, seed) > 5U);
    // In the middle of video.
    slow.state().open = false;
    const auto large = opaque(desktop_frame(800, 600, 60, 50, 2));
    session->pass(large);
    RWN_CHECK(session->until_exact(large, 1'000'000U).has_value());
    slow.require(2, 1);
    slow.state().open = true;
    until_video(*session);
    RWN_CHECK(slow.state().closed == 1U);
    // And back again while the picture is exact.
    slow.state().open = false;
    session->pass(page_frame(300));
    RWN_CHECK(session->until_exact(page_frame(300), 1'000'000U).has_value());
    slow.state().open = true;
    until_video(*session);
    slow.require(3, 3);
    RWN_CHECK(slow.state().closed == 2U);
    RWN_CHECK(busy_for(*session, 500'000U, false, seed) > 5U);
}

// 0.9 MB of noise over 200 KB/s: the picture in full takes 5 s. Video shows
// all of it as soon as there is an encoder, and the exact pixels follow.
inline void video_covers_a_picture_that_takes_long() {
    const SlowToMake slow;
    const auto session = current_session(slow, {.bytes_per_second = 200'000U, .round_trip_us = 20'000U});
    session->pass(page_frame(0));
    RWN_CHECK(!session->until_exact(page_frame(0), 500'000U).has_value());
    RWN_CHECK(session->viewer.video_frames == 0U && session->viewer.batches > 0U);
    slow.state().open = true;
    until_video(*session);
    const auto ready = session->clock_us;
    while (session->viewer.video_frames == 0U && session->clock_us < ready + 1'000'000U) {
        session->clock_us += 5'000U;
        session->pass(std::nullopt);
    }
    RWN_CHECK(session->viewer.video_frames >= 1U && session->viewer.keyframes == 1U);
    RWN_CHECK(session->until_exact(page_frame(0), 10'000'000U).has_value());
}

inline void an_encoder_that_cannot_be_made_leaves_exact_pixels() {
    const SlowToMake slow;
    slow.state().cannot = true;
    const auto session = current_session(slow);
    session->pass(page_frame(0));
    RWN_CHECK(session->until_exact(page_frame(0), 1'000'000U).has_value());
    RWN_CHECK(!session->stream.counters().encoder_failed);
    slow.state().open = true;
    const auto until = std::chrono::steady_clock::now() + 20s;
    while (!session->stream.counters().encoder_failed && std::chrono::steady_clock::now() < until) {
        std::this_thread::sleep_for(1ms);
        session->clock_us += 1'000U;
        session->pass(std::nullopt);
    }
    RWN_CHECK(session->stream.counters().encoder_failed && !session->stream.h264_active());
    session->pass(page_frame(600));
    RWN_CHECK(session->until_exact(page_frame(600), 1'000'000U).has_value());
    slow.require(1, 0);
    RWN_CHECK(session->viewer.video_frames == 0U);
}

// The one that replaces a failed encoder takes as long.
inline void the_picture_goes_on_while_an_encoder_is_replaced() {
    const SlowToMake slow;
    slow.state().open = true;
    slow.state().fails_at = 12U;
    const auto session = current_session(slow);
    session->pass(page_frame(0));
    until_video(*session);
    slow.state().open = false;
    std::uint32_t seed{};
    static_cast<void>(busy_for(*session, 1'000'000U, false, seed));
    slow.require(2, 1);
    RWN_CHECK(session->stream.counters().encoder_restarts == 1U && !session->stream.h264_active());
    const auto last = opaque(busy_frame(640, 360, seed));
    RWN_CHECK(session->until_exact(last, 1'000'000U).has_value());
    slow.state().open = true;
    until_video(*session);
    RWN_CHECK(busy_for(*session, 1'000'000U, false, seed) > 10U && !session->stream.counters().encoder_failed);
}

// The graphics driver restarts: the encoder fails, and for some seconds no
// other one can be made. Video comes back all the same.
inline void an_encoder_is_tried_again_while_the_driver_restarts() {
    const SlowToMake slow;
    slow.state().open = true;
    slow.state().fails_at = 12U;
    const auto session = current_session(slow);
    session->pass(page_frame(0));
    until_video(*session);
    slow.state().refused = 2U;
    std::uint32_t seed{};
    static_cast<void>(busy_for(*session, 1'000'000U, false, seed));
    RWN_CHECK(!session->stream.h264_active());
    const auto last = opaque(busy_frame(640, 360, seed));
    RWN_CHECK(session->until_exact(last, 1'000'000U).has_value());
    const auto from = session->clock_us;
    until_video(*session, 20'000U);
    // Not at once: that would only have used up the tries.
    RWN_CHECK(session->clock_us - from > 500'000U);
    RWN_CHECK(!session->stream.counters().encoder_failed && slow.state().refused == 0U);
    RWN_CHECK(busy_for(*session, 1'000'000U, false, seed) > 10U);
}

// Connections that drop in their first second: neither the next one nor its
// picture waits until the encoder of the last one is made, and encoders are
// not made side by side. The end of the host does wait (its process would
// crash under the driver that is being loaded).
inline void a_session_ends_while_its_encoder_is_made() {
    SlowToMake slow;
    auto session = current_session(slow);
    const auto from = std::chrono::steady_clock::now();
    session->pass(page_frame(0));
    slow.require(1, 0);
    session.reset();
    session = current_session(slow);
    session->pass(page_frame(0));
    RWN_CHECK(session->until_exact(page_frame(0), 1'000'000U).has_value());
    session.reset();
    session = current_session(slow);
    session->pass(page_frame(0));
    RWN_CHECK(std::chrono::steady_clock::now() - from < 5s);
    slow.require(1, 0);
    // The last one gets its encoder; the first one's is closed, the second
    // one's never made.
    slow.state().open = true;
    until_video(*session);
    slow.require(2, 2);
    RWN_CHECK(slow.state().closed == 1U);
    session.reset();
    RWN_CHECK(slow.state().closed == 2U);

    slow.state().open = false;
    session = current_session(slow);
    session->pass(page_frame(0));
    slow.require(3, 2);
    session.reset();
    std::jthread later([&] {
        std::this_thread::sleep_for(300ms);
        slow.state().open = true;
    });
    slow.end_threads();
    RWN_CHECK(slow.state().made == 3U && slow.state().closed == 3U);
}

// A Viewer without patches would get a full snapshot instead of video: it
// waits for the encoder.
inline void an_old_viewer_still_begins_with_video() {
    const SlowToMake slow;
    slow.state().open = true;
    ModelViewer viewer(false);
    std::uint64_t clock_us{1'000'000};
    rwn::preview::WindowsVideoTuning tuning;
    tuning.encoder_threads = slow.threads();
    rwn::preview::WindowsHybridVisualStream stream(viewer, 1, [&] { return clock_us; }, {}, tuning);
    stream.use_h264(slow.factory());
    stream.pass(desktop_frame(640, 360, 40, 30, 0), false, std::nullopt);
    RWN_CHECK(viewer.video_frames == 1U && viewer.messages.front() == VisualMessageType::h264_access_unit);
}

}  // namespace windows_first_picture_tests

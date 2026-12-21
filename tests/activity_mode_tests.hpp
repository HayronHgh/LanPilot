#pragma once
// Work, rapid (a game) and playback, told from the input a host receives
// and from how the picture changes; and the frame rate each one gets.
#include "rwn/desktop/activity_mode.hpp"
#include "test_support.hpp"

#include <cstdint>

namespace activity_mode_tests {

using namespace rwn::desktop;

inline constexpr std::uint64_t frame_us = 16'667;  // 60 Hz

// Large frames at 60 Hz in [from, to); the time after the last one.
inline std::uint64_t large_frames(ActivityClassifier& classifier, const std::uint64_t from, const std::uint64_t to) {
    auto at = from;
    for (; at < to; at += frame_us) classifier.frame(true, at);
    return at;
}

inline void starts_in_work() {
    const ActivityClassifier classifier;
    RWN_CHECK(classifier.mode(0) == ActivityMode::work);
    RWN_CHECK(activity_mode_name(ActivityMode::work) == "work");
    RWN_CHECK(activity_mode_name(ActivityMode::rapid) == "rapid");
    RWN_CHECK(activity_mode_name(ActivityMode::playback) == "playback");
}

inline void playback_after_a_second_of_video_without_input() {
    ActivityClassifier classifier;
    const auto end = large_frames(classifier, 0, 1'000'000);
    RWN_CHECK(classifier.mode(end) == ActivityMode::playback);
    ActivityClassifier few;
    for (std::uint64_t i = 0; i < 10; ++i) few.frame(true, i * frame_us);
    RWN_CHECK(few.mode(10 * frame_us) == ActivityMode::work);
}

inline void pointer_moves_are_not_input() {
    ActivityClassifier classifier;
    std::uint64_t at = 0;
    for (; at < 1'000'000; at += frame_us) {
        classifier.input(InputKind::pointer_move, false, at);
        classifier.frame(true, at);
    }
    RWN_CHECK(classifier.mode(at) == ActivityMode::playback);
}

inline void a_key_leaves_playback_at_once() {
    ActivityClassifier classifier;
    const auto end = large_frames(classifier, 0, 1'000'000);
    RWN_CHECK(classifier.mode(end) == ActivityMode::playback);
    classifier.input(InputKind::raw_key, true, end);
    RWN_CHECK(classifier.mode(end) == ActivityMode::rapid);
}

inline void rapid_needs_input_and_a_second_of_large_changes() {
    ActivityClassifier classifier;
    std::uint64_t at = 0;
    for (; at < 1'000'000; at += frame_us) {
        if (at % 200'000 < frame_us) classifier.input(InputKind::raw_key, true, at);
        classifier.frame(true, at);
    }
    RWN_CHECK(classifier.mode(at) == ActivityMode::rapid);

    ActivityClassifier short_run;
    short_run.input(InputKind::raw_key, true, 0);
    const auto end = large_frames(short_run, 0, 500'000);
    RWN_CHECK(short_run.mode(end) == ActivityMode::work);
}

inline void a_small_change_breaks_the_run() {
    ActivityClassifier classifier;
    auto at = large_frames(classifier, 0, 1'000'000);
    RWN_CHECK(classifier.mode(at) == ActivityMode::playback);
    classifier.frame(false, at);
    at += frame_us;
    const auto half = large_frames(classifier, at, at + 500'000);
    RWN_CHECK(classifier.mode(half) == ActivityMode::work);
    const auto full = large_frames(classifier, half, at + 1'020'000);
    RWN_CHECK(classifier.mode(full) == ActivityMode::playback);
}

inline void a_held_button_keeps_input_active() {
    ActivityClassifier classifier;
    classifier.input(InputKind::pointer_button, true, 0);
    auto at = large_frames(classifier, 0, 3'000'000);
    RWN_CHECK(classifier.mode(at) == ActivityMode::rapid);
    classifier.input(InputKind::pointer_button, false, at);
    at = large_frames(classifier, at, at + 1'100'000);
    RWN_CHECK(classifier.mode(at) == ActivityMode::playback);
}

inline void release_all_clears_held_input() {
    ActivityClassifier classifier;
    classifier.input(InputKind::pointer_button, true, 0);
    classifier.input(InputKind::raw_key, true, 0);
    classifier.release_all(10);
    RWN_CHECK(!classifier.input_active(10 + 1'000'001));
}

inline void unbalanced_releases_do_not_wrap() {
    ActivityClassifier classifier;
    classifier.input(InputKind::pointer_button, false, 0);
    classifier.input(InputKind::raw_key, false, 0);
    // A button up is a discrete input (a click lands on release).
    RWN_CHECK(!classifier.input_active(2'000'000));
    classifier.input(InputKind::pointer_button, true, 2'000'000);
    classifier.input(InputKind::pointer_button, false, 2'100'000);
    RWN_CHECK(!classifier.input_active(3'200'000));
}

inline void older_timestamps_do_not_underflow() {
    ActivityClassifier classifier;
    classifier.input(InputKind::raw_key, true, 5'000'000);
    classifier.input(InputKind::raw_key, false, 5'000'000);
    RWN_CHECK(classifier.input_active(4'000'000));
    auto at = large_frames(classifier, 5'000'000, 6'000'000);
    // A frame older than the newest does not count (the key expired: playback).
    classifier.frame(false, 1'000);
    RWN_CHECK(classifier.mode(at) == ActivityMode::playback);
    RWN_CHECK(classifier.mode(1'000) != ActivityMode::playback);
}

inline void fewer_than_twenty_frames_a_second_is_not_continuous() {
    ActivityClassifier classifier;
    std::uint64_t at = 0;
    for (; at < 3'000'000; at += 1'000'000 / 15) classifier.frame(true, at);
    RWN_CHECK(classifier.mode(at) == ActivityMode::work);
}


// A held key repeats its key-down (auto-repeat) but is released once; a
// button pressed twice without its up (a lost event) is still one button.
inline void repeated_downs_are_one_held_key() {
    ActivityClassifier classifier;
    for (int i = 0; i < 30; ++i) classifier.input(InputKind::raw_key, true, 1'000U + i * 33'000U, 0x1E);
    classifier.input(InputKind::raw_key, false, 2'000'000U, 0x1E);
    classifier.input(InputKind::pointer_button, true, 2'000'000U, 1);
    classifier.input(InputKind::pointer_button, true, 2'000'000U, 1);
    classifier.input(InputKind::pointer_button, false, 2'000'000U, 1);
    RWN_CHECK(classifier.input_active(2'500'000U));
    RWN_CHECK(!classifier.input_active(3'100'000U));
}
inline void pacing_is_sixty_only_with_room() {
    RWN_CHECK(!link_has_room(0, 4000));
    RWN_CHECK(link_has_room(1'250'000, 4000));
    RWN_CHECK(!link_has_room(1'249'999, 4000));
    RWN_CHECK(paced_frames_per_second(ActivityMode::rapid, true, 0, 4000) == 30);
    RWN_CHECK(paced_frames_per_second(ActivityMode::rapid, true, 1'250'000, 4000) == 60);
    RWN_CHECK(paced_frames_per_second(ActivityMode::rapid, true, 1'249'999, 4000) == 30);
    RWN_CHECK(paced_frames_per_second(ActivityMode::playback, false, 1'250'000, 4000) == 60);
    // Work: 60 only while someone operates (a held button, a recent key).
    RWN_CHECK(paced_frames_per_second(ActivityMode::work, false, 10'000'000, 4000) == 30);
    RWN_CHECK(paced_frames_per_second(ActivityMode::work, true, 10'000'000, 4000) == 60);
    RWN_CHECK(paced_frames_per_second(ActivityMode::work, true, 1'000'000, 4000) == 30);
}

}  // namespace activity_mode_tests

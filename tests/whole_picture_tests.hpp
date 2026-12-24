#pragma once
// Whole pictures: a patched picture arrives as many messages, and shown one
// by one they are a mix of the picture before and the new one (torn). The
// host marks the message that makes the picture whole and finishes a picture
// before it starts the next; the Viewer holds what is not whole yet.
#include "../viewer/picture_hold.hpp"
#include "hybrid_visual_tests.hpp"
#include "progressive_patcher_tests.hpp"
#include "test_support.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace whole_picture_tests {

using namespace rwn::desktop;
using namespace hybrid_visual_tests;
using progressive_patcher_tests::drain;
using progressive_patcher_tests::fill;
using progressive_patcher_tests::noise_frame;
using progressive_patcher_tests::scrolled_up;
using progressive_patcher_tests::shared;

// ---- The planner: when is what the Viewer shows one picture? ---------------

inline void a_picture_is_whole_with_its_last_changed_block() {
    ProgressivePatcher patcher;
    auto frame = noise_frame(320, 240);
    patcher.plan(shared(frame), 1);
    // Nothing is shown yet: whole with the last block.
    std::size_t taken{};
    while (!patcher.picture_whole()) {
        RWN_CHECK(patcher.take_patch().has_value());
        ++taken;
    }
    RWN_CHECK(taken == 5U * 4U && patcher.complete());
    // Three blocks change.
    fill(frame, 0, 0, 8, 8, std::byte{0x10});
    fill(frame, 130, 70, 8, 8, std::byte{0x20});
    fill(frame, 300, 200, 8, 8, std::byte{0x30});
    patcher.plan(shared(frame), 2);
    for (int i = 0; i < 3; ++i) {
        RWN_CHECK(!patcher.picture_whole());
        RWN_CHECK(patcher.take_patch().has_value());
    }
    RWN_CHECK(patcher.picture_whole() && patcher.complete());
}

// After video the patches only sharpen the picture that is there already:
// each of them may be shown. What changed since the video did not.
inline void sharpening_after_video_is_whole_all_along() {
    ProgressivePatcher patcher;
    auto frame = noise_frame(320, 240);
    const auto video = shared(frame);
    patcher.video_shown(video);
    patcher.plan(video, 1);
    RWN_CHECK(patcher.picture_whole() && !patcher.complete());
    RWN_CHECK(patcher.take_patch().has_value() && patcher.picture_whole());
    // Video again, and a letter typed since its last frame: that block first.
    patcher.video_shown(video);
    fill(frame, 200, 100, 6, 9, std::byte{0x44});
    patcher.plan(shared(frame), 2);
    RWN_CHECK(!patcher.picture_whole());
    const auto first = patcher.take_patch();
    RWN_CHECK(first && first->x == 192U && first->y == 64U);
    RWN_CHECK(patcher.picture_whole() && !patcher.complete());
    static_cast<void>(patcher.take_restores());
    static_cast<void>(drain(patcher));
    RWN_CHECK(patcher.complete() && patcher.mirror_digest() == rwn::core::sha256(frame.bgra));
}

// Blocks the Viewer holds but does not show (video of another picture came
// between) count until they are restored.
inline void a_restore_makes_the_picture_whole() {
    ProgressivePatcher patcher;
    const auto before = noise_frame(320, 240);
    patcher.plan(shared(before), 1);
    static_cast<void>(drain(patcher));
    auto other = before;
    fill(other, 0, 0, 320, 64, std::byte{0x55});
    patcher.video_shown(shared(other));
    patcher.plan(shared(before), 2);
    RWN_CHECK(!patcher.picture_whole());
    RWN_CHECK(!patcher.take_restores().empty());
    RWN_CHECK(patcher.picture_whole() && patcher.complete());
}

inline void a_moved_block_is_torn_until_its_edge_is_there() {
    ProgressivePatcher patcher;
    const auto frame = noise_frame(320, 240);
    patcher.plan(shared(frame), 1);
    static_cast<void>(drain(patcher));
    const auto next = scrolled_up(frame, 6, 41);
    patcher.apply_copy({.src_x = 0, .src_y = 6, .dst_x = 0, .dst_y = 0, .width = 320, .height = 234});
    patcher.plan(shared(next), 2);
    for (int i = 0; i < 5; ++i) {
        RWN_CHECK(!patcher.picture_whole());
        RWN_CHECK(patcher.take_patch().has_value());
    }
    RWN_CHECK(patcher.picture_whole());
    // The new rows as their 1/4 picture: whole, though not exact.
    const auto again = scrolled_up(next, 6, 42);
    patcher.apply_copy({.src_x = 0, .src_y = 6, .dst_x = 0, .dst_y = 0, .width = 320, .height = 234});
    patcher.plan(shared(again), 3);
    patcher.defer_urgent();
    RWN_CHECK(!patcher.picture_whole());
    while (patcher.take_coarse()) {
    }
    RWN_CHECK(patcher.picture_whole() && !patcher.complete());
}

inline void a_change_taken_back_needs_nothing() {
    ProgressivePatcher patcher;
    const auto frame = noise_frame(320, 240);
    patcher.plan(shared(frame), 1);
    static_cast<void>(drain(patcher));
    auto changed = frame;
    fill(changed, 10, 10, 20, 20, std::byte{0x66});
    patcher.plan(shared(changed), 2);
    RWN_CHECK(!patcher.picture_whole());
    // Back before anything was sent: the Viewer shows it already.
    patcher.plan(shared(frame), 3);
    RWN_CHECK(patcher.picture_whole() && patcher.complete());
}

// What a picture still lacks goes before what only sharpens it, in batches of
// its own.
inline void missing_blocks_go_before_sharpening() {
    ProgressivePatcher patcher;
    patcher.set_coded(true);
    // Noise the video showed, so that all of it waits for exact pixels.
    const auto noise = noise_frame(640, 480);
    patcher.video_shown(shared(noise));
    patcher.plan(shared(noise), 1);
    // A flat block's worth of change in the noise, then another elsewhere.
    auto first = noise;
    fill(first, 256, 256, 64, 64, std::byte{0x7F});
    fill(first, 384, 256, 64, 64, std::byte{0x7F});
    patcher.plan(shared(first), 2);
    auto second = first;
    fill(second, 0, 0, 8, 8, std::byte{0x01});
    patcher.plan(shared(second), 3);
    std::size_t batches{};
    while (!patcher.picture_whole()) {
        const auto batch = patcher.take_batch();
        RWN_CHECK(batch.has_value());
        for (const auto& rect : batch->rects)
            RWN_CHECK((rect.x < 64U && rect.y < 64U) || (rect.y == 256U && (rect.x == 256U || rect.x == 384U)));
        ++batches;
    }
    RWN_CHECK(batches == 2U && !patcher.complete());
}

// ---- The host: marks and order ---------------------------------------------

[[nodiscard]] inline HybridVisualPolicy whole_policy(const bool whole = true) {
    auto policy = coded_policy();
    policy.whole_pictures = whole;
    return policy;
}

[[nodiscard]] inline bool marked(const WrittenMessage& message) {
    return (message.flags & visual_flag_frame_final) != 0;
}

// Whether some 16 px tile of `shown` is neither `capture`'s nor video (0xEE,
// as the model paints it).
[[nodiscard]] inline bool mixes_pictures(const std::vector<std::byte>& shown, const RawFrame& capture) {
    const std::size_t stride = capture.width * 4U;
    for (std::uint32_t y = 0; y < capture.height; y += 16)
        for (std::uint32_t x = 0; x < capture.width; x += 16) {
            const auto columns = std::min(16U, capture.width - x);
            bool same = true, video = true;
            for (std::uint32_t row = y; row < std::min(capture.height, y + 16U); ++row) {
                const auto at = row * stride + x * 4U;
                same = same && std::equal(shown.begin() + static_cast<std::ptrdiff_t>(at),
                                          shown.begin() + static_cast<std::ptrdiff_t>(at + columns * 4U),
                                          capture.bgra.begin() + static_cast<std::ptrdiff_t>(at));
                video = video && std::all_of(shown.begin() + static_cast<std::ptrdiff_t>(at),
                                             shown.begin() + static_cast<std::ptrdiff_t>(at + columns * 4U),
                                             [](const std::byte value) { return value == std::byte{0xEE}; });
            }
            if (!same && !video) return true;
        }
    return false;
}

struct ShownPictures {
    std::size_t shown{};
    std::size_t mixed{};
    std::size_t pictures{};
    bool exact_at_the_end{};
};

// Pages turned, a scroll and typing on a link of 250 KB/s, a capture every
// 16 ms: what a Viewer shows that shows a picture once it is marked whole
// (`whole`), or every part as it comes.
inline ShownPictures browse(const bool whole) {
    SlowLinkRig slow(text_page(0), whole_policy(whole));
    auto& rig = slow.rig;
    std::map<std::uint64_t, RawFrame> captures;
    ShownPictures result;
    std::uint64_t last_shown{};
    slow.model.applied = [&](const WrittenMessage& message) {
        if (message.type == VisualMessageType::state_reset || (whole && !marked(message))) return;
        const auto capture = captures.find(message.frame_id);
        if (capture == captures.end()) return;
        ++result.shown;
        result.pictures += last_shown != message.frame_id ? 1U : 0U;
        last_shown = message.frame_id;
        result.mixed += mixes_pictures(slow.model.shown, capture->second) ? 1U : 0U;
    };
    const auto show = [&](RawFrame frame, const int passes) {
        rig.source.update(frame);
        captures[rig.source.latest_source_state()->frame_id] = std::move(frame);
        for (int i = 0; i < passes; ++i) slow.pass();
    };
    for (std::uint32_t page = 1; page <= 4; ++page) show(text_page(page), 220);
    // Two pages in a row, the second while the first is on its way.
    show(text_page(5), 16);
    show(text_page(6), 300);
    // A page scrolled by a line at a time.
    for (std::uint32_t row = 0; row < 40; ++row) {
        auto frame = text_page(6);
        const auto stride = frame.row_stride;
        const auto under = text_page(7);
        for (std::uint32_t y = 0; y < 480U; ++y) {
            const auto from = y + (row + 1U) * 6U;
            const auto& page = from < 480U ? frame : under;
            std::copy_n(page.bgra.begin() + static_cast<std::ptrdiff_t>((from % 480U) * stride), stride,
                        frame.bgra.begin() + static_cast<std::ptrdiff_t>(y * stride));
        }
        show(std::move(frame), 16);
    }
    auto typed = captures.rbegin()->second;
    for (std::uint32_t letter = 0; letter < 12; ++letter) {
        fill(typed, 40U + letter * 9U, 300, 6, 12, std::byte{0x30});
        show(typed, 30);
    }
    for (int i = 0; i < 3'000 && rig->mode() != HybridVisualMode::exact; ++i) slow.pass();
    result.exact_at_the_end = rig->mode() == HybridVisualMode::exact && slow.model.shows(typed);
    return result;
}

inline void every_picture_shown_is_one_capture() {
    const auto parts = browse(false);
    const auto whole = browse(true);
    std::cout << "  as they come: shown " << parts.shown << ", mixed " << parts.mixed << ", pictures "
              << parts.pictures << "; whole: shown " << whole.shown << ", mixed " << whole.mixed << ", pictures "
              << whole.pictures << '\n';
    RWN_CHECK(parts.exact_at_the_end && whole.exact_at_the_end);
    // What a Viewer that shows every part shows: the test sees the fault.
    RWN_CHECK(parts.mixed > 20U);
    RWN_CHECK(whole.mixed == 0U);
    // ... and it does not wait for the end: about as many pictures get there.
    RWN_CHECK(whole.pictures * 10U >= parts.pictures * 7U);
}

// Four text pages as one of 1280 x 960: more than the link takes at once.
inline RawFrame large_page(const std::uint32_t page) {
    auto frame = noise_frame(1280, 960, 3);
    for (std::uint32_t part = 0; part < 4U; ++part) {
        const auto from = text_page(page * 4U + part);
        for (std::uint32_t row = 0; row < from.height; ++row)
            std::copy_n(from.bgra.begin() + static_cast<std::ptrdiff_t>(row * from.row_stride), from.width * 4U,
                        frame.bgra.begin() + static_cast<std::ptrdiff_t>((part / 2U * 480U + row) * frame.row_stride +
                                                                         part % 2U * 640U * 4U));
    }
    return frame;
}

// A letter typed while a page is on its way waits for the page; the page is
// not left half done.
inline void a_picture_is_finished_before_the_next() {
    SlowLinkRig slow(large_page(0), whole_policy());
    auto& rig = slow.rig;
    rig.source.update(large_page(1));
    const auto page = rig.source.latest_source_state()->frame_id;
    const auto first = rig.wire.messages.size();
    for (int i = 0; i < 4; ++i) slow.pass();
    RWN_CHECK(rig.wire.messages.size() > first && !marked(rig.wire.messages.back()));
    auto typed = large_page(1);
    fill(typed, 40, 300, 6, 12, std::byte{0x30});
    rig.source.update(typed);
    const auto letter = rig.source.latest_source_state()->frame_id;
    for (int i = 0; i < 3'000 && rig->mode() != HybridVisualMode::exact; ++i) slow.pass();
    bool page_whole{}, letter_seen{};
    for (auto i = first; i < rig.wire.messages.size(); ++i) {
        const auto& message = rig.wire.messages[i];
        page_whole = page_whole || (message.frame_id == page && marked(message));
        if (message.frame_id == letter) {
            RWN_CHECK(page_whole);
            letter_seen = true;
        }
    }
    RWN_CHECK(page_whole && letter_seen && slow.model.shows(typed));
}

// ... unless it takes too long: after a quarter of a second the newest
// capture is what is sent.
inline void a_picture_that_takes_too_long_gives_way() {
    SlowLinkRig slow(large_page(0), whole_policy());
    auto& rig = slow.rig;
    rig.source.update(large_page(1));
    for (int i = 0; i < 4; ++i) slow.pass();
    // The link stands still: no receipt comes back.
    auto typed = large_page(1);
    fill(typed, 40, 300, 6, 12, std::byte{0x30});
    rig.source.update(typed);
    const auto letter = rig.source.latest_source_state()->frame_id;
    const auto stalled = rig.clock;
    const auto planned = [&] {
        rig.clock += 1'000;
        static_cast<void>(rig.step());
        return rig->patched_frame_id() == letter;
    };
    while (rig.clock - stalled < 200'000U) RWN_CHECK(!planned());
    bool gave_way{};
    while (!gave_way && rig.clock - stalled < 300'000U) gave_way = planned();
    RWN_CHECK(gave_way);
    for (int i = 0; i < 3'000 && rig->mode() != HybridVisualMode::exact; ++i) slow.pass();
    RWN_CHECK(rig->mode() == HybridVisualMode::exact && slow.model.shows(typed));
}

// A move that explains the whole change needs nothing after it: it carries
// the mark itself.
// (One that leaves rows to send does not.)
inline void a_move_that_explains_everything_is_marked() {
    const auto after_a_move = [](const RawFrame& before, const RawFrame& after) {
        Rig rig(whole_policy());
        ProgressiveModel model;
        settle(rig, model, before);
        const auto first = rig.wire.messages.size();
        rig.source.update(after);
        rig.clock += 16'000;
        static_cast<void>(rig.step());
        return std::vector<WrittenMessage>(rig.wire.messages.begin() + static_cast<std::ptrdiff_t>(first),
                                           rig.wire.messages.end());
    };
    const auto all = after_a_move(page_frame_at(0), page_frame_at(3));
    RWN_CHECK(all.at(0).type == VisualMessageType::surface_copy && marked(all.at(0)));
    const auto part = after_a_move(scroll_frame(0), scroll_frame(2));
    RWN_CHECK(part.at(0).type == VisualMessageType::surface_copy && !marked(part.at(0)));
    RWN_CHECK(part.at(1).type == VisualMessageType::pixel_batch);
}

// A Viewer that did not take whole pictures gets the messages it always got:
// only commits carry the flag.
inline void nothing_is_marked_for_an_older_viewer() {
    Rig rig(whole_policy(false));
    ProgressiveModel model;
    settle(rig, model, scroll_frame(0));
    rig.source.update(scroll_frame(2));
    rig.clock += 16'000;
    static_cast<void>(rig.step());
    run_to_exact(rig, model);
    for (const auto& message : rig.wire.messages)
        RWN_CHECK(marked(message) == (message.type == VisualMessageType::frame_commit));
}

// ---- A host without video ----------------------------------------------------

// The Viewer's reader and compositor: a message is there once the link carried
// it, parts are handed on together while more is coming (64 rectangles at most,
// viewer/main.cpp), and PictureHold says when they are shown.
class HoldingViewer {
public:
    HoldingViewer(const RecordingWire& wire, const std::uint64_t now)
        : wire_(wire), next_(wire.messages.size()), arrived_(wire.bytes), last_shown_(now) {}

    // The link has carried `bytes` of the wire.
    void carried(const std::uint64_t bytes, const std::uint64_t now) {
        for (; next_ < wire_.messages.size(); ++next_) {
            const auto& message = wire_.messages[next_];
            const auto size = visual_message_header_size + message.payload.size();
            if (arrived_ + size > bytes) break;
            arrived_ += size;
            switch (message.type) {
                case VisualMessageType::pixel_batch:
                    rectangles_ += decode_visual_pixel_batch(message.payload).rects.size();
                    break;
                case VisualMessageType::exact_restore:
                case VisualMessageType::surface_copy:
                case VisualMessageType::lz4_coarse_rect:
                    ++rectangles_;
                    break;
                case VisualMessageType::state_reset:
                    hand_on(now, false);
                    ++resets;
                    if (hold_.shown_on_reset()) show(now);
                    hold_.dropped();
                    continue;
                default:
                    hand_on(now, true);
                    continue;
            }
            if (marked(message)) hand_on(now, true);
            else if (rectangles_ >= 64U) hand_on(now, false);
        }
        if (arrived_ == bytes) hand_on(now, false);
        if (hold_.due(now)) show(now);
    }
    [[nodiscard]] std::uint64_t longest_wait(const std::uint64_t now) const {
        return std::max(longest_, now - last_shown_);
    }

    std::size_t resets{};
    unsigned shown{};

private:
    void hand_on(const std::uint64_t now, const bool whole) {
        if (std::exchange(rectangles_, 0U) == 0U) return;
        hold_.applied(now);
        if (whole || hold_.due(now)) show(now);
    }
    void show(const std::uint64_t now) {
        ++shown;
        longest_ = std::max(longest_, now - last_shown_);
        last_shown_ = now;
        hold_.given_up(now);
    }

    const RecordingWire& wire_;
    std::size_t next_;
    std::uint64_t arrived_;
    std::uint64_t last_shown_;
    std::uint64_t longest_{};
    std::size_t rectangles_{};
    rwn::viewer::PictureHold hold_{true};
};

// A picture of a film, 280 separate squares of noise (1.1 MB), under a line of
// `letters` typed ones and a photo that may have appeared beside them.
constexpr std::uint32_t film_squares = 280;
inline RawFrame film_picture(const std::uint32_t number, const std::uint32_t letters, const bool photo = false) {
    static const auto page = large_page(0);
    auto frame = page;
    const auto noise = noise_frame(640, 480, 1'000U + number);
    for (std::uint32_t square = 0; square < film_squares; ++square)
        for (std::uint32_t row = 0; row < 32U; ++row)
            std::copy_n(noise.bgra.begin() + static_cast<std::ptrdiff_t>((square / 20U * 32U + row) * noise.row_stride +
                                                                         square % 20U * 32U * 4U),
                        32U * 4U,
                        frame.bgra.begin() + static_cast<std::ptrdiff_t>((square / 20U * 64U + 80U + row) * frame.row_stride +
                                                                         (square % 20U * 64U + 16U) * 4U));
    for (std::uint32_t letter = 0; letter < letters; ++letter) fill(frame, 40U + letter * 9U, 24, 6, 12, std::byte{0x30});
    if (photo) {
        static const auto grain = noise_frame(48, 48, 9);
        for (std::uint32_t row = 0; row < 48U; ++row)
            std::copy_n(grain.bgra.begin() + static_cast<std::ptrdiff_t>(row * grain.row_stride), grain.row_stride,
                        frame.bgra.begin() + static_cast<std::ptrdiff_t>((8U + row) * frame.row_stride + 648U * 4U));
    }
    return frame;
}

// No video in this session (no encoder takes the desktop, or this Windows has
// no media parts): a film of which one picture needs half a second of the link
// has to go on. The host gave a picture up after a quarter of a second and
// started over in a new epoch, sooner than the Viewer shows what it has of a
// picture: it never showed one until the film ended.
inline void a_film_without_video_goes_on() {
    auto policy = HybridVisualPolicy::defaults(true, true);
    policy.progressive = policy.objects = policy.coded = policy.whole_pictures = true;
    SlowLinkRig slow(film_picture(0, 0), policy, 2'500U);
    auto& rig = slow.rig;
    const auto started = rig.clock;
    HoldingViewer viewer(rig.wire, started);
    // Every square gets its turn: half a picture at a time, always the same
    // half would leave the other one standing until the film ends. So does the
    // photo, which costs more than they do and does not change again. Letters
    // do not wait for that.
    std::vector<std::uint64_t> renewed(film_squares, started);
    std::uint64_t longest_square{}, longest_letter{}, photo_waited{};
    std::optional<std::uint64_t> typed, appeared;
    slow.model.applied = [&](const WrittenMessage& message) {
        if (message.type != VisualMessageType::pixel_batch) return;
        for (const auto& rect : decode_visual_pixel_batch(message.payload).rects) {
            if (rect.y < 64U && rect.x >= 640U) {
                if (appeared && photo_waited == 0U) photo_waited = rig.clock - *appeared;
                continue;
            }
            if (rect.y < 64U) {
                if (typed) longest_letter = std::max(longest_letter, rig.clock - *typed);
                typed.reset();
                continue;
            }
            auto& last = renewed.at((rect.y / 64U - 1U) * 20U + rect.x / 64U);
            longest_square = std::max(longest_square, rig.clock - last);
            last = rig.clock;
        }
    };
    std::uint32_t number{}, letters{};
    const auto pass = [&] {
        slow.pass();
        rig->video_idle();
        viewer.carried(slow.carried, rig.clock);
    };
    while (rig.clock - started < 3'000'000U) {
        if ((rig.clock - started) % 33'000U == 0U) {
            if (++number % 10U == 0U && !typed) ++letters, typed = rig.clock;
            if (number == 30U) appeared = rig.clock;
            rig.source.update(film_picture(number, letters, appeared.has_value()));
        }
        pass();
    }
    for (const auto last : renewed) longest_square = std::max(longest_square, rig.clock - last);
    std::cout << "  shown " << viewer.shown << ", longest wait " << viewer.longest_wait(rig.clock) / 1'000U
              << " ms, of one square " << longest_square / 1'000U << " ms, of a letter " << longest_letter / 1'000U
              << " ms, of the photo " << photo_waited / 1'000U << " ms, started over " << viewer.resets << '\n';
    RWN_CHECK(viewer.shown >= 8U && viewer.longest_wait(rig.clock) <= 400'000U);
    RWN_CHECK(viewer.resets == 0U);
    RWN_CHECK(longest_square <= 1'000'000U);
    RWN_CHECK(letters >= 6U && longest_letter <= 300'000U);
    RWN_CHECK(photo_waited != 0U && photo_waited <= 1'200'000U);
    for (int i = 0; i < 3'000 && rig->mode() != HybridVisualMode::exact; ++i) pass();
    RWN_CHECK(rig->mode() == HybridVisualMode::exact && slow.model.shows(film_picture(number, letters, true)));
}

// ---- A jump beside something that never rests --------------------------------

// Whether the Viewer shows `frame` exactly in this rectangle.
[[nodiscard]] inline bool shows_there(const ProgressiveModel& model, const RawFrame& frame, const DirtyTileRect& rect) {
    for (auto y = rect.y; y < rect.y + rect.height; ++y) {
        const auto offset = static_cast<std::ptrdiff_t>((static_cast<std::size_t>(y) * model.width + rect.x) * 4U);
        if (!std::equal(model.shown.begin() + offset, model.shown.begin() + offset + rect.width * 4U,
                        frame.bgra.begin() + offset))
            return false;
    }
    return true;
}

// Without video, a page scrolled beside a film the link cannot carry: its new
// rows get their turn among the film's squares. Shown at a quarter of their
// size until the whole screen rests, they (and the film) stayed that way for as
// long as the film ran.
inline void a_jump_beside_a_film_without_video_gets_sharp() {
    // A page of four shades on the left (`top` scrolls it), the film beside it.
    const auto desktop = [](const std::uint32_t top, const std::uint32_t number) {
        static const auto wide = noise_frame(1920, 960, 3);
        auto frame = wide;
        const auto film = film_picture(number, 0);
        for (std::uint32_t row = 0; row < 960U; ++row) {
            const auto to = frame.bgra.begin() + static_cast<std::ptrdiff_t>(row * frame.row_stride);
            for (std::uint32_t x = 0; x < 640U; ++x) {
                const auto dot = ((top + row) * 640U + x / 2U) * 2'654'435'761U;
                const auto shade = (dot ^ (dot >> 15U)) * 2'246'822'519U >> 30U;
                std::fill_n(to + static_cast<std::ptrdiff_t>(x * 4U), 4U, static_cast<std::byte>(0x20U + shade * 0x40U));
            }
            std::copy_n(film.bgra.begin() + static_cast<std::ptrdiff_t>(row * film.row_stride), 1280U * 4U, to + 640U * 4U);
        }
        return frame;
    };
    auto policy = HybridVisualPolicy::defaults(true, true);
    policy.progressive = policy.objects = policy.coded = policy.whole_pictures = true;
    SlowLinkRig slow(desktop(0, 0), policy, 2'500U);
    auto& rig = slow.rig;
    std::uint32_t number{}, top{};
    const auto run = [&](const std::uint64_t until, const auto& each_pass) {
        while (rig.clock < until) {
            if (rig.clock % 33'000U < 1'000U) rig.source.update(desktop(top, ++number));
            slow.pass();
            rig->video_idle();
            if (!each_pass()) return;
        }
    };
    run(rig.clock + 1'000'000U, [] { return true; });
    top = 100;
    const auto jumped = rig.clock;
    std::uint64_t sharp_after{};
    const auto after = desktop(top, 0);
    run(jumped + 3'000'000U, [&] {
        if (shows_there(slow.model, after, {0, 0, 640, 960})) sharp_after = rig.clock - jumped;
        return sharp_after == 0U;
    });
    std::cout << "  the jump is sharp after " << sharp_after / 1'000U << " ms, "
              << rig->metrics().coarse_blocks << " blocks at a quarter of their size\n";
    RWN_CHECK(rig->metrics().surface_copies >= 1U);
    RWN_CHECK(sharp_after != 0U && sharp_after <= 1'000'000U);
    RWN_CHECK(rig->metrics().coarse_blocks == 0U);
}

// The encoder fails right after a jump: what the jump put off until the screen
// rests does not wait for that any more, or it would stay at a quarter of its
// size for as long as anything moves.
inline void a_lost_encoder_leaves_nothing_put_off() {
    const auto desktop = [](const std::uint32_t top, const std::uint32_t number) {
        auto frame = scroll_frame(top);
        fill(frame, 580, 420, 24, 24, static_cast<std::byte>(number));
        return frame;
    };
    SlowLinkRig slow(desktop(0, 0), whole_policy(), 350U);
    auto& rig = slow.rig;
    std::uint32_t number = 1;
    rig.source.update(desktop(70, number));
    slow.pass();
    RWN_CHECK(rig->metrics().surface_copies == 1U && rig->metrics().coarse_blocks > 0U);
    // As a Windows host does (windows_lan_visual.hpp, fall_back).
    auto policy = HybridVisualPolicy::defaults(true, true);
    policy.progressive = policy.objects = policy.coded = policy.whole_pictures = true;
    rig->set_policy(policy);
    rig->resync(VisualStateResetReason::snapshot_required, VisualFallbackReason::feature_disabled);
    const auto lost = rig.clock;
    const auto after = desktop(70, 0);
    std::uint64_t sharp_after{};
    while (sharp_after == 0U && rig.clock - lost < 3'000'000U) {
        if ((rig.clock - lost) % 33'000U == 0U) rig.source.update(desktop(70, ++number));
        slow.pass();
        rig->video_idle();
        if (shows_there(slow.model, after, {100, 60, 400, 300})) sharp_after = rig.clock - lost;
    }
    std::cout << "  without its encoder the jump is sharp after " << sharp_after / 1'000U << " ms\n";
    RWN_CHECK(sharp_after != 0U && sharp_after <= 1'000'000U);
}

// ---- Negotiation -------------------------------------------------------------

inline void whole_pictures_need_progressive() {
    RWN_CHECK(visual_capability_whole_pictures == (1U << 7U));
    RWN_CHECK((visual_capabilities_known & visual_capability_whole_pictures) != 0U);
    const VisualCapabilityOffer offer{.capabilities = visual_capability_h265 | visual_capability_progressive |
                                                      visual_capability_whole_pictures};
    const auto answer = visual_answer_for(true, true, true, true, true, true);
    RWN_CHECK((negotiate_visual_capabilities(offer, answer) & visual_capability_whole_pictures) != 0U);
    // Without video too: exact pixels are patched just the same.
    RWN_CHECK((negotiate_visual_capabilities(offer, visual_answer_for(false, false, true, true, true, true)) &
               visual_capability_whole_pictures) != 0U);
    RWN_CHECK((negotiate_visual_capabilities(offer, visual_capability_h265 | visual_capability_whole_pictures) &
               visual_capability_whole_pictures) == 0U);
    // A host that does not offer it (0.4.2) is not answered with it.
    const VisualCapabilityOffer older{.capabilities = visual_capability_h265 | visual_capability_progressive};
    RWN_CHECK((negotiate_visual_capabilities(older, answer) & visual_capability_whole_pictures) == 0U);
    RWN_CHECK((visual_answer_for(true, true, true, true, true) & visual_capability_whole_pictures) == 0U);
}

// ---- The Viewer: how long parts wait -----------------------------------------

inline void parts_wait_for_the_rest_of_the_picture() {
    rwn::viewer::PictureHold hold(true);
    RWN_CHECK(!hold.holding() && !hold.due(1'000));
    hold.applied(1'000);
    hold.applied(200'000);
    RWN_CHECK(hold.holding() && !hold.due(250'999) && hold.due(251'000));
    // Whole in time.
    hold.shown(120'000);
    RWN_CHECK(!hold.holding() && !hold.due(9'000'000));
    // Not whole in time: shown as far as it is, and the next part waits anew.
    hold.applied(1'000'000);
    RWN_CHECK(hold.due(1'250'000));
    hold.given_up(1'250'000);
    RWN_CHECK(!hold.holding());
    hold.applied(1'251'000);
    RWN_CHECK(!hold.due(1'300'000) && hold.due(1'501'000));
    // Dropped (video took over): nothing is left to show.
    hold.dropped();
    RWN_CHECK(!hold.holding() && !hold.due(9'000'000));
    const auto counts = hold.take_counts();
    RWN_CHECK(counts.unfinished == 1U && counts.longest_us == 250'000U);
    RWN_CHECK(hold.take_counts().unfinished == 0U);
}

// A host from before the mark (0.4.0 to 0.4.2): parts wait for a commit only
// briefly, because it does not tell when a picture is whole.
inline void parts_of_an_older_host_wait_briefly() {
    rwn::viewer::PictureHold hold(false);
    hold.applied(1'000);
    RWN_CHECK(!hold.due(30'999) && hold.due(31'000));
}

// How often a film is seen from a host that starts its picture over every
// 16 ms, with some parts in between: 0.4.1 and 0.4.2 do while more changes
// than the link carries and they have no video. The Viewer's compositor, on
// one clock.
inline std::pair<unsigned, std::uint64_t> shown_while_the_host_starts_over(const bool marked) {
    rwn::viewer::PictureHold hold(marked);
    unsigned shown{};
    std::uint64_t last{}, longest{};
    const auto show = [&](const std::uint64_t now) {
        ++shown;
        longest = std::max(longest, now - last);
        last = now;
        hold.given_up(now);
    };
    for (std::uint64_t now = 0; now < 3'000'000U; now += 4'000U) {
        if (now % 16'000U == 0U) {
            if (hold.shown_on_reset()) show(now);
            hold.dropped();
        } else {
            hold.applied(now);
            if (hold.due(now)) show(now);
        }
    }
    return {shown, std::max(longest, 3'000'000U - last)};
}

inline void an_older_host_that_starts_over_keeps_the_picture_moving() {
    const auto [shown, longest] = shown_while_the_host_starts_over(false);
    RWN_CHECK(shown > 90U && longest <= 35'000U);
    // A host that marks its pictures starts over for video: what it takes back
    // is never shown.
    RWN_CHECK(shown_while_the_host_starts_over(true).first == 0U);
    // Nothing waits: nothing to show.
    RWN_CHECK(!rwn::viewer::PictureHold(false).shown_on_reset());
}

}  // namespace whole_picture_tests

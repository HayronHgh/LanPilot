#pragma once
// Whole pictures: a patched picture arrives as many messages, and shown one
// by one they are a mix of the picture before and the new one (torn). The
// host marks the message that makes the picture whole and finishes a picture
// before it starts the next; the Viewer holds what is not whole yet.
#include "../viewer/picture_hold.hpp"
#include "hybrid_visual_tests.hpp"
#include "progressive_patcher_tests.hpp"
#include "test_support.hpp"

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
    // A host that marks its pictures finishes one before it starts the next:
    // what it takes back is never shown.
    RWN_CHECK(shown_while_the_host_starts_over(true).first == 0U);
    // Nothing waits: nothing to show.
    RWN_CHECK(!rwn::viewer::PictureHold(false).shown_on_reset());
}

}  // namespace whole_picture_tests

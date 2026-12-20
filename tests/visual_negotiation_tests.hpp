#pragma once
// H.264 negotiation between a Windows host and the Viewer, and the exact
// framebuffer the Viewer keeps while it shows video.
#include "rwn/desktop/desktop.hpp"
#include "rwn/host/session_policy.hpp"
#include "test_support.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

namespace visual_negotiation_tests {

// The host's offer travels after the 32-byte channel admission, in the same
// write. It is fixed-size and strict, so a stray byte is never taken for it.
inline void offer_round_trips_and_is_strict() {
    using namespace rwn::desktop;
    RWN_CHECK(visual_capability_offer_bytes == 16U);
    const VisualCapabilityOffer offer{
        .capabilities = visual_capability_h264 | visual_capability_exact_restore};
    const auto wire = encode_visual_capability_offer(offer);
    RWN_CHECK(wire.size() == visual_capability_offer_bytes);
    RWN_CHECK(decode_visual_capability_offer(wire) == offer);
    // An offer of nothing is not an offer.
    rwn::test::require_throws<std::invalid_argument>(
        [] { static_cast<void>(encode_visual_capability_offer({})); }, "empty offer");
    for (const std::size_t index : {0U, 4U, 5U, 6U, 7U, 12U, 15U}) {
        auto forged = wire;
        forged.at(index) ^= std::byte{0x40};
        rwn::test::require_throws<std::invalid_argument>(
            [&] { static_cast<void>(decode_visual_capability_offer(forged)); },
            "forged offer byte");
    }
    // A later host may offer more than this Viewer knows: the unknown bits
    // are kept in the offer and never enter the answer.
    auto unknown = wire;
    unknown.at(8) = std::byte{0x80};
    const auto future = decode_visual_capability_offer(unknown);
    RWN_CHECK((future.capabilities & ~visual_capabilities_known) != 0U);
    RWN_CHECK(negotiate_visual_capabilities(future, visual_capabilities_known) == visual_capabilities_known);
    auto nothing = wire;
    nothing.at(8) = nothing.at(9) = nothing.at(10) = nothing.at(11) = std::byte{0};
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(decode_visual_capability_offer(nothing)); }, "offer of nothing");
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(decode_visual_capability_offer(std::span(wire).first(15))); },
        "truncated offer");
}

// The Viewer takes the 16 bytes after the admission whatever they hold. An
// offer it cannot read (a later version, a reserved field set) is no offer:
// the stream stays on exact pixels and a later host still connects.
inline void unreadable_offer_is_no_offer() {
    using namespace rwn::desktop;
    const auto wire = encode_visual_capability_offer({.capabilities = visual_capability_h264});
    RWN_CHECK(read_visual_capability_offer(wire) == VisualCapabilityOffer{.capabilities = visual_capability_h264});
    auto later = wire;
    later.at(5) = std::byte{2};  // version 2
    RWN_CHECK(!read_visual_capability_offer(later));
    for (const std::size_t index : {6U, 7U, 12U, 15U}) {
        auto reserved = wire;
        reserved.at(index) = std::byte{1};
        RWN_CHECK(!read_visual_capability_offer(reserved));
    }
    auto empty = wire;
    empty.at(11) = std::byte{0};
    RWN_CHECK(!read_visual_capability_offer(empty));
    auto other = wire;
    other.at(0) = std::byte{'X'};
    RWN_CHECK(!read_visual_capability_offer(other));
}

// The Viewer's answer is a reverse-control message that only a host which
// offered ever receives: an old host rejects the type, so it is never sent
// there.
inline void viewer_answer_round_trips() {
    using namespace rwn::desktop;
    RWN_CHECK(static_cast<std::uint8_t>(ReverseControlType::visual_capabilities) == 10U);
    const auto payload = encode_visual_capabilities(visual_capability_h264);
    RWN_CHECK(payload.size() == visual_capabilities_payload_bytes);
    RWN_CHECK(decode_visual_capabilities(payload) == visual_capability_h264);
    // An answer of nothing is valid: this Viewer stays on exact pixels.
    RWN_CHECK(decode_visual_capabilities(encode_visual_capabilities(0)) == 0U);
    const ReverseControlHeader header{
        .type = ReverseControlType::visual_capabilities,
        .flags = 0,
        .payload_size = static_cast<std::uint32_t>(payload.size()),
        .input_epoch = 1,
        .sequence = 1,
        .occurred_at_us = 1,
    };
    const auto decoded = decode_reverse_control_header(encode_reverse_control_header(header));
    RWN_CHECK(decoded == header);
    validate_reverse_control_payload(decoded, payload);
    auto empty = header;
    empty.payload_size = 0;
    rwn::test::require_throws<std::invalid_argument>(
        [&] { validate_reverse_control_payload(empty, {}); }, "answer without payload");
    const std::array<std::byte, 4> unknown{std::byte{0}, std::byte{0}, std::byte{1}, std::byte{0}};
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(decode_visual_capabilities(unknown)); }, "unknown answer bit");
    // Neither the offer answer nor anything else about the picture extends
    // the idle deadline.
    RWN_CHECK(!rwn::host::counts_as_activity(ReverseControlType::visual_capabilities));
}

// What the two sides end up using: only what both named. A host that never
// offered (an old host) is treated as an offer of nothing.
inline void negotiation_takes_the_intersection() {
    using namespace rwn::desktop;
    const auto both = visual_capability_h264 | visual_capability_exact_restore;
    RWN_CHECK(negotiate_visual_capabilities(VisualCapabilityOffer{both}, both) == both);
    RWN_CHECK(negotiate_visual_capabilities(VisualCapabilityOffer{both}, visual_capability_h264) ==
              visual_capability_h264);
    RWN_CHECK(negotiate_visual_capabilities(std::nullopt, both) == 0U);
    // exact_restore means nothing without H.264.
    RWN_CHECK(negotiate_visual_capabilities(VisualCapabilityOffer{both}, visual_capability_exact_restore) == 0U);
}

// The Viewer keeps its last exact framebuffer while it shows video. A
// RAW_RECT transaction against that frame (after a STATE_RESET) makes the
// picture exact again; one against any other base is refused.
inline void exact_base_survives_video() {
    using namespace rwn::desktop;
    CanonicalFramebufferState state;
    RWN_CHECK(state.enter_representation(VisualRepresentation::snapshot, 1));
    RWN_CHECK(state.commit_snapshot(1, 5));
    RWN_CHECK(state.retained_exact_frame_id() == 5U);
    RWN_CHECK(state.enter_representation(VisualRepresentation::video, 2));
    RWN_CHECK(state.commit_video(2, 6));
    RWN_CHECK(state.commit_video(2, 7));
    RWN_CHECK(state.quality() == FramebufferQuality::lossy);
    RWN_CHECK(state.retained_exact_frame_id() == 5U);
    RWN_CHECK(state.enter_representation(VisualRepresentation::rect, 3));
    // The video frame is not an exact base.
    RWN_CHECK(!state.begin_rect(3, 7, 8));
    RWN_CHECK(state.begin_rect(3, 5, 8));
    RWN_CHECK(state.restoring_retained_exact());
    RWN_CHECK(state.commit_rect(3, 5, 8));
    RWN_CHECK(state.quality() == FramebufferQuality::exact);
    RWN_CHECK(state.committed_frame_id() == 8U);
    RWN_CHECK(state.retained_exact_frame_id() == 8U);
    const auto ack = state.take_commit_ack(1, {});
    RWN_CHECK(ack && ack->frame_id == 8U && ack->representation_epoch == 3U);
    // Ordinary exact updates continue from the restored frame.
    RWN_CHECK(state.begin_rect(3, 8, 9));
    RWN_CHECK(!state.restoring_retained_exact());
    RWN_CHECK(state.commit_rect(3, 8, 9));

    // Nothing to restore before any exact frame.
    CanonicalFramebufferState fresh;
    RWN_CHECK(fresh.enter_representation(VisualRepresentation::video, 1));
    RWN_CHECK(fresh.commit_video(1, 1));
    RWN_CHECK(fresh.enter_representation(VisualRepresentation::rect, 2));
    RWN_CHECK(!fresh.begin_rect(2, 1, 2));
    // A dropped exact base (a new surface size) cannot be restored either.
    state.forget_retained_exact();
    RWN_CHECK(state.enter_representation(VisualRepresentation::video, 4));
    RWN_CHECK(state.commit_video(4, 10));
    RWN_CHECK(state.enter_representation(VisualRepresentation::rect, 5));
    RWN_CHECK(!state.begin_rect(5, 9, 11));
}

}  // namespace visual_negotiation_tests

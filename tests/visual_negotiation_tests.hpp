#pragma once
// H.264 negotiation between a Windows host and the Viewer, and the exact
// framebuffer the Viewer keeps while it shows video.
#include "rwn/desktop/desktop.hpp"
#include "rwn/desktop/lz4_block.hpp"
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
    RWN_CHECK(negotiate_visual_capabilities(future, visual_capabilities_known) ==
              (future.capabilities & visual_capabilities_known));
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
    const std::array<std::byte, 4> unknown{std::byte{0x80}, std::byte{0}, std::byte{0}, std::byte{0}};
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

// H.265 is preferred when both sides have it; H.264 is the fallback.
inline void both_h265_negotiates_hevc() {
    using namespace rwn::desktop;
    const auto offer = visual_capability_h264 | visual_capability_h265 | visual_capability_exact_restore;
    const auto negotiated = negotiate_visual_capabilities(VisualCapabilityOffer{offer}, visual_answer_for(true, true));
    RWN_CHECK(negotiated == offer);
    RWN_CHECK(negotiated_video_codec(negotiated) == VideoCodec::hevc);
    RWN_CHECK(visual_video_message_type(VideoCodec::hevc) == VisualMessageType::h265_access_unit);
    RWN_CHECK(visual_video_message_type(VideoCodec::h264) == VisualMessageType::h264_access_unit);
}

// A Viewer without the HEVC Video Extensions still gets video.
inline void answer_without_h265_decoder_takes_h264() {
    using namespace rwn::desktop;
    const auto offer = visual_capability_h264 | visual_capability_h265 | visual_capability_exact_restore;
    const auto answer = visual_answer_for(false, true);
    RWN_CHECK(answer == (visual_capability_h264 | visual_capability_exact_restore));
    const auto negotiated = negotiate_visual_capabilities(VisualCapabilityOffer{offer}, answer);
    RWN_CHECK(negotiated_video_codec(negotiated) == VideoCodec::h264);
    RWN_CHECK((negotiated & visual_capability_exact_restore) != 0);
}

// A 0.3.2 Viewer answers what it knows: H.264 and exact restore.
inline void an_old_viewer_answer_negotiates_h264() {
    using namespace rwn::desktop;
    const auto offer = visual_capability_h264 | visual_capability_h265 | visual_capability_exact_restore;
    const auto old_answer = visual_capability_h264 | visual_capability_exact_restore;
    const auto negotiated = negotiate_visual_capabilities(VisualCapabilityOffer{offer}, old_answer);
    RWN_CHECK(negotiated == old_answer);
    RWN_CHECK(negotiated_video_codec(negotiated) == VideoCodec::h264);
}

inline void h265_only_is_a_valid_negotiation() {
    using namespace rwn::desktop;
    const auto offer = visual_capability_h265 | visual_capability_exact_restore;
    const auto negotiated = negotiate_visual_capabilities(VisualCapabilityOffer{offer}, visual_answer_for(true, false));
    RWN_CHECK(negotiated == offer);
    RWN_CHECK(negotiated_video_codec(negotiated) == VideoCodec::hevc);
}

inline void no_decoder_answers_zero() {
    using namespace rwn::desktop;
    RWN_CHECK(visual_answer_for(false, false) == 0U);
    RWN_CHECK(!negotiated_video_codec(0).has_value());
    RWN_CHECK(!negotiated_video_codec(visual_capability_exact_restore).has_value());
}

// An H.265 access unit is framed and allowed exactly like an H.264 one.
inline void h265_message_is_allowed_like_h264() {
    using namespace rwn::desktop;
    for (const auto mode : {VisualRuntimeMode::h264, VisualRuntimeMode::hybrid, VisualRuntimeMode::exact_only}) {
        RWN_CHECK(visual_message_allowed(mode, VisualMessageType::h265_access_unit) ==
                  visual_message_allowed(mode, VisualMessageType::h264_access_unit));
    }
    RWN_CHECK(static_cast<std::uint8_t>(VisualMessageType::h265_access_unit) == 11U);
    const auto payload = encode_visual_h264_access_unit(
        {.width = 64, .height = 32, .encoded = std::vector<std::byte>(16, std::byte{1})});
    const VisualMessageHeader header{
        .type = VisualMessageType::h265_access_unit,
        .flags = visual_flag_frame_final | visual_flag_keyframe,
        .payload_size = static_cast<std::uint32_t>(payload.size()),
        .session_generation = 1,
        .representation_epoch = 1,
        .visual_sequence = 1,
        .frame_id = 1,
        .captured_at_us = 1,
    };
    const auto decoded = decode_visual_message_header(encode_visual_message_header(header));
    RWN_CHECK(decoded == header);
    validate_visual_message_payload(decoded, payload);
    auto no_frame = header;
    no_frame.frame_id = 0;
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(decode_visual_message_header(encode_visual_message_header(no_frame))); },
        "an H.265 unit needs a frame id");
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

// ---- 0.4 progressive exact patches ----------------------------------------

inline void progressive_is_negotiated_when_both_name_it() {
    using namespace rwn::desktop;
    RWN_CHECK(visual_capability_progressive == (1U << 3U));
    RWN_CHECK((visual_capabilities_known & visual_capability_progressive) != 0);
    const auto offer = VisualCapabilityOffer{visual_capability_h264 | visual_capability_h265 |
                                             visual_capability_progressive};
    const auto answer = visual_answer_for(true, true, true);
    RWN_CHECK((answer & visual_capability_progressive) != 0);
    const auto negotiated = negotiate_visual_capabilities(offer, answer);
    RWN_CHECK((negotiated & visual_capability_progressive) != 0);
    RWN_CHECK(negotiated_video_codec(negotiated) == VideoCodec::hevc);
    RWN_CHECK((visual_answer_for(true, true, false) & visual_capability_progressive) == 0);
}

// Progressive patches need no video: a Viewer without any decoder still
// gets exact pixels in patches.
inline void progressive_survives_without_video() {
    using namespace rwn::desktop;
    const auto offer = VisualCapabilityOffer{visual_capability_h264 | visual_capability_progressive};
    const auto answer = visual_answer_for(false, false, true);
    RWN_CHECK(answer == visual_capability_progressive);
    RWN_CHECK(negotiate_visual_capabilities(offer, answer) == visual_capability_progressive);
    RWN_CHECK(!negotiated_video_codec(visual_capability_progressive));
}

// A 0.3.3 Viewer answers H.264/H.265 + exact_restore: no progressive.
inline void an_old_answer_has_no_progressive() {
    using namespace rwn::desktop;
    const auto offer = VisualCapabilityOffer{visual_capability_h264 | visual_capability_h265 |
                                             visual_capability_progressive};
    const auto negotiated =
        negotiate_visual_capabilities(offer, visual_capability_h264 | visual_capability_exact_restore);
    RWN_CHECK((negotiated & visual_capability_progressive) == 0);
    RWN_CHECK(!visual_message_allowed(VisualRuntimeMode::hybrid, VisualMessageType::lz4_rect, negotiated));
    RWN_CHECK(!visual_message_allowed(VisualRuntimeMode::hybrid, VisualMessageType::exact_restore, negotiated));
    RWN_CHECK(visual_message_allowed(VisualRuntimeMode::hybrid, VisualMessageType::lz4_rect,
                                     visual_capability_progressive));
    RWN_CHECK(visual_message_allowed(VisualRuntimeMode::exact_only, VisualMessageType::exact_restore,
                                     visual_capability_progressive));
    RWN_CHECK(!visual_message_allowed(VisualRuntimeMode::h264, VisualMessageType::lz4_rect,
                                      visual_capability_progressive));
}

inline rwn::desktop::VisualLz4Rect lz4_block(const std::uint32_t x, const std::uint32_t y, const std::uint32_t width,
                                             const std::uint32_t height) {
    std::vector<std::byte> pixels(static_cast<std::size_t>(width) * height * 4U);
    for (std::size_t i = 0; i < pixels.size(); ++i) pixels[i] = static_cast<std::byte>(i % 7U);
    return {.surface_width = 1920, .surface_height = 1080, .x = x, .y = y, .width = width, .height = height,
            .lz4 = rwn::desktop::lz4_compress_block(pixels)};
}

inline void lz4_rect_round_trips() {
    using namespace rwn::desktop;
    const auto block = lz4_block(1856, 1024, 64, 56);
    const auto payload = encode_visual_lz4_rect(block);
    RWN_CHECK(decode_visual_lz4_rect(payload) == block);
    const auto pixels = decode_visual_lz4_pixels(block);
    RWN_CHECK(pixels.size() == 64U * 56U * 4U && pixels[8] == std::byte{1});
    VisualMessageHeader header{.type = VisualMessageType::lz4_rect, .payload_size = static_cast<std::uint32_t>(payload.size()),
                               .session_generation = 1, .representation_epoch = 1, .visual_sequence = 1,
                               .frame_id = 1, .captured_at_us = 1};
    validate_visual_message_payload(header, payload);
}

inline void lz4_rect_payload_limits() {
    using namespace rwn::desktop;
    const auto rejects = [](VisualLz4Rect block, const char* what) {
        rwn::test::require_throws<std::invalid_argument>(
            [&] { static_cast<void>(encode_visual_lz4_rect(block)); }, what);
    };
    rejects(lz4_block(1900, 0, 64, 64), "block past the right edge");
    rejects(lz4_block(0, 1050, 64, 64), "block past the bottom edge");
    rejects(lz4_block(0, 0, 65, 64), "block wider than 64");
    auto empty = lz4_block(0, 0, 64, 64);
    empty.lz4.clear();
    rejects(empty, "no compressed bytes");
    auto oversize = lz4_block(0, 0, 64, 64);
    oversize.lz4.resize(lz4_maximum_raw_block + 2048U);
    rejects(oversize, "compressed bytes beyond the bound");
    // Geometry is checked on decode too; the pixels only when asked for.
    auto payload = encode_visual_lz4_rect(lz4_block(0, 0, 64, 64));
    payload[8] = std::byte{0xF0};  // x far outside the surface
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(decode_visual_lz4_rect(payload)); }, "forged x");
    auto lying = lz4_block(0, 0, 64, 64);
    lying.height = 32;  // the data holds 64 rows
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(decode_visual_lz4_pixels(lying)); }, "size the data does not hold");
}

inline void exact_restore_round_trips_and_limits() {
    using namespace rwn::desktop;
    const VisualExactRestore restore{.surface_width = 1920, .surface_height = 1080,
                                     .rects = {{0, 0, 64, 64}, {1856, 1024, 64, 56}}};
    const auto payload = encode_visual_exact_restore(restore);
    RWN_CHECK(decode_visual_exact_restore(payload) == restore);
    VisualMessageHeader header{.type = VisualMessageType::exact_restore,
                               .payload_size = static_cast<std::uint32_t>(payload.size()),
                               .session_generation = 1, .representation_epoch = 1, .visual_sequence = 1,
                               .frame_id = 1, .captured_at_us = 1};
    validate_visual_message_payload(header, payload);
    rwn::test::require_throws<std::invalid_argument>(
        [] { static_cast<void>(encode_visual_exact_restore({.surface_width = 1920, .surface_height = 1080})); },
        "no rectangles");
    rwn::test::require_throws<std::invalid_argument>(
        [] {
            static_cast<void>(encode_visual_exact_restore(
                {.surface_width = 1920, .surface_height = 1080, .rects = {{1900, 0, 64, 64}}}));
        },
        "rectangle outside the surface");
    VisualExactRestore many{.surface_width = 1920, .surface_height = 1080};
    many.rects.assign(2049, {0, 0, 16, 16});
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(encode_visual_exact_restore(many)); }, "too many rectangles");
}

inline void visual_receipt_is_eight_bytes() {
    using namespace rwn::desktop;
    const auto payload = encode_visual_receipt(123456789012345ULL);
    RWN_CHECK(payload.size() == 8U);
    RWN_CHECK(decode_visual_receipt(payload) == 123456789012345ULL);
    ReverseControlHeader header{.type = ReverseControlType::visual_receipt, .payload_size = 8,
                                .input_epoch = 1, .sequence = 1, .occurred_at_us = 1};
    validate_reverse_control_payload(header, payload);
    header.payload_size = 7;
    rwn::test::require_throws<std::invalid_argument>(
        [&] { validate_reverse_control_payload(header, std::span(payload).first(7)); }, "short receipt");
}


// ---- Objects (phase 2): surface_copy and coarse patches -------------------

inline void surface_copy_round_trips() {
    using namespace rwn::desktop;
    const VisualSurfaceCopy copy{.src_x = 10, .src_y = 46, .dst_x = 10, .dst_y = 40, .width = 1100, .height = 600};
    const auto payload = encode_visual_surface_copy(copy);
    RWN_CHECK(payload.size() == 28U);
    RWN_CHECK(decode_visual_surface_copy(payload) == copy);
    VisualMessageHeader header{.type = VisualMessageType::surface_copy,
                               .payload_size = static_cast<std::uint32_t>(payload.size()),
                               .session_generation = 1, .representation_epoch = 1, .visual_sequence = 1,
                               .frame_id = 1, .captured_at_us = 1};
    validate_visual_message_payload(header, payload);
    validate_visual_surface_copy(copy, 1920, 1080);
    // A 4K surface: copies are not bound to the preview size.
    validate_visual_surface_copy({.src_x = 2000, .src_y = 1500, .dst_x = 2000, .dst_y = 1494, .width = 1800, .height = 600},
                                 3840, 2160);
    rwn::test::require_throws<std::invalid_argument>(
        [&] { validate_visual_surface_copy(copy, 1100, 1080); }, "a copy past the surface");
}

inline void surface_copy_rejects_cache_surface() {
    using namespace rwn::desktop;
    for (const auto& copy : {VisualSurfaceCopy{.src_surface = 1, .width = 8, .height = 8},
                             VisualSurfaceCopy{.dst_surface = 1, .width = 8, .height = 8}}) {
        rwn::test::require_throws<std::invalid_argument>(
            [&] { static_cast<void>(encode_visual_surface_copy(copy)); }, "the cache plane is phase 4");
    }
    auto payload = encode_visual_surface_copy({.width = 8, .height = 8});
    payload[0] = std::byte{1};
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(decode_visual_surface_copy(payload)); }, "forged source plane");
    payload = encode_visual_surface_copy({.width = 8, .height = 8});
    payload[2] = std::byte{1};
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(decode_visual_surface_copy(payload)); }, "reserved bytes set");
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(encode_visual_surface_copy({.width = 0, .height = 8})); }, "empty copy");
}

inline void surface_copy_rejects_wrong_size() {
    using namespace rwn::desktop;
    auto payload = encode_visual_surface_copy({.width = 8, .height = 8});
    auto shorter = payload;
    shorter.pop_back();
    auto longer = payload;
    longer.push_back(std::byte{0});
    for (const auto& bytes : {shorter, longer})
        rwn::test::require_throws<std::invalid_argument>(
            [&] { static_cast<void>(decode_visual_surface_copy(bytes)); }, "not 28 bytes");
}

inline void coarse_rect_round_trips_and_upscales() {
    using namespace rwn::desktop;
    std::vector<std::byte> source(16U * 16U * 4U);
    for (std::size_t i = 0; i < source.size(); i += 4) {
        source[i] = std::byte{10};
        source[i + 1] = std::byte{20};
        source[i + 2] = std::byte{30};
        source[i + 3] = std::byte{255};
    }
    const VisualLz4CoarseRect coarse{.surface_width = 1920, .surface_height = 1080, .x = 64, .y = 128,
                                     .width = 64, .height = 64, .scale = 4, .lz4 = lz4_compress_block(source)};
    const auto payload = encode_visual_lz4_coarse_rect(coarse);
    RWN_CHECK(decode_visual_lz4_coarse_rect(payload) == coarse);
    const auto pixels = decode_visual_lz4_coarse_pixels(coarse);
    RWN_CHECK(pixels == source);
    const auto shown = upscale_coarse_pixels(coarse, pixels);
    RWN_CHECK(shown.size() == 64U * 64U * 4U);
    for (std::size_t i = 0; i < shown.size(); i += 4)
        RWN_CHECK(shown[i] == std::byte{10} && shown[i + 1] == std::byte{20} && shown[i + 2] == std::byte{30});
    // An edge block: 60 x 6 px is 15 x 2 source pixels.
    const VisualLz4CoarseRect edge{.surface_width = 1920, .surface_height = 1080, .x = 1856, .y = 1074,
                                   .width = 60, .height = 6, .scale = 4,
                                   .lz4 = lz4_compress_block(std::vector<std::byte>(15U * 2U * 4U))};
    RWN_CHECK(decode_visual_lz4_coarse_pixels(edge).size() == 15U * 2U * 4U);
    auto three = coarse;
    three.scale = 3;
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(encode_visual_lz4_coarse_rect(three)); }, "scale is 4");
    VisualMessageHeader header{.type = VisualMessageType::lz4_coarse_rect,
                               .payload_size = static_cast<std::uint32_t>(payload.size()),
                               .session_generation = 1, .representation_epoch = 1, .visual_sequence = 1,
                               .frame_id = 1, .captured_at_us = 1};
    validate_visual_message_payload(header, payload);
    // The host's 1/4 picture of a block: the average of each 4 x 4.
    RawFrame frame{.width = 8, .height = 4, .row_stride = 32, .bgra = std::vector<std::byte>(128)};
    for (std::uint32_t x = 0; x < 4; ++x) frame.bgra[x * 4U] = std::byte{40};
    const auto reduced = downscale_coarse_block(frame, {0, 0, 8, 4}, 4);
    RWN_CHECK(reduced.size() == 2U * 4U && reduced[0] == std::byte{10} && reduced[4] == std::byte{0});
}

inline void objects_need_progressive() {
    using namespace rwn::desktop;
    const VisualCapabilityOffer offer{.capabilities = visual_capability_h265 | visual_capability_progressive |
                                                      visual_capability_objects};
    RWN_CHECK((visual_capabilities_known & visual_capability_objects) != 0U);
    RWN_CHECK((negotiate_visual_capabilities(offer, visual_capability_h265 | visual_capability_objects) &
               visual_capability_objects) == 0U);
    RWN_CHECK((negotiate_visual_capabilities(offer, visual_answer_for(true, true, true, true)) &
               visual_capability_objects) != 0U);
    RWN_CHECK((visual_answer_for(true, true, true) & visual_capability_objects) == 0U);
}

inline void objects_messages_need_objects() {
    using namespace rwn::desktop;
    const auto progressive = visual_capability_h265 | visual_capability_progressive;
    const auto objects = progressive | visual_capability_objects;
    for (const auto type : {VisualMessageType::surface_copy, VisualMessageType::lz4_coarse_rect}) {
        RWN_CHECK(!visual_message_allowed(VisualRuntimeMode::hybrid, type, progressive));
        RWN_CHECK(!visual_message_allowed(VisualRuntimeMode::hybrid, type, visual_capability_objects));
        RWN_CHECK(visual_message_allowed(VisualRuntimeMode::hybrid, type, objects));
        RWN_CHECK(!visual_message_allowed(VisualRuntimeMode::hybrid, type));
    }
    RWN_CHECK(!visual_message_allowed(VisualRuntimeMode::hybrid, VisualMessageType::copy_rect, objects));
    // Type 14 (XOR patches) is phase 3: still an unknown type.
    const VisualMessageHeader header{.type = static_cast<VisualMessageType>(14), .payload_size = 1,
                                     .session_generation = 1, .representation_epoch = 1, .visual_sequence = 1,
                                     .frame_id = 1, .captured_at_us = 1};
    const std::array<std::byte, 1> one{};
    rwn::test::require_throws<std::invalid_argument>(
        [&] { validate_visual_message_payload(header, one); }, "type 14 is unknown");
}
}  // namespace visual_negotiation_tests

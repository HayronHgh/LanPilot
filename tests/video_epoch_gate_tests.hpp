#pragma once
// The Viewer's check that a video representation starts at an IDR. The
// decoder sees every access unit; the render thread shows only the latest
// decoded frame and may skip the IDR that opened an epoch. Field case: a
// session over a 16 ms link ended with "video representation transition
// requires IDR" after minutes, while the host had sent the IDR.
#include "../viewer/video_epoch_gate.hpp"
#include "test_support.hpp"

namespace video_epoch_gate_tests {

using rwn::viewer::VideoEpochGate;

// The IDR opens the epoch; the P-frames after it belong to an opened epoch,
// so a render thread that skipped the IDR still shows them.
inline void a_skipped_idr_still_opened_the_epoch() {
    VideoEpochGate gate;
    RWN_CHECK(gate.submitted(1, 2, true));
    RWN_CHECK(gate.submitted(1, 2, false));
    RWN_CHECK(gate.submitted(1, 2, false));
    RWN_CHECK(gate.opened(1, 2));
}

// A P-frame that starts an epoch is the real protocol violation.
inline void a_p_frame_cannot_open_an_epoch() {
    VideoEpochGate gate;
    RWN_CHECK(gate.submitted(1, 2, true));
    RWN_CHECK(!gate.submitted(1, 3, false));
    RWN_CHECK(!gate.opened(1, 3));
    // The previous epoch stays opened: an asynchronous decoder may return
    // its frames after the next IDR went in.
    RWN_CHECK(gate.opened(1, 2));
    RWN_CHECK(gate.submitted(1, 3, true));
    RWN_CHECK(gate.opened(1, 3) && gate.opened(1, 2) && !gate.opened(1, 4));
}

// A new session generation starts over, even with the same epoch number.
inline void a_new_generation_needs_its_own_idr() {
    VideoEpochGate gate;
    RWN_CHECK(gate.submitted(1, 1, true));
    RWN_CHECK(!gate.opened(2, 1));
    RWN_CHECK(!gate.submitted(2, 1, false));
    RWN_CHECK(gate.submitted(2, 1, true) && gate.opened(2, 1));
}

}  // namespace video_epoch_gate_tests

#pragma once

// Whether the decoder received the IDR that opened a video epoch. The host
// starts every video epoch (a STATE_RESET, a new encoder) with an IDR and
// drops the frames before it. The decode thread sees every access unit, so
// it is the one that can check this; the render thread shows only the latest
// decoded frame and may never see the IDR itself.

#include <cstdint>

namespace rwn::viewer {

class VideoEpochGate final {
public:
    // One access unit given to the decoder. False when it is a P-frame
    // that would open an epoch: the stream broke the protocol.
    [[nodiscard]] bool submitted(const std::uint64_t generation, const std::uint64_t epoch,
                                 const bool keyframe) noexcept {
        if (opened(generation, epoch)) return true;
        if (!keyframe) return false;
        generation_ = generation;
        epoch_ = epoch;
        open_ = true;
        return true;
    }
    // Whether frames of this epoch follow the IDR that opened it. Epochs only
    // grow within a generation and a P-frame never opens one, so every
    // earlier epoch the decoder saw was opened too: an asynchronous decoder
    // may still return its frames after the next epoch's IDR went in.
    [[nodiscard]] bool opened(const std::uint64_t generation, const std::uint64_t epoch) const noexcept {
        return open_ && generation == generation_ && epoch <= epoch_;
    }

private:
    std::uint64_t generation_{};
    std::uint64_t epoch_{};
    bool open_{};
};

}  // namespace rwn::viewer

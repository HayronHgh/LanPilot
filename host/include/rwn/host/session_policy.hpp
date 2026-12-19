#pragma once

#include "rwn/desktop/desktop.hpp"
#include "rwn/host/trust_registry.hpp"
#include "rwn/transport/pairing_selector.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>

namespace rwn::host {

// Every window below is half-open: it covers [start, start + length). At
// exactly start + length the window is over. All time is the injected
// steady_clock value; nothing here reads a clock, and no wall-clock time is
// used, so changing the system time cannot extend a session or a grace.
inline constexpr std::chrono::seconds consent_reject_cooldown{10};
inline constexpr std::chrono::seconds consent_grace{120};
inline constexpr std::chrono::seconds session_idle_timeout{15 * 60};
inline constexpr std::chrono::seconds pairing_reject_cooldown{60};
// Cooldown entries kept by PairingGate (one per source IPv4).
inline constexpr std::size_t maximum_pairing_cooldowns = 256;
// Per-device rejection and grace records kept by SessionPolicy. Only
// authenticated paired devices (at most maximum_trusted_devices in the
// registry) reach the policy, so this is far above any real use.
inline constexpr std::size_t maximum_session_policy_records = 256;

enum class Admission { admit, ask, reject_busy, reject_cooldown, reject_no_tray };
enum class EndReason : std::uint8_t {
    idle = 1,
    revoked = 2,
    busy = 3,
    rejected = 4,
    host_disconnect = 5,
    viewer_closed = 6,
};

// Admission, consent grace and idle expiry for the one active desktop
// session. The service owns one instance so that a grace window survives a
// helper restart. Not thread-safe; the owner serialises calls.
//
// decide() order:
//   1. a session is active                          -> reject_busy
//   2. this device was rejected less than 10 s ago  -> reject_cooldown
//   3. always_accept, or the device's own session dropped unexpectedly
//      less than 2 min ago                          -> admit
//   4. no tray in the console session               -> reject_no_tray
//   5. otherwise                                    -> ask
//
// Grace: a session can only start after an admission (always_accept, a
// grace, or an accepted consent), so every started session is one the user
// or the always-accept setting allowed. When such a session ends
// unexpectedly (on_session_lost, or on_session_end with busy or rejected),
// its device gets a 2 min grace keyed by its tag. idle, host_disconnect,
// viewer_closed and revoked end it with no grace and cancel any grace the
// device still had, as does a rejected consent. Grace is consumed by the
// next session start of that device.
//
// host_disconnect (the person at this computer pressed Disconnect, or turned
// hosting off) also starts the device's 10 s cooldown, so its Viewer is not
// admitted again at once, not even an always-accept device (step 2 comes
// before step 3).
class SessionPolicy {
public:
    using time_point = std::chrono::steady_clock::time_point;

    [[nodiscard]] Admission decide(const TrustedDevice& device, bool tray_available,
                                   time_point now) const;
    // Result of a consent prompt for `tag`. A 30 s timeout or a missing tray
    // is reported as accepted=false. A rejection starts the 10 s cooldown and
    // cancels any grace; an acceptance clears the cooldown. Neither starts a
    // session or creates a grace by itself.
    void on_consent(const transport::PairingTag& tag, bool accepted, time_point now);
    // Call only after decide() gave admit, or ask followed by an accepted
    // consent. The idle deadline starts at now + 15 min. Throws
    // std::logic_error, and changes nothing, when a session is already active
    // or the device is inside its rejection cooldown.
    void on_session_start(const transport::PairingTag& tag, time_point now);
    // Counted activity (see counts_as_activity): deadline = now + 15 min. The
    // deadline never moves backwards, so a stale or reordered timestamp
    // cannot shorten or lengthen the session past the latest activity.
    void on_activity(time_point now);
    // True once now >= deadline, and whenever no session is active.
    [[nodiscard]] bool expired(time_point now) const;
    // The active session ended with a known reason. idle, host_disconnect,
    // viewer_closed and revoked cancel grace; busy and rejected keep it.
    // Values outside the enum cancel it. host_disconnect also starts the
    // device's 10 s cooldown. No-op when no session is active.
    void on_session_end(EndReason reason, time_point now);
    // The active session ended without an EndReason: transport error,
    // helper exit or restart. This is the unexpected drop that keeps grace.
    // No-op when no session is active.
    void on_session_lost(time_point now);
    [[nodiscard]] bool active() const;

private:
    struct DeviceRecord {
        std::optional<time_point> rejected_at;
        std::optional<time_point> dropped_at;
    };
    struct ActiveSession {
        transport::PairingTag tag{};
        time_point deadline{};
    };

    [[nodiscard]] bool cooling_down(const transport::PairingTag& tag, time_point now) const;
    [[nodiscard]] bool in_grace(const transport::PairingTag& tag, time_point now) const;
    // Starts the device's 10 s cooldown and cancels its grace.
    void reject(const transport::PairingTag& tag, time_point now);
    void finish(bool keep_grace, time_point now);
    void prune(time_point now);
    [[nodiscard]] DeviceRecord* record_for(const transport::PairingTag& tag, time_point now);

    std::optional<ActiveSession> active_;
    std::map<transport::PairingTag, DeviceRecord> records_;
    // Set when a rejection could not be recorded because the record table was
    // full: every device is then refused for the cooldown, never asked.
    std::optional<time_point> overflow_rejected_at_;
};

// Explicit allow-list of reverse-control messages that extend the idle
// deadline: input_event, release_all_input and text_clipboard. Everything
// else, including values that are not enumerators, is not activity.
[[nodiscard]] bool counts_as_activity(desktop::ReverseControlType type) noexcept;

// Pairing admission on TCP 45444: one pairing in flight at a time, globally,
// and a 60 s cooldown per source IPv4 after a rejection or the 120 s timeout
// (end with approved=false), not after an approval. Cooldown entries are
// pruned 60 s after they start and at most 256 are kept; while 256 live
// entries exist every new pairing is refused (fail closed) rather than an
// entry being dropped early. Not thread-safe; the owner serialises calls.
class PairingGate {
public:
    using time_point = std::chrono::steady_clock::time_point;
    using Source = std::array<std::byte, 4>;

    // True when the caller may start reading this pairing; it must then call
    // end() exactly once for the same source.
    [[nodiscard]] bool try_begin(Source source, time_point now);
    // Ignored unless `source` is the pairing in flight.
    void end(Source source, bool approved, time_point now);

private:
    void prune(time_point now);

    std::optional<Source> in_flight_;
    std::map<Source, time_point> cooldowns_;
};

}  // namespace rwn::host

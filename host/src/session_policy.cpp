#include "rwn/host/session_policy.hpp"

#include <algorithm>
#include <stdexcept>

namespace rwn::host {
namespace {

using time_point = std::chrono::steady_clock::time_point;

// [start, start + length): an injected time before `start` counts as inside,
// so a value that went backwards keeps a cooldown in force.
[[nodiscard]] bool within_cooldown(const time_point start, const std::chrono::seconds length,
                                   const time_point now) noexcept {
    return now < start + length;
}

// [start, start + length) and nothing before `start`: a value that went
// backwards never opens a grace.
[[nodiscard]] bool within_grace(const time_point start, const std::chrono::seconds length,
                                const time_point now) noexcept {
    return start <= now && now < start + length;
}

[[nodiscard]] bool reason_keeps_grace(const EndReason reason) noexcept {
    // Explicit list: busy and rejected keep the grace. idle, host_disconnect,
    // viewer_closed, revoked and any value that is not an enumerator cancel it.
    return reason == EndReason::busy || reason == EndReason::rejected;
}

}  // namespace

Admission SessionPolicy::decide(const TrustedDevice& device, const bool tray_available,
                                const time_point now) const {
    if (active_)
        return Admission::reject_busy;
    if (cooling_down(device.tag, now))
        return Admission::reject_cooldown;
    if (device.always_accept || in_grace(device.tag, now))
        return Admission::admit;
    if (!tray_available)
        return Admission::reject_no_tray;
    return Admission::ask;
}

void SessionPolicy::on_consent(const transport::PairingTag& tag, const bool accepted,
                               const time_point now) {
    prune(now);
    if (accepted) {
        if (const auto found = records_.find(tag); found != records_.end()) {
            found->second.rejected_at.reset();
            if (!found->second.dropped_at)
                records_.erase(found);
        }
        return;
    }
    reject(tag, now);
}

void SessionPolicy::reject(const transport::PairingTag& tag, const time_point now) {
    if (auto* record = record_for(tag, now)) {
        record->rejected_at = now;
        record->dropped_at.reset();
        return;
    }
    // The table is full of live records: refuse every device for the
    // cooldown rather than forget this rejection. (record_for only fails for
    // a tag without a record, so there is no grace of this device to end.)
    overflow_rejected_at_ = now;
}

void SessionPolicy::on_session_start(const transport::PairingTag& tag, const time_point now) {
    if (active_)
        throw std::logic_error("a desktop session is already active");
    if (cooling_down(tag, now))
        throw std::logic_error("device is inside its consent rejection cooldown");
    prune(now);
    // The grace (if any) is consumed by this session.
    if (const auto found = records_.find(tag); found != records_.end()) {
        found->second.dropped_at.reset();
        if (!found->second.rejected_at)
            records_.erase(found);
    }
    active_ = ActiveSession{tag, now + session_idle_timeout};
}

void SessionPolicy::on_activity(const time_point now) {
    if (!active_)
        return;
    active_->deadline = std::max<time_point>(active_->deadline, now + session_idle_timeout);
}

bool SessionPolicy::expired(const time_point now) const {
    return !active_ || now >= active_->deadline;
}

void SessionPolicy::on_session_end(const EndReason reason, const time_point now) {
    if (!active_)
        return;
    const auto tag = active_->tag;
    finish(reason_keeps_grace(reason), now);
    // The person at this computer ended the session: a Viewer that
    // reconnects at once, an always-accept device included, is refused for
    // the cooldown, as after a declined prompt.
    if (reason == EndReason::host_disconnect)
        reject(tag, now);
}

void SessionPolicy::on_session_lost(const time_point now) {
    finish(true, now);
}

bool SessionPolicy::active() const {
    return active_.has_value();
}

bool SessionPolicy::cooling_down(const transport::PairingTag& tag, const time_point now) const {
    if (overflow_rejected_at_ && within_cooldown(*overflow_rejected_at_, consent_reject_cooldown, now))
        return true;
    const auto found = records_.find(tag);
    return found != records_.end() && found->second.rejected_at &&
           within_cooldown(*found->second.rejected_at, consent_reject_cooldown, now);
}

bool SessionPolicy::in_grace(const transport::PairingTag& tag, const time_point now) const {
    const auto found = records_.find(tag);
    return found != records_.end() && found->second.dropped_at &&
           within_grace(*found->second.dropped_at, consent_grace, now);
}

void SessionPolicy::finish(const bool keep_grace, const time_point now) {
    if (!active_)
        return;
    const auto tag = active_->tag;
    active_.reset();
    prune(now);
    if (keep_grace) {
        // A full table only loses the grace, which means asking again.
        if (auto* record = record_for(tag, now))
            record->dropped_at = now;
        return;
    }
    if (const auto found = records_.find(tag); found != records_.end()) {
        found->second.dropped_at.reset();
        if (!found->second.rejected_at)
            records_.erase(found);
    }
}

void SessionPolicy::prune(const time_point now) {
    // A record goes once neither of its windows can apply any more. Entries
    // stamped after `now` (time went backwards) are kept.
    const auto over = [now](const std::optional<time_point>& start, const std::chrono::seconds length) {
        return !start || *start + length <= now;
    };
    for (auto entry = records_.begin(); entry != records_.end();) {
        if (over(entry->second.rejected_at, consent_reject_cooldown) &&
            over(entry->second.dropped_at, consent_grace))
            entry = records_.erase(entry);
        else
            ++entry;
    }
    if (overflow_rejected_at_ && !within_cooldown(*overflow_rejected_at_, consent_reject_cooldown, now))
        overflow_rejected_at_.reset();
}

SessionPolicy::DeviceRecord* SessionPolicy::record_for(const transport::PairingTag& tag,
                                                       const time_point now) {
    if (const auto found = records_.find(tag); found != records_.end())
        return &found->second;
    prune(now);
    if (records_.size() >= maximum_session_policy_records)
        return nullptr;
    return &records_.emplace(tag, DeviceRecord{}).first->second;
}

bool counts_as_activity(const desktop::ReverseControlType type) noexcept {
    // Allow-list. keyboard_state, frame_commit_ack, request_full_snapshot,
    // ping and every value added later or not an enumerator are not activity.
    return type == desktop::ReverseControlType::input_event ||
           type == desktop::ReverseControlType::release_all_input ||
           type == desktop::ReverseControlType::text_clipboard;
}

bool PairingGate::try_begin(const Source source, const time_point now) {
    prune(now);
    if (in_flight_)
        return false;
    if (const auto found = cooldowns_.find(source);
        found != cooldowns_.end() && within_cooldown(found->second, pairing_reject_cooldown, now))
        return false;
    // With every slot holding a live cooldown, a rejection of this pairing
    // could not be recorded: refuse it instead of evicting a cooldown early.
    if (cooldowns_.size() >= maximum_pairing_cooldowns)
        return false;
    in_flight_ = source;
    return true;
}

void PairingGate::end(const Source source, const bool approved, const time_point now) {
    if (!in_flight_ || *in_flight_ != source)
        return;
    in_flight_.reset();
    prune(now);
    if (approved) {
        cooldowns_.erase(source);
        return;
    }
    // try_begin refused at maximum_pairing_cooldowns entries and nothing else
    // inserts while this pairing was in flight, so this fits within the cap.
    cooldowns_.insert_or_assign(source, now);
}

void PairingGate::prune(const time_point now) {
    std::erase_if(cooldowns_, [now](const auto& entry) {
        return entry.second + pairing_reject_cooldown <= now;
    });
}

}  // namespace rwn::host

#include "rwn/host/host_service_core.hpp"

#include <algorithm>
#include <charconv>
#include <stdexcept>
#include <tuple>
#include <utility>

namespace rwn::host {
namespace {

constexpr std::array<std::byte, 4> helper_magic{std::byte{'L'}, std::byte{'H'}, std::byte{'P'}, std::byte{'1'}};
constexpr std::uint8_t upsert_always_accept = 0x01;
constexpr std::uint8_t upsert_allow_input = 0x02;
constexpr std::uint8_t upsert_allow_audio = 0x04;
constexpr std::uint8_t upsert_allow_clipboard = 0x08;

[[noreturn]] void malformed(const char* what) { throw std::invalid_argument(what); }

class Writer {
public:
    explicit Writer(const std::uint8_t kind) {
        bytes_.insert(bytes_.end(), helper_magic.begin(), helper_magic.end());
        bytes_.push_back(static_cast<std::byte>(kind));
        bytes_.resize(helper_frame_header_bytes);
    }
    void u8(const std::uint8_t value) { bytes_.push_back(static_cast<std::byte>(value)); }
    void u64(const std::uint64_t value) {
        for (int shift = 56; shift >= 0; shift -= 8) u8(static_cast<std::uint8_t>(value >> shift));
    }
    void raw(const std::span<const std::byte> data) { bytes_.insert(bytes_.end(), data.begin(), data.end()); }
    [[nodiscard]] std::vector<std::byte> finish() && {
        if (bytes_.size() > maximum_helper_frame_bytes) malformed("helper frame too large");
        const auto payload = bytes_.size() - helper_frame_header_bytes;
        bytes_[5] = static_cast<std::byte>(payload >> 8U);
        bytes_[6] = static_cast<std::byte>(payload & 0xffU);
        return std::move(bytes_);
    }

private:
    std::vector<std::byte> bytes_;
};

class Reader {
public:
    explicit Reader(const std::span<const std::byte> frame) : frame_(frame) {
        if (frame.size() < helper_frame_header_bytes || frame.size() > maximum_helper_frame_bytes)
            malformed("helper frame size");
        if (!std::equal(helper_magic.begin(), helper_magic.end(), frame.begin())) malformed("helper frame magic");
        const auto length = (std::to_integer<std::size_t>(frame[5]) << 8U) | std::to_integer<std::size_t>(frame[6]);
        if (length != frame.size() - helper_frame_header_bytes) malformed("helper frame length");
        position_ = helper_frame_header_bytes;
    }
    [[nodiscard]] std::uint8_t kind() const { return std::to_integer<std::uint8_t>(frame_[4]); }
    [[nodiscard]] std::uint8_t u8() {
        if (position_ >= frame_.size()) malformed("helper frame truncated");
        return std::to_integer<std::uint8_t>(frame_[position_++]);
    }
    [[nodiscard]] bool boolean() {
        const auto value = u8();
        if (value > 1U) malformed("helper boolean out of range");
        return value == 1U;
    }
    [[nodiscard]] std::uint64_t u64() {
        std::uint64_t value{};
        for (int i = 0; i < 8; ++i) value = (value << 8U) | u8();
        return value;
    }
    void raw(const std::span<std::byte> out) {
        if (frame_.size() - position_ < out.size()) malformed("helper frame truncated");
        std::copy_n(frame_.begin() + static_cast<std::ptrdiff_t>(position_), out.size(), out.begin());
        position_ += out.size();
    }
    void finish() const {
        if (position_ != frame_.size()) malformed("helper frame has trailing data");
    }

private:
    std::span<const std::byte> frame_;
    std::size_t position_{};
};

[[nodiscard]] bool valid_end_reason(const std::uint8_t value) noexcept {
    return value >= static_cast<std::uint8_t>(EndReason::idle) &&
           value <= static_cast<std::uint8_t>(EndReason::viewer_closed);
}

[[nodiscard]] bool valid_consent_outcome(const std::uint8_t value) noexcept {
    return value >= static_cast<std::uint8_t>(ConsentOutcome::accepted) &&
           value <= static_cast<std::uint8_t>(ConsentOutcome::dropped);
}

// The event detail for each way a prompt ended (spec 5.8).
[[nodiscard]] std::string_view consent_text(const ConsentOutcome outcome) noexcept {
    switch (outcome) {
        case ConsentOutcome::accepted: return "accepted at the prompt";
        case ConsentOutcome::declined: return "declined at the prompt";
        case ConsentOutcome::timeout: return "no answer at the prompt in time";
        case ConsentOutcome::no_tray: return "nobody signed in to answer";
        case ConsentOutcome::dropped: return "the prompt closed without an answer";
    }
    return "declined at the prompt";
}

[[nodiscard]] std::string_view end_reason_text(const EndReason reason) noexcept {
    switch (reason) {
        case EndReason::idle: return "no activity for 15 minutes";
        case EndReason::revoked: return "device no longer trusted";
        case EndReason::busy: return "the same device connected again";
        case EndReason::rejected: return "rejected";
        case EndReason::host_disconnect: return "disconnected on this computer";
        case EndReason::viewer_closed: return "closed by the controller";
    }
    return "unknown reason";
}

[[nodiscard]] std::optional<transport::PairingTag> parse_id(const std::string_view id) {
    transport::PairingTag tag{};
    if (id.size() != tag.size() * 2U) return std::nullopt;
    for (std::size_t index = 0; index < tag.size(); ++index) {
        unsigned value{};
        for (std::size_t half = 0; half < 2U; ++half) {
            const char character = id[index * 2U + half];
            unsigned nibble{};
            if (character >= '0' && character <= '9') nibble = static_cast<unsigned>(character - '0');
            else if (character >= 'a' && character <= 'f') nibble = static_cast<unsigned>(character - 'a' + 10);
            else return std::nullopt;
            value = (value << 4U) | nibble;
        }
        tag[index] = static_cast<std::byte>(value);
    }
    return tag;
}

void append_json_string(std::string& out, const std::string_view value) {
    out.push_back('"');
    for (const char character : value) {
        const auto byte = static_cast<unsigned char>(character);
        if (character == '"' || character == '\\') {
            out.push_back('\\');
            out.push_back(character);
        } else if (byte < 0x20U) {
            // Unreachable for validated names; kept so output is always JSON.
            constexpr char digits[] = "0123456789abcdef";
            out += "\\u00";
            out.push_back(digits[byte >> 4U]);
            out.push_back(digits[byte & 0x0fU]);
        } else {
            out.push_back(character);
        }
    }
    out.push_back('"');
}

// Splits on single spaces into at most `maximum` words; an empty word (two
// spaces, a leading or trailing space) or more words make it invalid.
[[nodiscard]] std::optional<std::vector<std::string_view>> words(const std::string_view text,
                                                                const std::size_t maximum) {
    std::vector<std::string_view> result;
    std::size_t start{};
    while (result.size() < maximum) {
        const auto end = text.find(' ', start);
        const auto word = text.substr(start, end == std::string_view::npos ? std::string_view::npos : end - start);
        if (word.empty()) return std::nullopt;
        result.push_back(word);
        if (end == std::string_view::npos) return result;
        start = end + 1U;
    }
    return std::nullopt;
}

[[nodiscard]] std::string duration_text(const HostServiceCore::time_point started,
                                        const HostServiceCore::time_point now) {
    const auto elapsed = now > started ? now - started : HostServiceCore::time_point::duration::zero();
    return "duration " + std::to_string(std::chrono::duration_cast<std::chrono::seconds>(elapsed).count()) + " s";
}

}  // namespace

// ---- wire ---------------------------------------------------------------------

std::vector<std::byte> encode_helper_request(const HelperRequest& request) {
    Writer out(static_cast<std::uint8_t>(request.op));
    switch (request.op) {
        case HelperOp::decide:
            out.raw(request.tag);
            out.u8(request.flag ? 1U : 0U);
            break;
        case HelperOp::consent:
            if (!valid_consent_outcome(static_cast<std::uint8_t>(request.consent))) malformed("helper consent outcome");
            out.raw(request.tag);
            out.u8(static_cast<std::uint8_t>(request.consent));
            break;
        case HelperOp::session_start:
        case HelperOp::remember_always_accept:
        case HelperOp::renewal_failed:
            out.raw(request.tag);
            break;
        case HelperOp::activity:
        case HelperOp::expired:
        case HelperOp::session_lost:
        case HelperOp::secure_attention:
            break;
        case HelperOp::session_end:
            if (!valid_end_reason(static_cast<std::uint8_t>(request.reason))) malformed("helper end reason");
            out.u8(static_cast<std::uint8_t>(request.reason));
            break;
        case HelperOp::upsert_device: {
            const auto& device = request.device;
            const auto seconds = device.paired_at.time_since_epoch().count();
            if (!valid_device_name(device.name) || seconds < 0 || seconds > maximum_paired_at_seconds)
                malformed("helper device record");
            out.raw(device.tag);
            out.u8(static_cast<std::uint8_t>((device.always_accept ? upsert_always_accept : 0U) |
                                             (device.allow_input ? upsert_allow_input : 0U) |
                                             (device.allow_audio ? upsert_allow_audio : 0U) |
                                             (device.allow_clipboard ? upsert_allow_clipboard : 0U)));
            out.u64(static_cast<std::uint64_t>(seconds));
            out.u8(static_cast<std::uint8_t>(device.name.size()));
            out.raw(std::as_bytes(std::span(device.name)));
            break;
        }
        case HelperOp::pairing_begin:
            out.raw(request.source);
            break;
        case HelperOp::pairing_end:
            out.raw(request.source);
            out.u8(request.flag ? 1U : 0U);
            break;
        default:
            malformed("helper op");
    }
    return std::move(out).finish();
}

HelperRequest decode_helper_request(const std::span<const std::byte> frame) {
    Reader in(frame);
    const auto op = in.kind();
    if (op < static_cast<std::uint8_t>(HelperOp::decide) || op > static_cast<std::uint8_t>(HelperOp::renewal_failed))
        malformed("helper op");
    HelperRequest request;
    request.op = static_cast<HelperOp>(op);
    switch (request.op) {
        case HelperOp::decide:
            in.raw(request.tag);
            request.flag = in.boolean();
            break;
        case HelperOp::consent: {
            in.raw(request.tag);
            const auto outcome = in.u8();
            if (!valid_consent_outcome(outcome)) malformed("helper consent outcome");
            request.consent = static_cast<ConsentOutcome>(outcome);
            break;
        }
        case HelperOp::session_start:
        case HelperOp::remember_always_accept:
        case HelperOp::renewal_failed:
            in.raw(request.tag);
            break;
        case HelperOp::activity:
        case HelperOp::expired:
        case HelperOp::session_lost:
        case HelperOp::secure_attention:
            break;
        case HelperOp::session_end: {
            const auto reason = in.u8();
            if (!valid_end_reason(reason)) malformed("helper end reason");
            request.reason = static_cast<EndReason>(reason);
            break;
        }
        case HelperOp::upsert_device: {
            auto& device = request.device;
            in.raw(device.tag);
            const auto flags = in.u8();
            if ((flags & ~(upsert_always_accept | upsert_allow_input | upsert_allow_audio | upsert_allow_clipboard)) != 0U)
                malformed("helper device flags");
            device.always_accept = (flags & upsert_always_accept) != 0U;
            device.allow_input = (flags & upsert_allow_input) != 0U;
            device.allow_audio = (flags & upsert_allow_audio) != 0U;
            device.allow_clipboard = (flags & upsert_allow_clipboard) != 0U;
            const auto seconds = in.u64();
            if (seconds > static_cast<std::uint64_t>(maximum_paired_at_seconds)) malformed("helper device time");
            device.paired_at = std::chrono::sys_seconds{std::chrono::seconds{static_cast<std::int64_t>(seconds)}};
            const auto length = in.u8();
            if (length == 0U || length > maximum_device_name_bytes) malformed("helper device name length");
            device.name.resize(length);
            in.raw(std::as_writable_bytes(std::span(device.name)));
            if (!valid_device_name(device.name)) malformed("helper device name");
            break;
        }
        case HelperOp::pairing_begin:
            in.raw(request.source);
            break;
        case HelperOp::pairing_end:
            in.raw(request.source);
            request.flag = in.boolean();
            break;
    }
    in.finish();
    return request;
}

std::vector<std::byte> encode_helper_reply(const HelperReply& reply) {
    if (reply.status != HelperStatus::ok && reply.status != HelperStatus::busy && reply.status != HelperStatus::error)
        malformed("helper status");
    Writer out(static_cast<std::uint8_t>(reply.status));
    if (reply.value) out.u8(*reply.value);
    return std::move(out).finish();
}

HelperReply decode_helper_reply(const std::span<const std::byte> frame) {
    Reader in(frame);
    const auto status = in.kind();
    if (status > static_cast<std::uint8_t>(HelperStatus::error)) malformed("helper status");
    HelperReply reply{static_cast<HelperStatus>(status), std::nullopt};
    if (frame.size() == helper_frame_header_bytes + 1U) reply.value = in.u8();
    in.finish();
    return reply;
}

bool management_caller_allowed(const ManagementCaller& caller, const std::uint32_t console_session) noexcept {
    return console_session != 0xFFFFFFFFU && caller.session_id == console_session && caller.interactive &&
           !caller.service_account && caller.console_user;
}

// ---- state ----------------------------------------------------------------------

HostServiceCore::HostServiceCore(std::filesystem::path registry_path, HostServiceHooks hooks)
    : registry_path_(std::move(registry_path)), hooks_(std::move(hooks)) {}

TrustRegistry HostServiceCore::load() const { return TrustRegistry::load(registry_path_); }

TrustedDevice HostServiceCore::trusted(const TrustRegistry& registry, const transport::PairingTag& tag) const {
    const auto* device = registry.find_by_tag(tag);
    if (!device) throw std::runtime_error("device is no longer trusted");
    return *device;
}

void HostServiceCore::emit(const HostEvent event, const std::string_view device, const std::string_view detail) noexcept {
    if (!hooks_.events) return;
    try {
        hooks_.events(event, device, detail);
    } catch (const std::exception&) {
        // The event log is a record, not a decision: a failed write changes
        // nothing that was decided.
    }
}

Admission HostServiceCore::decide(const transport::PairingTag& tag, const bool tray_available, const time_point now) {
    std::lock_guard lock(mutex_);
    const auto device = trusted(load(), tag);
    const auto admission = policy_.decide(device, tray_available, now);
    emit(HostEvent::request, device.name, device.allow_input ? "wants keyboard and mouse" : "wants to view the screen");
    switch (admission) {
        case Admission::admit:
            emit(HostEvent::accepted, device.name,
                 device.always_accept ? "always accept" : "reconnected within 2 minutes");
            break;
        case Admission::reject_busy:
            emit(HostEvent::rejected, device.name, "another device is in control");
            break;
        case Admission::reject_cooldown:
            emit(HostEvent::rejected, device.name, "rate-limited: rejected less than 10 seconds ago");
            break;
        case Admission::reject_no_tray:
            emit(HostEvent::rejected, device.name, "nobody signed in to answer");
            break;
        case Admission::ask:
            break;  // the prompt's answer is the next event
    }
    return admission;
}

void HostServiceCore::on_consent(const transport::PairingTag& tag, const ConsentOutcome outcome,
                                 const time_point now) {
    std::lock_guard lock(mutex_);
    const bool accepted = outcome == ConsentOutcome::accepted;
    // No tray: nobody decided, so no cooldown (as decide's reject_no_tray).
    if (outcome != ConsentOutcome::no_tray) policy_.on_consent(tag, accepted, now);
    std::string name;
    try {
        // Named, not a temporary: find_by_tag points into it.
        const auto registry = load();
        if (const auto* device = registry.find_by_tag(tag)) name = device->name;
    } catch (const std::exception&) {
        // The decision is recorded; only the name is missing from the event.
    }
    emit(accepted ? HostEvent::accepted : HostEvent::rejected, name, consent_text(outcome));
}

void HostServiceCore::on_session_start(const transport::PairingTag& tag, const time_point now) {
    std::lock_guard lock(mutex_);
    const auto registry = load();
    const auto device = trusted(registry, tag);
    policy_.on_session_start(tag, now);
    active_ = Active{tag, device.name, now};
    emit(HostEvent::session_started, device.name,
         std::string(device.allow_input ? "keyboard and mouse" : "view only") +
             (device.allow_audio && registry.audio() ? ", sound" : "") +
             (device.allow_input && device.allow_clipboard ? ", clipboard" : ""));
}

void HostServiceCore::on_activity(const time_point now) {
    std::lock_guard lock(mutex_);
    policy_.on_activity(now);
}

bool HostServiceCore::expired(const time_point now) {
    std::lock_guard lock(mutex_);
    if (!policy_.expired(now)) return false;
    if (!active_) return true;
    try {
        const auto registry = load();
        const auto* device = registry.find_by_tag(active_->tag);
        if (!device || !device->always_accept) return true;
    } catch (const std::exception&) {
        return true;
    }
    policy_.on_activity(now);  // asked again in 15 minutes
    return false;
}

void HostServiceCore::end_active(const std::string_view reason, const time_point now) {
    if (!active_) return;
    emit(HostEvent::session_ended, active_->name, std::string(reason) + ", " + duration_text(active_->started, now));
    active_.reset();
}

void HostServiceCore::on_session_end(const EndReason reason, const time_point now) {
    std::lock_guard lock(mutex_);
    policy_.on_session_end(reason, now);
    end_active(end_reason_text(reason), now);
}

void HostServiceCore::on_session_lost(const time_point now) {
    std::lock_guard lock(mutex_);
    policy_.on_session_lost(now);
    end_active("connection lost", now);
}

void HostServiceCore::upsert_device(TrustedDevice device) {
    std::lock_guard lock(mutex_);
    // Reads the current file, so a registry that cannot be read is never
    // overwritten with a partial list.
    auto registry = load();
    const bool known = registry.find_by_tag(device.tag) != nullptr;
    const auto name = device.name;
    registry.upsert(std::move(device));
    registry.save(registry_path_);
    emit(known ? HostEvent::trust_changed : HostEvent::paired, name, known ? "pairing renewed" : "paired");
}

bool HostServiceCore::remember_always_accept(const transport::PairingTag& tag) {
    std::lock_guard lock(mutex_);
    auto registry = load();
    const auto* current = registry.find_by_tag(tag);
    if (!current) return false;
    if (current->always_accept) return true;
    auto device = *current;
    device.always_accept = true;
    const auto name = device.name;
    registry.upsert(std::move(device));
    registry.save(registry_path_);
    emit(HostEvent::trust_changed, name, "always accept turned on at the prompt");
    return true;
}

bool HostServiceCore::pairing_begin(const PairingGate::Source source, const time_point now) {
    std::lock_guard lock(mutex_);
    if (!gate_.try_begin(source, now)) return false;
    pairing_ = source;
    return true;
}

void HostServiceCore::pairing_end(const PairingGate::Source source, const bool approved, const time_point now) {
    std::lock_guard lock(mutex_);
    if (pairing_ != source) return;
    gate_.end(source, approved, now);
    pairing_.reset();
}

bool HostServiceCore::secure_attention(const time_point now) {
    std::lock_guard lock(mutex_);
    if (!active_ || !policy_.active() || !hooks_.send_secure_attention) return false;
    if (last_secure_attention_ && now >= *last_secure_attention_ &&
        now - *last_secure_attention_ < secure_attention_interval)
        return false;
    // The device's grant as it is now, not as it was at the session start.
    // Named, not a temporary: find_by_tag points into it.
    const auto registry = load();
    const auto* device = registry.find_by_tag(active_->tag);
    if (!device || !device->allow_input) return false;
    hooks_.send_secure_attention();
    last_secure_attention_ = now;
    return true;
}

void HostServiceCore::renewal_failed(const transport::PairingTag& tag) {
    std::lock_guard lock(mutex_);
    const auto registry = load();
    const auto* device = registry.find_by_tag(tag);
    if (!device) throw std::runtime_error("device is no longer trusted");
    emit(HostEvent::service_warning, device->name, "its pairing credentials could not be renewed; retrying");
}

std::size_t HostServiceCore::forget_unlisted_pairings(const std::span<const std::string> directory_names) noexcept {
    try {
        std::lock_guard lock(mutex_);
        // A registry that is missing or cannot be read confirms nothing.
        std::error_code missing;
        if (!std::filesystem::is_regular_file(registry_path_, missing)) return 0;
        const auto registry = load();
        std::size_t forgotten{};
        bool all = true;
        for (const auto& name : directory_names) {
            const auto tag = parse_id(name);
            if (!tag || registry.find_by_tag(*tag)) continue;
            ++forgotten;
            try {
                all = (hooks_.forget_pairing && hooks_.forget_pairing(*tag)) && all;
            } catch (const std::exception&) {
                all = false;
            }
        }
        if (forgotten == 0) return 0;
        std::string detail = "forgot " + std::to_string(forgotten) +
                             (forgotten == 1 ? " pairing that is" : " pairings that are") + " not in the trusted devices";
        if (!all) detail += "; the files, certificate or keys of some could not all be deleted";
        emit(all ? HostEvent::trust_changed : HostEvent::service_warning, "", detail);
        return forgotten;
    } catch (const std::exception&) {
        return 0;
    }
}

void HostServiceCore::on_helper_lost(const time_point now) {
    std::lock_guard lock(mutex_);
    policy_.on_session_lost(now);
    end_active("helper stopped", now);
    if (pairing_) {
        // Nobody rejected it: no cooldown.
        gate_.end(*pairing_, true, now);
        pairing_.reset();
    }
}

HelperReply HostServiceCore::handle(const HelperRequest& request, const time_point now) noexcept {
    const auto value = [](const bool result) {
        return HelperReply{HelperStatus::ok, static_cast<std::uint8_t>(result ? 1U : 0U)};
    };
    try {
        switch (request.op) {
            case HelperOp::decide:
                return {HelperStatus::ok, static_cast<std::uint8_t>(decide(request.tag, request.flag, now))};
            case HelperOp::consent:
                on_consent(request.tag, request.consent, now);
                return {};
            case HelperOp::session_start:
                try {
                    on_session_start(request.tag, now);
                } catch (const std::logic_error&) {
                    return {HelperStatus::busy, std::nullopt};
                }
                return {};
            case HelperOp::activity:
                on_activity(now);
                return {};
            case HelperOp::expired:
                return value(expired(now));
            case HelperOp::session_end:
                on_session_end(request.reason, now);
                return {};
            case HelperOp::session_lost:
                on_session_lost(now);
                return {};
            case HelperOp::upsert_device:
                upsert_device(request.device);
                return {};
            case HelperOp::remember_always_accept:
                return value(remember_always_accept(request.tag));
            case HelperOp::pairing_begin:
                return value(pairing_begin(request.source, now));
            case HelperOp::pairing_end:
                pairing_end(request.source, request.flag, now);
                return {};
            case HelperOp::secure_attention:
                return value(secure_attention(now));
            case HelperOp::renewal_failed:
                renewal_failed(request.tag);
                return {};
        }
    } catch (const std::exception&) {
        // Reported as error below: the helper refuses.
    }
    return {HelperStatus::error, std::nullopt};
}

std::string HostServiceCore::manage(const std::string_view command) noexcept {
    return manage(command, std::chrono::steady_clock::now());
}

std::string HostServiceCore::manage(const std::string_view command, const time_point now) noexcept {
    try {
        std::lock_guard lock(mutex_);
        return manage_locked(command, now);
    } catch (const std::invalid_argument& error) {
        return std::string("error: ") + error.what();
    } catch (const std::exception&) {
        // Registry or storage failures: never their text, which may name a path.
        return "error: the trusted devices could not be read or written";
    }
}

std::string HostServiceCore::manage_locked(const std::string_view command, const time_point now) {
    const auto unknown = [] { return std::invalid_argument("unknown command"); };
    if (command.empty() || command.size() > maximum_management_command_bytes) throw unknown();
    const auto device_id = [](const std::string_view id) {
        const auto tag = parse_id(id);
        if (!tag) throw std::invalid_argument("not a pairing id");
        return *tag;
    };
    // rename <id> <name>: the name is the rest of the line (UTF-8).
    if (command.starts_with("rename ")) {
        const auto rest = command.substr(7);
        const auto space = rest.find(' ');
        if (space == std::string_view::npos) throw unknown();
        const auto tag = device_id(rest.substr(0, space));
        const auto name = rest.substr(space + 1U);
        if (!valid_device_name(name)) throw std::invalid_argument("not a valid device name");
        auto registry = load();
        const auto* current = registry.find_by_tag(tag);
        if (!current) throw std::invalid_argument("no such device");
        auto device = *current;
        const auto old_name = device.name;
        device.name = std::string(name);
        registry.upsert(device);
        registry.save(registry_path_);
        emit(HostEvent::trust_changed, device.name, "renamed from " + old_name);
        return "ok";
    }
    // Everything else: lowercase ASCII words.
    if (command.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_ ") != std::string_view::npos) throw unknown();
    const auto parsed = words(command, 4U);
    if (!parsed) throw unknown();
    const auto& args = *parsed;
    if (args[0] == "list" && args.size() == 1U) {
        const auto registry = load();
        std::string out = "[";
        for (const auto& device : registry.devices()) {
            if (out.size() > 1U) out.push_back(',');
            out += R"({"id":")";
            out += transport::pairing_id(device.tag);
            out += R"(","name":)";
            append_json_string(out, device.name);
            out += R"(,"always_accept":)";
            out += device.always_accept ? "true" : "false";
            out += R"(,"allow_input":)";
            out += device.allow_input ? "true" : "false";
            out += R"(,"allow_audio":)";
            out += device.allow_audio ? "true" : "false";
            if (!device.allow_clipboard) out += R"(,"allow_clipboard":false)";
            out += R"(,"paired_at":)";
            out += std::to_string(device.paired_at.time_since_epoch().count());
            out.push_back('}');
        }
        out.push_back(']');
        return out;
    }
    if (args[0] == "hosting" && args.size() == 1U) return load().hosting() ? "1" : "0";
    if (args[0] == "hosting" && args.size() == 2U) {
        if (args[1] != "0" && args[1] != "1") throw unknown();
        auto registry = load();
        const bool on = args[1] == "1";
        registry.set_hosting(on);
        registry.save(registry_path_);
        // M1: the session ends here as a disconnect on this computer (no
        // grace), before the service stops the helper.
        if (!on && active_) {
            policy_.on_session_end(EndReason::host_disconnect, now);
            end_active(end_reason_text(EndReason::host_disconnect), now);
        }
        emit(HostEvent::trust_changed, "", on ? "hosting turned on" : "hosting turned off");
        return "ok";
    }
    if (args[0] == "audio" && args.size() == 1U) return load().audio() ? "1" : "0";
    if (args[0] == "audio" && args.size() == 2U) {
        if (args[1] != "0" && args[1] != "1") throw unknown();
        auto registry = load();
        const bool on = args[1] == "1";
        registry.set_audio(on);
        registry.save(registry_path_);
        // The helper reloads the registry and grants sound by it
        // (granted_devices); a session already running keeps its grants.
        emit(HostEvent::trust_changed, "", on ? "sound sharing turned on" : "sound sharing turned off");
        return "ok";
    }
    if (args[0] == "code" && args.size() == 1U) {
        if (!hooks_.device_id) throw std::invalid_argument("no device id");
        const auto id = hooks_.device_id();
        if (id.size() != 32U || id.find_first_not_of("0123456789abcdef") != std::string::npos)
            throw std::invalid_argument("no device id");
        return id.substr(0, 8);
    }
    if (args[0] == "log" && args.size() <= 2U) {
        std::uint64_t end{};
        if (args.size() == 2U) {
            const auto* last = args[1].data() + args[1].size();
            const auto number = std::from_chars(args[1].data(), last, end);
            if (number.ec != std::errc{} || number.ptr != last || end == 0) throw unknown();
        }
        if (!hooks_.log_part) throw std::invalid_argument("no log");
        auto part = hooks_.log_part(end);
        if (part.text.size() > maximum_log_reply_bytes) throw std::invalid_argument("no log");
        return "log " + std::to_string(part.start) + '\n' + part.text;
    }
    if (args[0] == "remove" && args.size() == 2U) {
        const auto tag = device_id(args[1]);
        auto registry = load();
        const auto* current = registry.find_by_tag(tag);
        if (!current) throw std::invalid_argument("no such device");
        const auto name = current->name;
        registry.remove(tag);
        registry.save(registry_path_);
        emit(HostEvent::trust_changed, name, "removed");
        // M9: revoked above; now the pairing's own files, certificate and
        // keys. A failure is logged and changes nothing about the removal.
        if (hooks_.forget_pairing) {
            bool forgotten = false;
            try {
                forgotten = hooks_.forget_pairing(tag);
            } catch (const std::exception&) {
                // Its text may name a path: only the fact is logged.
            }
            if (!forgotten)
                emit(HostEvent::service_warning, name,
                     "removed, but its pairing files, certificate or keys could not all be deleted");
        }
        return "ok";
    }
    if (args[0] == "set" && args.size() == 4U) {
        const auto tag = device_id(args[1]);
        const auto field = args[2];
        if ((field != "always_accept" && field != "allow_input" && field != "allow_audio" &&
             field != "allow_clipboard") ||
            (args[3] != "0" && args[3] != "1"))
            throw unknown();
        const bool on = args[3] == "1";
        auto registry = load();
        const auto* current = registry.find_by_tag(tag);
        if (!current) throw std::invalid_argument("no such device");
        auto device = *current;
        if (field == "always_accept") device.always_accept = on;
        else if (field == "allow_input") device.allow_input = on;
        else if (field == "allow_audio") device.allow_audio = on;
        else device.allow_clipboard = on;
        registry.upsert(device);
        registry.save(registry_path_);
        emit(HostEvent::trust_changed, device.name, std::string(field) + (on ? " on" : " off"));
        return "ok";
    }
    throw unknown();
}

bool HostServiceCore::hosting() noexcept {
    try {
        std::lock_guard lock(mutex_);
        return load().hosting();
    } catch (const std::exception&) {
        return false;
    }
}

bool should_restart_helper(const std::uint32_t event, const std::uint32_t event_session,
                           const std::uint32_t console_session,
                           const std::optional<std::uint32_t> helper_session) noexcept {
    if (!helper_session || console_session == 0xFFFFFFFFU || event_session != console_session) return false;
    return event == static_cast<std::uint32_t>(SessionChange::logon) ||
           event == static_cast<std::uint32_t>(SessionChange::logoff) ||
           event == static_cast<std::uint32_t>(SessionChange::console_connect);
}

void SessionEventQueue::push(const std::uint32_t event, const std::uint32_t session) noexcept {
    const std::lock_guard lock(mutex_);
    if (events_.size() < capacity)
        events_.emplace_back(event, session);
    else
        overflowed_ = true;
}

SessionEventQueue::Drained SessionEventQueue::take() {
    const std::lock_guard lock(mutex_);
    Drained drained{.events = events_, .overflowed = overflowed_};
    events_.clear();  // keeps the reserved capacity
    overflowed_ = false;
    return drained;
}

bool should_restart_helper(const SessionEventQueue::Drained& drained, const std::uint32_t console_session,
                           const std::optional<std::uint32_t> helper_session) noexcept {
    if (drained.overflowed && helper_session) return true;
    return std::any_of(drained.events.begin(), drained.events.end(), [&](const auto& change) {
        return should_restart_helper(change.first, change.second, console_session, helper_session);
    });
}

bool HelperFailureReport::record(const Outcome outcome) noexcept {
    if (outcome == Outcome::ran_long_enough || outcome == Outcome::stopped) {
        reported_ = false;
        return false;
    }
    return !std::exchange(reported_, true);
}

std::string helper_failure_detail(const HelperFailureReport::Outcome outcome,
                                  const std::optional<std::uint32_t> exit_code) {
    if (outcome == HelperFailureReport::Outcome::launch_failed) return "the desktop helper could not be started; retrying";
    std::string detail = "the desktop helper stopped within a minute of starting";
    if (exit_code) detail += " (exit code " + std::to_string(*exit_code) + ")";
    return detail + "; retrying";
}

std::chrono::seconds RenewalBackoff::next() noexcept {
    const auto delay = next_;
    next_ = std::min(next_ * 2, maximum);
    return delay;
}

std::chrono::seconds HelperBackoff::next() noexcept {
    const auto delay = next_;
    next_ = std::min(next_ * 2, maximum);
    return delay;
}

}  // namespace rwn::host

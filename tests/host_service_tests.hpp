#pragma once
// Task 9: the LanPilotHost service's platform-free state, its helper and
// management wire formats, the hosting flag and secure_attention.
#include "rwn/desktop/desktop.hpp"
#include "rwn/host/host_service_core.hpp"
#include "rwn/host/session_policy.hpp"
#include "rwn/host/trust_registry.hpp"
#include "rwn/transport/pairing_selector.hpp"
#include "test_support.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <tuple>
#include <vector>

namespace host_service_tests {
using namespace std::chrono_literals;
using rwn::host::Admission;
using rwn::host::ConsentOutcome;
using rwn::host::EndReason;
using rwn::host::HelperOp;
using rwn::host::HelperReply;
using rwn::host::HelperRequest;
using rwn::host::HelperStatus;
using rwn::host::HostEvent;
using rwn::host::HostServiceCore;

class Directory {
public:
    explicit Directory(const std::string_view name)
        : root_(std::filesystem::temp_directory_path() /
                ("rwn-host-service-" + std::string(name) + "-" +
                 std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))) {
        std::filesystem::create_directories(root_);
    }
    ~Directory() {
        std::error_code ignored;
        std::filesystem::remove_all(root_, ignored);
    }
    Directory(const Directory&) = delete;
    Directory& operator=(const Directory&) = delete;
    [[nodiscard]] const std::filesystem::path& root() const { return root_; }
    [[nodiscard]] std::filesystem::path file() const { return root_ / "trusted-devices.json"; }

private:
    std::filesystem::path root_;
};

inline rwn::transport::PairingTag tag(const unsigned seed) {
    rwn::transport::PairingTag value{};
    for (std::size_t i = 0; i < value.size(); ++i)
        value[i] = static_cast<std::byte>((seed * 29U + static_cast<unsigned>(i) * 5U + 3U) & 0xffU);
    return value;
}

inline rwn::host::TrustedDevice device(const unsigned seed, std::string name, const bool always = false,
                                       const bool input = true, const bool audio = false) {
    return {.tag = tag(seed), .name = std::move(name), .always_accept = always, .allow_input = input,
            .allow_audio = audio,
            .paired_at = std::chrono::sys_seconds{std::chrono::seconds{1766140800 + seed}}};
}

inline void save(const std::filesystem::path& path, const std::vector<rwn::host::TrustedDevice>& devices,
                 const bool hosting = true) {
    rwn::host::TrustRegistry registry;
    for (const auto& entry : devices) registry.upsert(entry);
    registry.set_hosting(hosting);
    registry.save(path);
}

inline std::string read_text(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

inline rwn::host::HostServiceCore::time_point t0() {
    return rwn::host::HostServiceCore::time_point{} + std::chrono::hours{1};
}

struct Recorded {
    HostEvent event;
    std::string device;
    std::string detail;
};

struct Events {
    std::vector<Recorded> list;
    rwn::host::HostEventSink sink() {
        return [this](const HostEvent event, const std::string_view name, const std::string_view detail) {
            list.push_back({event, std::string(name), std::string(detail)});
        };
    }
    [[nodiscard]] std::size_t count(const HostEvent event) const {
        std::size_t total{};
        for (const auto& entry : list) total += entry.event == event ? 1U : 0U;
        return total;
    }
};

// ---- secure_attention on the wire ----------------------------------------------

inline void reverse_control_secure_attention_round_trips() {
    using namespace rwn::desktop;
    RWN_CHECK(static_cast<std::uint8_t>(ReverseControlType::secure_attention) == 9U);
    const ReverseControlHeader sas{
        .type = ReverseControlType::secure_attention, .flags = 0, .payload_size = 0,
        .input_epoch = 1, .sequence = 4, .occurred_at_us = 1,
    };
    const auto wire = encode_reverse_control_header(sas);
    const auto decoded = decode_reverse_control_header(wire);
    RWN_CHECK(decoded == sas);
    validate_reverse_control_payload(decoded, {});
    const std::array payload{std::byte{0}};
    auto with_payload = sas;
    with_payload.payload_size = 1;
    rwn::test::require_throws<std::invalid_argument>(
        [&] { validate_reverse_control_payload(with_payload, payload); }, "secure_attention with a payload");
    // Ctrl+Alt+Del is not activity: it never extends a session.
    RWN_CHECK(!rwn::host::counts_as_activity(ReverseControlType::secure_attention));
    auto forged = wire;
    forged.at(6) = std::byte{12};
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(decode_reverse_control_header(forged)); }, "reverse control type 12");
}

// ---- hosting in trusted-devices.json ---------------------------------------------

inline void trust_registry_hosting_round_trips() {
    const Directory directory("hosting");
    // A file written before the service existed (no "hosting") hosts.
    {
        std::ofstream out(directory.file(), std::ios::binary);
        out << R"({"version":1,"devices":[]})";
    }
    RWN_CHECK(rwn::host::TrustRegistry::load(directory.file()).hosting());
    RWN_CHECK(rwn::host::TrustRegistry{}.hosting());
    save(directory.file(), {device(1, "Desk")}, false);
    const auto text = read_text(directory.file());
    RWN_CHECK(text.find(R"("hosting":false)") != std::string::npos);
    const auto loaded = rwn::host::TrustRegistry::load(directory.file());
    RWN_CHECK(!loaded.hosting() && loaded.devices().size() == 1U);
    save(directory.file(), {}, true);
    RWN_CHECK(rwn::host::TrustRegistry::load(directory.file()).hosting());
    for (const auto* bad : {R"({"version":1,"hosting":1,"devices":[]})",
                            R"({"version":1,"hosting":true,"hosting":true,"devices":[]})",
                            R"({"version":1,"hosting":"true","devices":[]})",
                            R"({"version":1,"hosting":null,"devices":[]})"}) {
        {
            std::ofstream out(directory.file(), std::ios::binary | std::ios::trunc);
            out << bad;
        }
        rwn::test::require_throws<std::runtime_error>(
            [&] { static_cast<void>(rwn::host::TrustRegistry::load(directory.file())); }, bad);
    }
}

// ---- helper wire -----------------------------------------------------------------

inline void helper_wire_round_trips_and_is_strict() {
    std::vector<HelperRequest> requests;
    requests.push_back({.op = HelperOp::decide, .tag = tag(1), .flag = true});
    requests.push_back({.op = HelperOp::decide, .tag = tag(2), .flag = false});
    for (const auto outcome : {ConsentOutcome::accepted, ConsentOutcome::declined, ConsentOutcome::timeout,
                               ConsentOutcome::no_tray, ConsentOutcome::dropped})
        requests.push_back({.op = HelperOp::consent, .tag = tag(3), .consent = outcome});
    requests.push_back({.op = HelperOp::session_start, .tag = tag(4)});
    requests.push_back({.op = HelperOp::activity});
    requests.push_back({.op = HelperOp::expired});
    for (const auto reason : {EndReason::idle, EndReason::revoked, EndReason::busy, EndReason::rejected,
                              EndReason::host_disconnect, EndReason::viewer_closed})
        requests.push_back({.op = HelperOp::session_end, .reason = reason});
    requests.push_back({.op = HelperOp::session_lost});
    requests.push_back({.op = HelperOp::upsert_device,
                        .device = device(5, std::string(rwn::host::maximum_device_name_bytes, 'n'), true, false, true)});
    requests.push_back({.op = HelperOp::remember_always_accept, .tag = tag(6)});
    requests.push_back({.op = HelperOp::pairing_begin, .source = {std::byte{192}, std::byte{168}, std::byte{1}, std::byte{9}}});
    requests.push_back({.op = HelperOp::pairing_end, .flag = true, .source = {std::byte{10}, std::byte{0}, std::byte{0}, std::byte{1}}});
    requests.push_back({.op = HelperOp::secure_attention});
    requests.push_back({.op = HelperOp::renewal_failed, .tag = tag(7)});
    for (const auto& request : requests) {
        const auto frame = rwn::host::encode_helper_request(request);
        RWN_CHECK(frame.size() <= rwn::host::maximum_helper_frame_bytes);
        RWN_CHECK(rwn::host::decode_helper_request(frame) == request);
        // Every truncation and every extra byte is refused.
        for (std::size_t size = 0; size < frame.size(); ++size)
            rwn::test::require_throws<std::invalid_argument>(
                [&] { static_cast<void>(rwn::host::decode_helper_request(std::span(frame).first(size))); },
                "truncated helper request");
        auto longer = frame;
        longer.push_back(std::byte{0});
        rwn::test::require_throws<std::invalid_argument>(
            [&] { static_cast<void>(rwn::host::decode_helper_request(longer)); }, "helper request with trailing data");
    }
    const auto valid = rwn::host::encode_helper_request({.op = HelperOp::decide, .tag = tag(1), .flag = true});
    const auto refused = [&](std::vector<std::byte> frame, const char* what) {
        rwn::test::require_throws<std::invalid_argument>(
            [&] { static_cast<void>(rwn::host::decode_helper_request(frame)); }, what);
    };
    auto bad = valid;
    bad[0] = std::byte{'X'};
    refused(bad, "bad magic");
    bad = valid;
    bad[4] = std::byte{0};
    refused(bad, "op 0");
    bad[4] = std::byte{14};
    refused(bad, "op 14");
    bad = valid;
    bad.back() = std::byte{2};
    refused(bad, "tray flag 2");
    auto end = rwn::host::encode_helper_request({.op = HelperOp::session_end, .reason = EndReason::idle});
    end.back() = std::byte{0};
    refused(end, "end reason 0");
    end.back() = std::byte{7};
    refused(end, "end reason 7");
    auto consent = rwn::host::encode_helper_request({.op = HelperOp::consent, .tag = tag(3)});
    consent.back() = std::byte{0};
    refused(consent, "consent outcome 0");
    consent.back() = std::byte{6};
    refused(consent, "consent outcome 6");
    auto upsert = rwn::host::encode_helper_request({.op = HelperOp::upsert_device, .device = device(5, "Name")});
    upsert[4 + 3 + 12] = std::byte{0x10};
    refused(upsert, "upsert unknown flag");
    upsert = rwn::host::encode_helper_request({.op = HelperOp::upsert_device, .device = device(5, "Name")});
    upsert.back() = std::byte{0x07};  // a control character in the name
    refused(upsert, "upsert name with a control character");
    refused(std::vector<std::byte>(rwn::host::maximum_helper_frame_bytes + 1), "oversized helper frame");
    rwn::test::require_throws<std::invalid_argument>(
        [&] {
            static_cast<void>(rwn::host::encode_helper_request({.op = HelperOp::upsert_device, .device = device(5, "")}));
        },
        "encode an invalid name");

    for (const auto& reply : {HelperReply{HelperStatus::ok, std::nullopt}, HelperReply{HelperStatus::ok, 1},
                              HelperReply{HelperStatus::busy, std::nullopt},
                              HelperReply{HelperStatus::error, std::nullopt}}) {
        const auto frame = rwn::host::encode_helper_reply(reply);
        RWN_CHECK(rwn::host::decode_helper_reply(frame) == reply);
    }
    auto reply = rwn::host::encode_helper_reply({HelperStatus::ok, 1});
    reply[4] = std::byte{3};
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(rwn::host::decode_helper_reply(reply)); }, "reply status 3");
}

// ---- the service's state ------------------------------------------------------------

inline void service_core_decides_from_the_registry_and_logs_each_step() {
    const Directory directory("decide");
    Events events;
    HostServiceCore core(directory.file(), {.events = events.sink(), .send_secure_attention = {}});
    const auto now = t0();
    // Unreadable or missing entries never admit.
    rwn::test::require_throws<std::runtime_error>(
        [&] { static_cast<void>(core.decide(tag(1), true, now)); }, "decide an unknown device");
    {
        std::ofstream out(directory.file(), std::ios::binary);
        out << R"({"version":1,"devices":[)";
    }
    rwn::test::require_throws<std::runtime_error>(
        [&] { static_cast<void>(core.decide(tag(1), true, now)); }, "decide with a corrupt registry");
    RWN_CHECK(events.list.empty());
    RWN_CHECK(!core.hosting());

    save(directory.file(), {device(1, "Always", true), device(2, "Ask")});
    RWN_CHECK(core.hosting());
    // Always accept: one request, one accepted.
    RWN_CHECK(core.decide(tag(1), false, now) == Admission::admit);
    RWN_CHECK(events.count(HostEvent::request) == 1U && events.count(HostEvent::accepted) == 1U);
    RWN_CHECK(events.list.back().device == "Always");
    core.on_session_start(tag(1), now);
    RWN_CHECK(events.count(HostEvent::session_started) == 1U);
    // A second device is busy: one request, one rejected; a second start throws.
    RWN_CHECK(core.decide(tag(2), true, now) == Admission::reject_busy);
    RWN_CHECK(events.count(HostEvent::rejected) == 1U && events.list.back().device == "Ask");
    rwn::test::require_throws<std::logic_error>([&] { core.on_session_start(tag(2), now); }, "second session");
    RWN_CHECK(core.handle({.op = HelperOp::session_start, .tag = tag(2)}, now).status == HelperStatus::busy);
    core.on_session_end(EndReason::viewer_closed, now + 90s);
    RWN_CHECK(events.count(HostEvent::session_ended) == 1U);
    RWN_CHECK(events.list.back().detail.find("90 s") != std::string::npos);
    // Ending twice writes nothing more.
    core.on_session_end(EndReason::viewer_closed, now + 91s);
    core.on_session_lost(now + 91s);
    RWN_CHECK(events.count(HostEvent::session_ended) == 1U);

    // Ask, then a declined prompt: rejected once, then cooling down 10 s.
    const auto before = events.list.size();
    RWN_CHECK(core.decide(tag(2), true, now + 100s) == Admission::ask);
    RWN_CHECK(events.list.size() == before + 1U && events.list.back().event == HostEvent::request);
    core.on_consent(tag(2), ConsentOutcome::declined, now + 101s);
    RWN_CHECK(events.list.size() == before + 2U && events.list.back().event == HostEvent::rejected);
    RWN_CHECK(core.decide(tag(2), true, now + 105s) == Admission::reject_cooldown);
    RWN_CHECK(core.decide(tag(2), false, now + 112s) == Admission::reject_no_tray);
    RWN_CHECK(core.decide(tag(2), true, now + 113s) == Admission::ask);
    core.on_consent(tag(2), ConsentOutcome::accepted, now + 114s);
    RWN_CHECK(events.list.back().event == HostEvent::accepted);
    // No event ever carries more than the name and a short detail.
    for (const auto& entry : events.list)
        RWN_CHECK(entry.detail.size() < 128U && entry.detail.find('\\') == std::string::npos);
}

inline void service_core_keeps_grace_across_a_helper_restart() {
    const Directory directory("grace");
    save(directory.file(), {device(1, "Laptop")});
    HostServiceCore core(directory.file());
    const auto now = t0();
    RWN_CHECK(core.decide(tag(1), true, now) == Admission::ask);
    core.on_consent(tag(1), ConsentOutcome::accepted, now);
    core.on_session_start(tag(1), now);
    RWN_CHECK(!core.expired(now + 14min));
    core.on_activity(now + 10min);
    RWN_CHECK(!core.expired(now + 24min) && core.expired(now + 25min));
    // The helper restarts (logoff, crash): the device reconnects within
    // 2 min without a prompt, even with no tray yet.
    core.on_helper_lost(now + 11min);
    RWN_CHECK(core.decide(tag(1), false, now + 12min) == Admission::admit);
    core.on_session_start(tag(1), now + 12min);
    // Idle expiry cancels it.
    core.on_session_end(EndReason::idle, now + 27min);
    RWN_CHECK(core.decide(tag(1), false, now + 27min + 1s) == Admission::reject_no_tray);
}

// 永遠允許 devices may come back at any time without a prompt, so ending
// their session for lack of input protects nothing: it stays until one side
// ends it. Decided when the 15 minutes are over, from the list as it is then.
inline void service_core_keeps_an_always_accept_session() {
    const Directory directory("always-idle");
    save(directory.file(), {device(1, "Own", true), device(2, "Guest")});
    HostServiceCore core(directory.file());
    const auto now = t0();
    RWN_CHECK(core.decide(tag(1), false, now) == Admission::admit);
    core.on_session_start(tag(1), now);
    for (int hours = 1; hours <= 48; ++hours) RWN_CHECK(!core.expired(now + std::chrono::hours{hours}));
    // Switched off while it runs: 15 minutes from the last look.
    save(directory.file(), {device(1, "Own"), device(2, "Guest")});
    RWN_CHECK(!core.expired(now + 48h + 14min) && core.expired(now + 48h + 15min));
    core.on_session_end(EndReason::idle, now + 48h + 15min);
    // No session: nothing to keep.
    RWN_CHECK(core.expired(now + 48h + 16min));
    // A device that asks keeps the 15 minutes; an unreadable list keeps nothing.
    RWN_CHECK(core.decide(tag(2), true, now + 49h) == Admission::ask);
    core.on_consent(tag(2), ConsentOutcome::accepted, now + 49h);
    core.on_session_start(tag(2), now + 49h);
    RWN_CHECK(!core.expired(now + 49h + 14min) && core.expired(now + 49h + 15min));
    // 永遠允許 chosen at the prompt counts from then on.
    RWN_CHECK(core.remember_always_accept(tag(2)));
    RWN_CHECK(!core.expired(now + 49h + 16min));
    {
        std::ofstream out(directory.file(), std::ios::binary | std::ios::trunc);
        out << R"({"version":1,"devices":[)";
    }
    RWN_CHECK(core.expired(now + 50h));
}

inline void service_core_pairing_gate_survives_and_resets_on_helper_loss() {
    const Directory directory("gate");
    HostServiceCore core(directory.file());
    const auto now = t0();
    const rwn::host::PairingGate::Source a{std::byte{192}, std::byte{168}, std::byte{1}, std::byte{2}};
    const rwn::host::PairingGate::Source b{std::byte{192}, std::byte{168}, std::byte{1}, std::byte{3}};
    RWN_CHECK(core.pairing_begin(a, now));
    RWN_CHECK(!core.pairing_begin(b, now));  // one at a time
    core.pairing_end(a, false, now + 1s);    // rejected: a cools down 60 s
    RWN_CHECK(!core.pairing_begin(a, now + 30s));
    RWN_CHECK(core.pairing_begin(b, now + 30s));
    // The helper dies mid-pairing: the slot is freed with no cooldown.
    core.on_helper_lost(now + 31s);
    RWN_CHECK(core.pairing_begin(b, now + 32s));
    core.pairing_end(b, true, now + 33s);
    RWN_CHECK(core.pairing_begin(a, now + 62s));
    core.pairing_end(a, true, now + 63s);
    // Over the wire as well.
    const auto reply = core.handle({.op = HelperOp::pairing_begin, .source = b}, now + 64s);
    RWN_CHECK(reply.status == HelperStatus::ok && reply.value == 1);
}

inline void service_core_writes_the_registry_with_events() {
    const Directory directory("writes");
    Events events;
    HostServiceCore core(directory.file(), {.events = events.sink(), .send_secure_attention = {}});
    core.upsert_device(device(1, "New PC"));
    RWN_CHECK(events.count(HostEvent::paired) == 1U && events.list.back().device == "New PC");
    // Always accept sets only that flag, on the registry as it is now.
    {
        auto registry = rwn::host::TrustRegistry::load(directory.file());
        auto edited = *registry.find_by_tag(tag(1));
        edited.name = "Edited";
        edited.allow_input = false;
        registry.upsert(edited);
        registry.save(directory.file());
    }
    RWN_CHECK(core.remember_always_accept(tag(1)));
    const auto stored = *rwn::host::TrustRegistry::load(directory.file()).find_by_tag(tag(1));
    RWN_CHECK(stored.always_accept && stored.name == "Edited" && !stored.allow_input);
    RWN_CHECK(events.count(HostEvent::trust_changed) == 1U && events.list.back().device == "Edited");
    // A removal made meanwhile stays.
    save(directory.file(), {});
    RWN_CHECK(!core.remember_always_accept(tag(1)));
    RWN_CHECK(rwn::host::TrustRegistry::load(directory.file()).devices().empty());
    RWN_CHECK(events.count(HostEvent::trust_changed) == 1U);
    // Hosting survives every write.
    save(directory.file(), {}, false);
    core.upsert_device(device(2, "Other"));
    RWN_CHECK(!rwn::host::TrustRegistry::load(directory.file()).hosting());
}

inline void service_core_sends_secure_attention_only_in_an_input_session() {
    const Directory directory("sas");
    save(directory.file(), {device(1, "Viewer", true, false), device(2, "Control", true, true)});
    int sent{};
    HostServiceCore core(directory.file(), {.events = {}, .send_secure_attention = [&] { ++sent; }});
    const auto now = t0();
    // No session: refused.
    RWN_CHECK(!core.secure_attention(now));
    // A view-only session: refused.
    RWN_CHECK(core.decide(tag(1), true, now) == Admission::admit);
    core.on_session_start(tag(1), now);
    RWN_CHECK(!core.secure_attention(now + 1s));
    core.on_session_end(EndReason::viewer_closed, now + 2s);
    // An input session: sent, at most once per second.
    RWN_CHECK(core.decide(tag(2), true, now + 3s) == Admission::admit);
    core.on_session_start(tag(2), now + 3s);
    RWN_CHECK(core.secure_attention(now + 4s) && sent == 1);
    RWN_CHECK(!core.secure_attention(now + 4s + 500ms) && sent == 1);
    const auto reply = core.handle({.op = HelperOp::secure_attention}, now + 6s);
    RWN_CHECK(reply.status == HelperStatus::ok && reply.value == 1 && sent == 2);
    // Input revoked in the registry meanwhile: refused.
    save(directory.file(), {device(1, "Viewer", true, false), device(2, "Control", true, false)});
    RWN_CHECK(!core.secure_attention(now + 8s) && sent == 2);
    // After the session ends: refused.
    save(directory.file(), {device(1, "Viewer", true, false), device(2, "Control", true, true)});
    core.on_session_lost(now + 9s);
    RWN_CHECK(!core.secure_attention(now + 11s) && sent == 2);
}

inline void service_core_management_commands() {
    const Directory directory("manage");
    Events events;
    HostServiceCore core(directory.file(), {.events = events.sink(), .send_secure_attention = {}});
    RWN_CHECK(core.manage("list") == "[]");
    RWN_CHECK(core.manage("hosting") == "1");
    save(directory.file(), {device(1, "Office \"PC\""), device(2, "Laptop")});
    const auto id = rwn::transport::pairing_id(tag(1));
    const auto listed = core.manage("list");
    RWN_CHECK(listed.starts_with(R"([{"id":")" + id + R"(","name":"Office \"PC\"","always_accept":false,)"));
    RWN_CHECK(listed.ends_with("}]"));
    RWN_CHECK(core.manage("set " + id + " always_accept 1") == "ok");
    RWN_CHECK(core.manage("set " + id + " allow_input 0") == "ok");
    RWN_CHECK(core.manage("set " + id + " allow_audio 1") == "ok");
    {
        const auto stored = *rwn::host::TrustRegistry::load(directory.file()).find_by_tag(tag(1));
        RWN_CHECK(stored.always_accept && !stored.allow_input && stored.allow_audio && stored.allow_clipboard);
        RWN_CHECK(core.manage("set " + id + " allow_clipboard 0") == "ok");
        RWN_CHECK(!rwn::host::TrustRegistry::load(directory.file()).find_by_tag(tag(1))->allow_clipboard);
        RWN_CHECK(!rwn::host::parse_trusted_device_list(core.manage("list")).front().allow_clipboard);
        RWN_CHECK(core.manage("set " + id + " allow_clipboard 1") == "ok");
    }
    RWN_CHECK(core.manage("rename " + id + " Front desk PC") == "ok");
    RWN_CHECK(rwn::host::TrustRegistry::load(directory.file()).find_by_tag(tag(1))->name == "Front desk PC");
    // Names follow TrustRegistry's rules.
    RWN_CHECK(core.manage("rename " + id + " " + std::string(65, 'x')).starts_with("error: "));
    RWN_CHECK(core.manage("rename " + id + " bad\x01name").starts_with("error: "));
    RWN_CHECK(core.manage("rename " + id + " \xE2\x80\xAE" "evil").starts_with("error: "));
    RWN_CHECK(core.manage("rename " + id + " ").starts_with("error: "));
    RWN_CHECK(core.manage("remove " + id) == "ok");
    RWN_CHECK(!rwn::host::TrustRegistry::load(directory.file()).find_by_tag(tag(1)));
    RWN_CHECK(core.manage("remove " + id).starts_with("error: "));
    RWN_CHECK(core.manage("hosting 0") == "ok" && core.manage("hosting") == "0" && !core.hosting());
    RWN_CHECK(!rwn::host::TrustRegistry::load(directory.file()).hosting());
    RWN_CHECK(core.manage("hosting 1") == "ok" && core.hosting());
    // Every change wrote one trust_changed event.
    RWN_CHECK(events.count(HostEvent::trust_changed) == 9U);
    const auto other = rwn::transport::pairing_id(tag(2));
    for (const auto& bad : std::vector<std::string>{std::string{}, std::string("LIST"), std::string("list "), std::string(" list"),
                            std::string("list extra"), "set " + other + " always_accept 2",
                            "set " + other + " always_accept", "set " + other + " admin 1",
                            "set " + other.substr(1) + " always_accept 1",
                            "set " + std::string(24, 'G') + " always_accept 1", "set  " + other + " always_accept 1",
                            std::string("remove"), std::string("hosting 2"), std::string("hosting  1"),
                            std::string("frobnicate"),
                            "set " + other + " always_accept 1\n",
                            std::string(rwn::host::maximum_management_command_bytes + 1, 'l')})
        RWN_CHECK(core.manage(bad).starts_with("error: "));
    RWN_CHECK(events.count(HostEvent::trust_changed) == 9U);
    // A corrupt registry is never overwritten by a change.
    {
        std::ofstream out(directory.file(), std::ios::binary | std::ios::trunc);
        out << R"({"version":1,"devices":[)";
    }
    RWN_CHECK(core.manage("hosting 1").starts_with("error: "));
    RWN_CHECK(core.manage("list").starts_with("error: "));
    RWN_CHECK(read_text(directory.file()) == R"({"version":1,"devices":[)");
}

inline void management_caller_must_be_the_console_user() {
    using rwn::host::ManagementCaller;
    using rwn::host::management_caller_allowed;
    RWN_CHECK(management_caller_allowed(
        {.session_id = 1, .interactive = true, .service_account = false, .console_user = true}, 1));
    // M8: the console session, interactive, but not the user signed in there
    // (another account's token, for example via runas /netonly or a
    // scheduled task with "run only when logged on").
    RWN_CHECK(!management_caller_allowed({.session_id = 1, .interactive = true, .service_account = false}, 1));
    // Another session (a second signed-in user, a remote desktop session).
    RWN_CHECK(!management_caller_allowed(
        {.session_id = 2, .interactive = true, .service_account = false, .console_user = true}, 1));
    // Session 0 services and service accounts.
    RWN_CHECK(!management_caller_allowed({.session_id = 0, .interactive = false, .service_account = true}, 1));
    RWN_CHECK(!management_caller_allowed(
        {.session_id = 1, .interactive = true, .service_account = true, .console_user = true}, 1));
    // A non-interactive token (batch, network logon) in the console session.
    RWN_CHECK(!management_caller_allowed(
        {.session_id = 1, .interactive = false, .service_account = false, .console_user = true}, 1));
    // No console session (switching).
    RWN_CHECK(!management_caller_allowed(
        {.session_id = 0xFFFFFFFFU, .interactive = true, .service_account = false, .console_user = true}, 0xFFFFFFFFU));
}

inline void helper_backoff_doubles_to_30s() {
    rwn::host::HelperBackoff backoff;
    std::vector<std::chrono::seconds> delays;
    for (int i = 0; i < 8; ++i) delays.push_back(backoff.next());
    RWN_CHECK((delays == std::vector<std::chrono::seconds>{1s, 2s, 4s, 8s, 16s, 30s, 30s, 30s}));
    backoff.reset();
    RWN_CHECK(backoff.next() == 1s);
}

// ---- fix round 1 ----------------------------------------------------------------

// I1: a logon, logoff or console connect in the console session restarts the
// helper (its tray user and consent pipe are fixed at start); nothing else does.
inline void helper_restarts_on_console_session_changes() {
    using rwn::host::SessionChange;
    using rwn::host::should_restart_helper;
    constexpr std::uint32_t console = 3;
    constexpr std::uint32_t none = 0xFFFFFFFFU;
    for (const auto event : {SessionChange::logon, SessionChange::logoff, SessionChange::console_connect})
        RWN_CHECK(should_restart_helper(static_cast<std::uint32_t>(event), console, console, console));
    // Not in the console session, or no helper, or no console.
    for (const auto event : {SessionChange::logon, SessionChange::logoff, SessionChange::console_connect}) {
        RWN_CHECK(!should_restart_helper(static_cast<std::uint32_t>(event), 7, console, console));
        RWN_CHECK(!should_restart_helper(static_cast<std::uint32_t>(event), console, console, std::nullopt));
        RWN_CHECK(!should_restart_helper(static_cast<std::uint32_t>(event), none, none, console));
    }
    // Every other change leaves the helper alone.
    for (const auto event : {SessionChange::console_disconnect, SessionChange::remote_connect,
                             SessionChange::remote_disconnect, SessionChange::lock, SessionChange::unlock,
                             SessionChange::remote_control, SessionChange::create, SessionChange::terminate})
        RWN_CHECK(!should_restart_helper(static_cast<std::uint32_t>(event), console, console, console));
    RWN_CHECK(!should_restart_helper(0, console, console, console));
    RWN_CHECK(!should_restart_helper(99, console, console, console));
}

// N4: session changes queue for the supervisor, at most 64 between drains.
// If more arrive, the ones lost might have been a logon, so an overflow
// forces a helper restart, once.
inline void session_event_overflow_forces_a_restart() {
    using rwn::host::SessionChange;
    using rwn::host::SessionEventQueue;
    constexpr std::uint32_t console = 3;
    const auto lock = static_cast<std::uint32_t>(SessionChange::lock);
    SessionEventQueue queue;
    for (std::size_t i = 0; i < SessionEventQueue::capacity; ++i) queue.push(lock, console);
    auto drained = queue.take();
    RWN_CHECK(drained.events.size() == SessionEventQueue::capacity && !drained.overflowed);
    RWN_CHECK(!rwn::host::should_restart_helper(drained, console, console));
    // One more than fits: the 65th (a logon, say) is lost, so restart.
    for (std::size_t i = 0; i <= SessionEventQueue::capacity; ++i) queue.push(lock, console);
    drained = queue.take();
    RWN_CHECK(drained.events.size() == SessionEventQueue::capacity && drained.overflowed);
    RWN_CHECK(rwn::host::should_restart_helper(drained, console, console));
    // Without a helper there is nothing to restart.
    RWN_CHECK(!rwn::host::should_restart_helper(drained, console, std::nullopt));
    // The flag is cleared by the drain.
    drained = queue.take();
    RWN_CHECK(drained.events.empty() && !drained.overflowed);
    // A queued logon still restarts as before (I1).
    queue.push(static_cast<std::uint32_t>(SessionChange::logon), console);
    RWN_CHECK(rwn::host::should_restart_helper(queue.take(), console, console));
}

// M1: `hosting 0` ends the active session as a disconnect on this computer,
// so no grace lets the device back in without a prompt when hosting returns.
inline void hosting_off_ends_the_session_without_grace() {
    const Directory directory("hosting-off");
    save(directory.file(), {device(1, "Laptop")});
    Events events;
    HostServiceCore core(directory.file(), {.events = events.sink(), .send_secure_attention = {}});
    const auto now = t0();
    RWN_CHECK(core.decide(tag(1), true, now) == Admission::ask);
    core.on_consent(tag(1), ConsentOutcome::accepted, now);
    core.on_session_start(tag(1), now);
    RWN_CHECK(core.manage("hosting 0", now + 1min) == "ok");
    RWN_CHECK(events.count(HostEvent::session_ended) == 1U);
    RWN_CHECK(events.list.back().event == HostEvent::trust_changed);
    for (const auto& entry : events.list)
        if (entry.event == HostEvent::session_ended)
            RWN_CHECK(entry.device == "Laptop" && entry.detail.starts_with("disconnected on this computer"));
    // The service then stops the helper; nothing more ends.
    core.on_helper_lost(now + 1min);
    RWN_CHECK(events.count(HostEvent::session_ended) == 1U);
    RWN_CHECK(core.manage("hosting 1", now + 2min) == "ok");
    RWN_CHECK(core.decide(tag(1), false, now + 2min) == Admission::reject_no_tray);
    // With no session, hosting 0 ends nothing.
    RWN_CHECK(core.manage("hosting 0", now + 3min) == "ok");
    RWN_CHECK(events.count(HostEvent::session_ended) == 1U);
}

// M7 (spec 5.8): each way a prompt ends has its own rejected text, so the
// log tells "declined" from "no answer", "no tray" and "rate-limited". All
// but no tray start the 10 s cooldown.
inline void consent_outcomes_are_told_apart() {
    const Directory directory("consent-outcomes");
    save(directory.file(), {device(1, "Laptop")});
    Events events;
    HostServiceCore core(directory.file(), {.events = events.sink(), .send_secure_attention = {}});
    auto now = t0();
    const auto rejected_with = [&](const ConsentOutcome outcome) {
        RWN_CHECK(core.decide(tag(1), true, now) == Admission::ask);
        core.on_consent(tag(1), outcome, now);
        RWN_CHECK(events.list.back().event == HostEvent::rejected && events.list.back().device == "Laptop");
        const auto detail = events.list.back().detail;
        const bool cooling = core.decide(tag(1), true, now + 1s) == Admission::reject_cooldown;
        now += 1min;
        return std::pair{detail, cooling};
    };
    const auto declined = rejected_with(ConsentOutcome::declined);
    const auto timeout = rejected_with(ConsentOutcome::timeout);
    const auto dropped = rejected_with(ConsentOutcome::dropped);
    const auto no_tray = rejected_with(ConsentOutcome::no_tray);
    RWN_CHECK(declined.first == "declined at the prompt" && declined.second);
    RWN_CHECK(timeout.first == "no answer at the prompt in time" && timeout.second);
    RWN_CHECK(dropped.first == "the prompt closed without an answer" && dropped.second);
    RWN_CHECK(no_tray.first == "nobody signed in to answer" && !no_tray.second);
    // Rate-limited: refused at decide, with its own text.
    RWN_CHECK(core.decide(tag(1), true, now) == Admission::ask);
    core.on_consent(tag(1), ConsentOutcome::declined, now);
    RWN_CHECK(core.decide(tag(1), true, now + 2s) == Admission::reject_cooldown);
    RWN_CHECK(events.list.back().detail == "rate-limited: rejected less than 10 seconds ago");
    // Accepted.
    RWN_CHECK(core.decide(tag(1), true, now + 20s) == Admission::ask);
    core.on_consent(tag(1), ConsentOutcome::accepted, now + 20s);
    RWN_CHECK(events.list.back().event == HostEvent::accepted && events.list.back().detail == "accepted at the prompt");
    // Over the helper pipe, the outcome arrives as sent.
    core.on_session_start(tag(1), now + 21s);
    core.on_session_end(EndReason::viewer_closed, now + 22s);
    RWN_CHECK(core.decide(tag(1), true, now + 40s) == Admission::ask);
    RWN_CHECK(core.handle({.op = HelperOp::consent, .tag = tag(1), .consent = ConsentOutcome::timeout}, now + 40s)
                  .status == rwn::host::HelperStatus::ok);
    RWN_CHECK(events.list.back().detail == "no answer at the prompt in time");
}

// M9 (spec 5.3 #8, 5.4): `remove <id>` revokes first (the registry), then
// forgets the pairing's journal, certificate and keys through the service's
// hook. A failure there is logged and never undoes or blocks the removal.
inline void remove_forgets_the_pairing_after_revoking() {
    const Directory directory("remove-forgets");
    save(directory.file(), {device(1, "Laptop"), device(2, "Desk")});
    Events events;
    std::vector<rwn::transport::PairingTag> forgotten;
    bool still_listed = true;
    int mode = 0;  // 0 all gone, 1 some left, 2 throws
    HostServiceCore core(directory.file(),
                         {.events = events.sink(),
                          .send_secure_attention = {},
                          .forget_pairing = [&](const rwn::transport::PairingTag& removed) {
                              forgotten.push_back(removed);
                              // Revocation came first: the registry no longer has it.
                              still_listed =
                                  rwn::host::TrustRegistry::load(directory.file()).find_by_tag(removed) != nullptr;
                              if (mode == 2) throw std::runtime_error("C:\\ProgramData\\secret path");
                              return mode == 0;
                          }});
    const auto first = rwn::transport::pairing_id(tag(1));
    RWN_CHECK(core.manage("remove " + first) == "ok");
    RWN_CHECK(forgotten.size() == 1U && forgotten.back() == tag(1) && !still_listed);
    RWN_CHECK(events.count(HostEvent::service_warning) == 0U);
    // Something left behind: still removed, and logged (no path, no error text).
    save(directory.file(), {device(1, "Laptop"), device(2, "Desk")});
    mode = 1;
    RWN_CHECK(core.manage("remove " + first) == "ok");
    RWN_CHECK(!rwn::host::TrustRegistry::load(directory.file()).find_by_tag(tag(1)));
    RWN_CHECK(events.count(HostEvent::service_warning) == 1U);
    RWN_CHECK(events.list.back().device == "Laptop" &&
              events.list.back().detail == "removed, but its pairing files, certificate or keys could not all be "
                                           "deleted");
    mode = 2;
    const auto second = rwn::transport::pairing_id(tag(2));
    RWN_CHECK(core.manage("remove " + second) == "ok");
    RWN_CHECK(!rwn::host::TrustRegistry::load(directory.file()).find_by_tag(tag(2)));
    RWN_CHECK(events.count(HostEvent::service_warning) == 2U);
    RWN_CHECK(events.list.back().detail.find('\\') == std::string::npos);
    // An unknown id forgets nothing.
    RWN_CHECK(core.manage("remove " + second).starts_with("error: "));
    RWN_CHECK(forgotten.size() == 3U);
}

// ---- final review ---------------------------------------------------------------

// I2: a pairing whose credentials could not be renewed is retried in 30 s,
// backing off to 5 min, instead of waiting for the hourly reload.
inline void renewal_retry_backs_off_to_5min() {
    rwn::host::RenewalBackoff backoff;
    std::vector<std::chrono::seconds> delays;
    for (int i = 0; i < 7; ++i) delays.push_back(backoff.next());
    RWN_CHECK((delays == std::vector<std::chrono::seconds>{30s, 60s, 120s, 240s, 300s, 300s, 300s}));
    backoff.reset();
    RWN_CHECK(backoff.next() == 30s);
    RWN_CHECK(rwn::host::RenewalBackoff::maximum < std::chrono::hours{1});
}

// I2: the helper reports a device's first renewal failure; the service logs
// one warning with the device's name and a fixed text (never the error,
// which may name a path or a store). A device no longer listed logs nothing.
inline void renewal_failure_logs_a_warning() {
    const Directory directory("renewal-failed");
    save(directory.file(), {device(1, "Laptop")});
    Events events;
    HostServiceCore core(directory.file(), {.events = events.sink(), .send_secure_attention = {}});
    const auto reply = core.handle({.op = HelperOp::renewal_failed, .tag = tag(1)}, t0());
    RWN_CHECK(reply.status == HelperStatus::ok);
    RWN_CHECK(events.count(HostEvent::service_warning) == 1U);
    RWN_CHECK(events.list.back().device == "Laptop" &&
              events.list.back().detail == "its pairing credentials could not be renewed; retrying");
    RWN_CHECK(core.handle({.op = HelperOp::renewal_failed, .tag = tag(2)}, t0()).status == HelperStatus::error);
    RWN_CHECK(events.count(HostEvent::service_warning) == 1U);
}

// m6: a helper that cannot start, or stops within a minute of starting (a
// port in use, say), is reported once per failure run, not on every retry.
// A helper that ran long enough, or a deliberate stop, ends the run.
inline void helper_failures_report_once_per_run() {
    using Outcome = rwn::host::HelperFailureReport::Outcome;
    rwn::host::HelperFailureReport report;
    RWN_CHECK(report.record(Outcome::launch_failed));
    RWN_CHECK(!report.record(Outcome::launch_failed));
    RWN_CHECK(!report.record(Outcome::exited_early));
    RWN_CHECK(!report.record(Outcome::exited_early));
    RWN_CHECK(!report.record(Outcome::ran_long_enough));
    RWN_CHECK(report.record(Outcome::exited_early));
    RWN_CHECK(!report.record(Outcome::stopped));
    RWN_CHECK(report.record(Outcome::launch_failed));
    RWN_CHECK(!report.record(Outcome::launch_failed));
    // The event text names no path or error, only the exit code.
    RWN_CHECK(rwn::host::helper_failure_detail(Outcome::launch_failed, std::nullopt) ==
              "the desktop helper could not be started; retrying");
    RWN_CHECK(rwn::host::helper_failure_detail(Outcome::exited_early, 3U) ==
              "the desktop helper stopped within a minute of starting (exit code 3); retrying");
}

// m4: at service start, a pairing directory whose device is not in the
// registry (a removal whose forget failed, a helper stopped between moving
// a pairing into place and listing it) is forgotten with its certificate and
// keys, and logged once. Only pairing ids are touched (not pending), never
// a listed device, and nothing when the registry is missing or unreadable.
inline void service_start_forgets_unlisted_pairings() {
    const Directory directory("sweep");
    std::vector<rwn::transport::PairingTag> forgotten;
    bool fail_one = false;
    Events events;
    HostServiceCore core(directory.file(),
                         {.events = events.sink(),
                          .send_secure_attention = {},
                          .forget_pairing = [&](const rwn::transport::PairingTag& removed) {
                              forgotten.push_back(removed);
                              return !(fail_one && removed == tag(3));
                          }});
    const auto id = [](const unsigned seed) { return rwn::transport::pairing_id(tag(seed)); };
    const std::vector<std::string> names{id(1), id(2), id(3), "pending", "PENDING", id(4).substr(1), "..",
                                         std::string(24, 'G')};
    // No registry file yet: nothing is known to be unlisted.
    RWN_CHECK(core.forget_unlisted_pairings(names) == 0U && forgotten.empty() && events.list.empty());
    // Unreadable: nothing either.
    {
        std::ofstream corrupt(directory.file(), std::ios::binary | std::ios::trunc);
        corrupt << "{";
    }
    RWN_CHECK(core.forget_unlisted_pairings(names) == 0U && forgotten.empty() && events.list.empty());
    save(directory.file(), {device(1, "Laptop")});
    RWN_CHECK(core.forget_unlisted_pairings(names) == 2U);
    RWN_CHECK((forgotten == std::vector<rwn::transport::PairingTag>{tag(2), tag(3)}));
    RWN_CHECK(events.list.size() == 1U && events.list.back().event == HostEvent::trust_changed &&
              events.list.back().device.empty() &&
              events.list.back().detail == "forgot 2 pairings that are not in the trusted devices");
    // One left behind: still logged once, as a warning.
    forgotten.clear();
    fail_one = true;
    RWN_CHECK(core.forget_unlisted_pairings(names) == 2U && forgotten.size() == 2U);
    RWN_CHECK(events.list.size() == 2U && events.list.back().event == HostEvent::service_warning &&
              events.list.back().detail == "forgot 2 pairings that are not in the trusted devices; the files, "
                                           "certificate or keys of some could not all be deleted");
    // Nothing unlisted: nothing logged.
    forgotten.clear();
    RWN_CHECK(core.forget_unlisted_pairings(std::vector<std::string>{id(1), "pending"}) == 0U && forgotten.empty());
    RWN_CHECK(events.list.size() == 2U);
}

// ---- Plan 2 Task 4: the global sound switch and the device code -------------------

// "audio" (分享系統聲音) follows "hosting": optional, written only when off, a
// file without it (older files) shares sound as each device's allow_audio says.
inline void trust_registry_audio_round_trips() {
    const Directory directory("audio");
    {
        std::ofstream out(directory.file(), std::ios::binary);
        out << R"({"version":1,"devices":[]})";
    }
    RWN_CHECK(rwn::host::TrustRegistry::load(directory.file()).audio());
    RWN_CHECK(rwn::host::TrustRegistry{}.audio());
    {
        rwn::host::TrustRegistry registry;
        registry.upsert(device(1, "Desk", false, true, true));
        registry.save(directory.file());
        // On: the version 1 bytes exactly, without "audio".
        RWN_CHECK(read_text(directory.file()).find("\"audio\"") == std::string::npos);
        registry.set_audio(false);
        registry.set_hosting(false);
        registry.save(directory.file());
    }
    const auto text = read_text(directory.file());
    RWN_CHECK(text.starts_with(R"({"version":1,"hosting":false,"audio":false,"devices":[)"));
    const auto loaded = rwn::host::TrustRegistry::load(directory.file());
    RWN_CHECK(!loaded.audio() && !loaded.hosting() && loaded.devices().size() == 1U);
    // The stored per-device choice is kept; only the grant is masked.
    RWN_CHECK(loaded.devices()[0].allow_audio);
    const auto granted = loaded.granted_devices();
    RWN_CHECK(granted.size() == 1U && !granted[0].allow_audio && granted[0].allow_input && granted[0].name == "Desk");
    {
        auto on = loaded;
        on.set_audio(true);
        RWN_CHECK(on.granted_devices()[0].allow_audio);
    }
    // Any member order is accepted; a bad or repeated "audio" is not.
    {
        std::ofstream out(directory.file(), std::ios::binary | std::ios::trunc);
        out << R"({"audio":false,"devices":[],"version":1})";
    }
    RWN_CHECK(!rwn::host::TrustRegistry::load(directory.file()).audio());
    for (const auto* bad : {R"({"version":1,"audio":0,"devices":[]})",
                            R"({"version":1,"audio":false,"audio":false,"devices":[]})",
                            R"({"version":1,"audio":"false","devices":[]})",
                            R"({"version":1,"audio":null,"devices":[]})",
                            R"({"version":1,"Audio":false,"devices":[]})"}) {
        {
            std::ofstream out(directory.file(), std::ios::binary | std::ios::trunc);
            out << bad;
        }
        rwn::test::require_throws<std::runtime_error>(
            [&] { static_cast<void>(rwn::host::TrustRegistry::load(directory.file())); }, bad);
    }
}

// `audio` / `audio 0|1` and `code` on the management pipe; the session event
// names sound only when both switches allow it.
inline void service_core_audio_and_code_commands() {
    const Directory directory("manage-audio");
    save(directory.file(), {device(1, "Laptop", false, true, true)});
    Events events;
    HostServiceCore core(directory.file(),
                         {.events = events.sink(),
                          .send_secure_attention = {},
                          .forget_pairing = {},
                          .device_id = [] { return std::string("7f3a91c2d4e5f60718293a4b5c6d7e8f"); }});
    RWN_CHECK(core.manage("audio") == "1");
    RWN_CHECK(core.manage("audio 0") == "ok" && core.manage("audio") == "0");
    RWN_CHECK(!rwn::host::TrustRegistry::load(directory.file()).audio());
    RWN_CHECK(events.list.back().event == HostEvent::trust_changed && events.list.back().device.empty());
    // A change of the switch keeps every device and its stored choices.
    RWN_CHECK(rwn::host::TrustRegistry::load(directory.file()).find_by_tag(tag(1))->allow_audio);
    for (const auto* bad : {"audio 2", "audio  0", "audio 0 1", "audio true", "AUDIO 0"})
        RWN_CHECK(core.manage(bad).starts_with("error: "));
    const auto now = t0();
    RWN_CHECK(core.decide(tag(1), true, now) == Admission::ask);
    core.on_consent(tag(1), ConsentOutcome::accepted, now);
    core.on_session_start(tag(1), now);
    RWN_CHECK(events.list.back().event == HostEvent::session_started &&
              events.list.back().detail == "keyboard and mouse, clipboard");
    core.on_session_end(EndReason::viewer_closed, now + 1s);
    RWN_CHECK(core.manage("audio 1") == "ok" && core.manage("audio") == "1");
    RWN_CHECK(rwn::host::TrustRegistry::load(directory.file()).audio());
    RWN_CHECK(core.decide(tag(1), true, now + 1min) == Admission::ask);
    core.on_consent(tag(1), ConsentOutcome::accepted, now + 1min);
    core.on_session_start(tag(1), now + 1min);
    RWN_CHECK(events.list.back().detail == "keyboard and mouse, sound, clipboard");
    // `code`: the first 8 hex digits of the device id, never more.
    RWN_CHECK(core.manage("code") == "7f3a91c2");
    RWN_CHECK(core.manage("code 1").starts_with("error: "));
    HostServiceCore without(directory.file(), {});
    RWN_CHECK(without.manage("code").starts_with("error: "));
    HostServiceCore malformed(directory.file(), {.events = {}, .send_secure_attention = {}, .forget_pairing = {},
                                                 .device_id = [] { return std::string("not hex"); }});
    RWN_CHECK(malformed.manage("code").starts_with("error: "));
}

// `log` on the management pipe: the host log in parts, each with the place the
// one before it ends.
inline void service_core_log_command() {
    const Directory directory("manage-log");
    std::vector<std::uint64_t> asked;
    HostServiceCore core(directory.file(), {.events = {}, .send_secure_attention = {}, .forget_pairing = {},
                                            .device_id = {},
                                            .log_part = [&](const std::uint64_t end) {
                                                asked.push_back(end);
                                                return end == 0 ? rwn::host::HostLogPart{120, "newer\r\n"}
                                                                : rwn::host::HostLogPart{0, "older\r\n"};
                                            }});
    RWN_CHECK(core.manage("log") == "log 120\nnewer\r\n");
    RWN_CHECK(core.manage("log 120") == "log 0\nolder\r\n");
    RWN_CHECK((asked == std::vector<std::uint64_t>{0, 120}));
    for (const auto* bad : {"log 0", "log -1", "log x", "log 1x", "log  1", "log 1 2", "LOG", "log 99999999999999999999999"})
        RWN_CHECK(core.manage(bad) == "error: unknown command");
    RWN_CHECK(asked.size() == 2U);
    HostServiceCore without(directory.file(), {});
    RWN_CHECK(without.manage("log") == "error: no log");
    HostServiceCore oversize(directory.file(), {.events = {}, .send_secure_attention = {}, .forget_pairing = {},
                                                .device_id = {}, .log_part = [](std::uint64_t) {
                                                    return rwn::host::HostLogPart{
                                                        0, std::string(rwn::host::maximum_log_reply_bytes + 1U, 'x')};
                                                }});
    RWN_CHECK(oversize.manage("log") == "error: no log");
}

}  // namespace host_service_tests

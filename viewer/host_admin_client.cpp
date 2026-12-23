// The 這台電腦 tab's management client. See host_admin_client.hpp.
#include "host_admin_client.hpp"

#include "rwn/host/host_service_core.hpp"
#include "rwn/platform/windows/host_service.hpp"
#include "rwn/transport/pairing_selector.hpp"

#include <windows.h>

#include <charconv>
#include <cstdint>
#include <fstream>
#include <stdexcept>
#include <utility>

namespace rwn::app {

namespace {

constexpr std::size_t pairing_id_characters = 24;
constexpr std::size_t device_code_digits = 8;

[[nodiscard]] bool lower_hex(const std::string_view text) {
    return text.find_first_not_of("0123456789abcdef") == std::string_view::npos;
}

[[nodiscard]] bool valid_id(const std::string_view id) {
    return id.size() == pairing_id_characters && lower_hex(id);
}

struct ServiceHandle {
    SC_HANDLE value{};
    explicit ServiceHandle(const SC_HANDLE handle) : value(handle) {}
    ~ServiceHandle() {
        if (value) CloseServiceHandle(value);
    }
    ServiceHandle(const ServiceHandle&) = delete;
    ServiceHandle& operator=(const ServiceHandle&) = delete;
};

// Only what a standard user may ask the SCM: does LanPilotHost exist, and
// does it run. A status that cannot be read is tried through the pipe.
[[nodiscard]] ServiceStatus query_service_status() {
    const ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!manager.value) return ServiceStatus::running;
    const std::wstring name(rwn::platform::windows::host_service_name);
    const ServiceHandle service(OpenServiceW(manager.value, name.c_str(), SERVICE_QUERY_STATUS));
    if (!service.value)
        return GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST ? ServiceStatus::missing : ServiceStatus::running;
    SERVICE_STATUS status{};
    if (!QueryServiceStatus(service.value, &status)) return ServiceStatus::running;
    return status.dwCurrentState == SERVICE_RUNNING ? ServiceStatus::running : ServiceStatus::stopped;
}

}  // namespace

HostAdminTransport system_host_admin_transport() {
    return {
        .status = query_service_status,
        // Verifies the server (rwn-desktop-agent.exe in the protected
        // %ProgramFiles%\LanPilot\host, LocalSystem) before sending.
        .send = [](const std::string_view command) {
            return rwn::platform::windows::send_host_admin_command(command);
        },
    };
}

std::optional<std::vector<rwn::host::TrustedDevice>> parse_host_device_list(const std::string_view reply) {
    if (reply.size() > maximum_host_admin_reply_bytes) return std::nullopt;
    try {
        return rwn::host::parse_trusted_device_list(reply);
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

std::optional<bool> parse_host_flag(const std::string_view reply) {
    if (reply == "1") return true;
    if (reply == "0") return false;
    return std::nullopt;
}

std::optional<std::string> parse_device_code(const std::string_view reply) {
    if (reply.size() != device_code_digits || !lower_hex(reply)) return std::nullopt;
    std::string code;
    for (std::size_t i = 0; i < reply.size(); ++i) {
        if (i == device_code_digits / 2) code.push_back('-');
        const char digit = reply[i];
        code.push_back(digit >= 'a' ? static_cast<char>(digit - 'a' + 'A') : digit);
    }
    return code;
}

HostAdminClient::HostAdminClient(HostAdminTransport transport) : transport_(std::move(transport)) {}

// nullopt: the service could not be reached (or is not ours). A reply over
// the pipe's cap comes back over 64 KiB, so every parser refuses it.
std::optional<std::string> HostAdminClient::send(const std::string& command) {
    if (!transport_.send) return std::nullopt;
    try {
        return transport_.send(command);
    } catch (const std::length_error&) {
        return std::string(maximum_host_admin_reply_bytes + 1U, '\0');
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

std::optional<std::string> HostAdminClient::log() {
    // Each reply holds up to 60 KiB; the parts end where the last one began.
    constexpr int maximum_parts = 40;
    if (transport_.status && transport_.status() != ServiceStatus::running) return std::nullopt;
    std::string text;
    std::uint64_t end{};
    for (int part = 0; part < maximum_parts; ++part) {
        const auto reply = send(end == 0 ? std::string("log") : "log " + std::to_string(end));
        constexpr std::string_view prefix = "log ";
        const auto line = reply ? reply->find('\n') : std::string::npos;
        std::uint64_t start{};
        if (!reply || reply->size() > maximum_host_admin_reply_bytes || !reply->starts_with(prefix) ||
            line == std::string::npos ||
            std::from_chars(reply->data() + prefix.size(), reply->data() + line, start).ptr != reply->data() + line) {
            if (part == 0) return std::nullopt;
            break;
        }
        // The log started over meanwhile: what was read so far is enough.
        if (end != 0 && start >= end) break;
        text.insert(0, *reply, line + 1U);
        if (start == 0) break;
        end = start;
    }
    return text;
}

bool save_host_log(HostAdminClient& client, const std::filesystem::path& folder) {
    const auto text = client.log();
    if (!text || text->empty()) return false;
    const auto staging = folder / L"host.log.new";
    {
        std::ofstream out(staging, std::ios::binary | std::ios::trunc);
        out.write(text->data(), static_cast<std::streamsize>(text->size()));
        out.close();
        if (!out) return false;
    }
    return MoveFileExW(staging.c_str(), (folder / L"host.log").c_str(), MOVEFILE_REPLACE_EXISTING) != 0;
}

std::optional<HostState> HostAdminClient::list() {
    HostState state;
    const auto status = transport_.status ? transport_.status() : ServiceStatus::running;
    if (status == ServiceStatus::missing) return state;
    state.service_installed = true;
    if (status == ServiceStatus::stopped) return state;
    // One command per connection; any that cannot reach the service means
    // it is not (or no longer) answering.
    // M2: a caller who is not the console's signed-in user is refused by
    // the service; said so, and nothing else of the answer is believed.
    const auto refused = [&](const std::optional<std::string>& reply) {
        if (reply && *reply == rwn::host::management_console_refusal) state.refused = true;
        return state.refused;
    };
    const auto hosting = send("hosting");
    if (!hosting || refused(hosting)) return state;
    const auto audio = send("audio");
    const auto devices = audio && !refused(audio) ? send("list") : std::nullopt;
    const auto code = devices && !refused(devices) ? send("code") : std::nullopt;
    if (state.refused || !audio || !devices || !code || refused(code)) return state;
    // Final fix wave M6: an older service answers exactly this for a command
    // it does not know (HostServiceCore::manage); only `audio` and `code` may
    // be missing, and then only that control is unsupported.
    constexpr std::string_view unknown_command = "error: unknown command";
    const auto hosting_flag = parse_host_flag(*hosting);
    state.audio_supported = *audio != unknown_command;
    const auto audio_flag = state.audio_supported ? parse_host_flag(*audio) : std::optional<bool>(false);
    auto parsed = parse_host_device_list(*devices);
    if (!hosting_flag || !audio_flag || !parsed) return std::nullopt;
    state.service_running = true;
    state.hosting = *hosting_flag;
    state.audio = *audio_flag;
    state.devices = std::move(*parsed);
    state.code_supported = *code != unknown_command;
    // A service that cannot give its code still lists its devices.
    if (const auto shown = parse_device_code(*code)) state.device_code = *shown;
    return state;
}

bool HostAdminClient::change(const std::string& command) {
    const auto reply = send(command);
    return reply && *reply == "ok";
}

bool HostAdminClient::set(const std::string& id, const std::string_view field, const bool on) {
    if (!valid_id(id) || (field != "always_accept" && field != "allow_input" && field != "allow_audio" &&
                          field != "allow_clipboard")) return false;
    return change("set " + id + " " + std::string(field) + (on ? " 1" : " 0"));
}

bool HostAdminClient::remove(const std::string& id) {
    if (!valid_id(id)) return false;
    return change("remove " + id);
}

bool HostAdminClient::rename(const std::string& id, const std::string_view name) {
    // The service's own rule (valid_device_name): no control characters, so
    // a name can never end the command line early.
    if (!valid_id(id) || !rwn::host::valid_device_name(name)) return false;
    return change("rename " + id + " " + std::string(name));
}

bool HostAdminClient::hosting(const bool on) { return change(on ? "hosting 1" : "hosting 0"); }

bool HostAdminClient::audio(const bool on) { return change(on ? "audio 1" : "audio 0"); }

}  // namespace rwn::app

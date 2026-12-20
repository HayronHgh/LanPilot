// The update reminder's policy and its one network request
// (see update_check.hpp). Nothing here touches a window.
#include "update_check.hpp"

#include "rwn/host/json_file.hpp"

#include <array>
#include <exception>
#include <system_error>
#include <utility>

#ifdef _WIN32
#include <windows.h>
#include <winhttp.h>
#ifndef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3  // older SDKs
#define WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3 0x00002000
#endif
#endif

namespace rwn::app {

namespace {

constexpr std::size_t maximum_component_digits = 9;
constexpr int maximum_skip_depth = 64;
constexpr std::size_t maximum_settings_bytes = 4096;
constexpr std::string_view settings_subject = "update settings file";
// Year 9999: far beyond any real clock, small enough for any time_point.
constexpr std::uint64_t maximum_epoch_seconds = 253402300799ULL;

// "0" or 1-9 digits without a leading zero.
[[nodiscard]] bool component(const std::string_view text, std::size_t& position, std::uint32_t& out) {
    const auto start = position;
    while (position < text.size() && text[position] >= '0' && text[position] <= '9') ++position;
    const auto digits = position - start;
    if (digits == 0 || digits > maximum_component_digits) return false;
    if (digits > 1 && text[start] == '0') return false;
    std::uint32_t value = 0;
    for (auto index = start; index < position; ++index) value = value * 10U + static_cast<std::uint32_t>(text[index] - '0');
    out = value;
    return true;
}

[[nodiscard]] std::optional<Version> three_numbers(const std::string_view text) {
    Version version;
    std::size_t position = 0;
    if (!component(text, position, version.major) || position >= text.size() || text[position++] != '.') return std::nullopt;
    if (!component(text, position, version.minor) || position >= text.size() || text[position++] != '.') return std::nullopt;
    if (!component(text, position, version.patch) || position != text.size()) return std::nullopt;
    return version;
}

// A tolerant scan of one JSON document (RFC 8259) that keeps only the
// top-level "tag_name", "draft" and "prerelease". Every other value is
// checked for well-formedness and skipped, to a fixed depth.
class ReleaseScan {
public:
    explicit ReleaseScan(const std::string_view text) noexcept : text_(text) {}

    [[nodiscard]] std::optional<Version> run() {
        if (!object()) return std::nullopt;
        whitespace();
        if (position_ != text_.size()) return std::nullopt;
        if (!tag_ || !draft_ || !prerelease_ || *draft_ || *prerelease_) return std::nullopt;
        return parse_release_tag(*tag_);
    }

private:
    void whitespace() noexcept {
        while (position_ < text_.size() &&
               (text_[position_] == ' ' || text_[position_] == '\t' || text_[position_] == '\n' || text_[position_] == '\r'))
            ++position_;
    }

    [[nodiscard]] bool consume(const char token) noexcept {
        whitespace();
        if (position_ == text_.size() || text_[position_] != token) return false;
        ++position_;
        return true;
    }

    [[nodiscard]] bool peek(const char token) noexcept {
        whitespace();
        return position_ < text_.size() && text_[position_] == token;
    }

    [[nodiscard]] bool hex4(std::uint32_t& value) noexcept {
        if (text_.size() - position_ < 4) return false;
        value = 0;
        for (int index = 0; index < 4; ++index) {
            const char character = text_[position_++];
            std::uint32_t nibble{};
            if (character >= '0' && character <= '9') nibble = static_cast<std::uint32_t>(character - '0');
            else if (character >= 'a' && character <= 'f') nibble = static_cast<std::uint32_t>(character - 'a' + 10);
            else if (character >= 'A' && character <= 'F') nibble = static_cast<std::uint32_t>(character - 'A' + 10);
            else return false;
            value = (value << 4U) | nibble;
        }
        return true;
    }

    // A string; its unescaped bytes go to `out` when given.
    [[nodiscard]] bool string(std::string* out) {
        if (!consume('"')) return false;
        while (position_ < text_.size()) {
            const auto byte = static_cast<unsigned char>(text_[position_++]);
            if (byte == '"') return true;
            if (byte < 0x20U) return false;
            if (byte != '\\') {
                if (out) out->push_back(static_cast<char>(byte));
                continue;
            }
            if (position_ == text_.size()) return false;
            const char escape = text_[position_++];
            char plain{};
            switch (escape) {
            case '"': plain = '"'; break;
            case '\\': plain = '\\'; break;
            case '/': plain = '/'; break;
            case 'b': plain = '\b'; break;
            case 'f': plain = '\f'; break;
            case 'n': plain = '\n'; break;
            case 'r': plain = '\r'; break;
            case 't': plain = '\t'; break;
            case 'u': {
                std::uint32_t first{};
                if (!hex4(first) || (first >= 0xdc00U && first <= 0xdfffU)) return false;
                std::uint32_t code_point = first;
                if (first >= 0xd800U && first <= 0xdbffU) {
                    std::uint32_t second{};
                    if (text_.size() - position_ < 2 || text_[position_] != '\\' || text_[position_ + 1] != 'u')
                        return false;
                    position_ += 2;
                    if (!hex4(second) || second < 0xdc00U || second > 0xdfffU) return false;
                    code_point = 0x10000U + ((first - 0xd800U) << 10U) + (second - 0xdc00U);
                }
                if (out) host::json_file::append_utf8(*out, code_point);
                continue;
            }
            default: return false;
            }
            if (out) out->push_back(plain);
        }
        return false;
    }

    [[nodiscard]] bool literal(const std::string_view word) noexcept {
        whitespace();
        if (text_.substr(position_).starts_with(word)) {
            position_ += word.size();
            return true;
        }
        return false;
    }

    [[nodiscard]] bool boolean(std::optional<bool>& out) {
        if (literal("true")) out = true;
        else if (literal("false")) out = false;
        else return false;
        return true;
    }

    [[nodiscard]] bool digits() noexcept {
        const auto start = position_;
        while (position_ < text_.size() && text_[position_] >= '0' && text_[position_] <= '9') ++position_;
        return position_ > start;
    }

    // -? (0 | [1-9][0-9]*) (. [0-9]+)? ([eE] [+-]? [0-9]+)?
    [[nodiscard]] bool number() noexcept {
        whitespace();
        if (position_ < text_.size() && text_[position_] == '-') ++position_;
        if (position_ == text_.size()) return false;
        if (text_[position_] == '0') {
            ++position_;
        } else if (!digits()) {
            return false;
        }
        if (position_ < text_.size() && text_[position_] == '.') {
            ++position_;
            if (!digits()) return false;
        }
        if (position_ < text_.size() && (text_[position_] == 'e' || text_[position_] == 'E')) {
            ++position_;
            if (position_ < text_.size() && (text_[position_] == '+' || text_[position_] == '-')) ++position_;
            if (!digits()) return false;
        }
        return true;
    }

    [[nodiscard]] bool skip_value(const int depth) {
        if (depth > maximum_skip_depth) return false;
        whitespace();
        if (position_ == text_.size()) return false;
        switch (text_[position_]) {
        case '"': return string(nullptr);
        case '{': {
            ++position_;
            if (consume('}')) return true;
            do {
                if (!string(nullptr) || !consume(':') || !skip_value(depth + 1)) return false;
            } while (consume(','));
            return consume('}');
        }
        case '[': {
            ++position_;
            if (consume(']')) return true;
            do {
                if (!skip_value(depth + 1)) return false;
            } while (consume(','));
            return consume(']');
        }
        case 't': return literal("true");
        case 'f': return literal("false");
        case 'n': return literal("null");
        default: return number();
        }
    }

    [[nodiscard]] bool object() {
        if (!consume('{')) return false;
        if (consume('}')) return true;
        do {
            std::string name;
            if (!string(&name) || !consume(':')) return false;
            if (name == "tag_name") {
                if (tag_ || !peek('"')) return false;
                std::string tag;
                if (!string(&tag)) return false;
                tag_ = std::move(tag);
            } else if (name == "draft") {
                if (draft_ || !boolean(draft_)) return false;
            } else if (name == "prerelease") {
                if (prerelease_ || !boolean(prerelease_)) return false;
            } else if (!skip_value(1)) {
                return false;
            }
        } while (consume(','));
        return consume('}');
    }

    std::string_view text_;
    std::size_t position_{};
    std::optional<std::string> tag_;
    std::optional<bool> draft_, prerelease_;
};

}  // namespace

std::wstring update_user_agent(const std::wstring_view version) { return L"LanPilot/" + std::wstring(version); }

std::optional<Version> parse_release_tag(const std::string_view tag) {
    if (tag.empty() || tag.front() != 'v') return std::nullopt;
    return three_numbers(tag.substr(1));
}

std::optional<Version> parse_version(const std::string_view text) { return three_numbers(text); }

std::optional<Version> parse_version(const std::wstring_view text) {
    std::string narrow;
    narrow.reserve(text.size());
    for (const wchar_t character : text) {
        if (character != L'.' && (character < L'0' || character > L'9')) return std::nullopt;
        narrow.push_back(static_cast<char>(character));
    }
    return three_numbers(narrow);
}

std::string version_string(const Version& version) {
    return std::to_string(version.major) + "." + std::to_string(version.minor) + "." + std::to_string(version.patch);
}

std::wstring version_text(const Version& version) {
    return std::to_wstring(version.major) + L"." + std::to_wstring(version.minor) + L"." + std::to_wstring(version.patch);
}

std::optional<Version> latest_release_version(const std::string_view response) {
    if (response.size() > update_response_limit) return std::nullopt;
    if (!host::json_file::valid_utf8(response)) return std::nullopt;
    try {
        return ReleaseScan(response).run();
    } catch (const std::exception&) {  // allocation only
        return std::nullopt;
    }
}

bool update_check_due(const std::optional<std::chrono::system_clock::time_point> last,
                      const std::chrono::system_clock::time_point now) {
    if (!last || *last > now) return true;
    return now - *last >= update_check_interval;
}

std::chrono::milliseconds update_check_wait(const std::optional<std::chrono::system_clock::time_point> last,
                                            const std::chrono::system_clock::time_point now) {
    if (update_check_due(last, now)) return std::chrono::milliseconds::zero();
    return std::chrono::ceil<std::chrono::milliseconds>(*last + update_check_interval - now);
}

std::wstring release_page_url(const Version& version) {
    return L"https://github.com/HayronHgh/LanPilot/releases/tag/v" + version_text(version);
}

bool update_worth_showing(const std::optional<Version>& latest, const Version& current, const UpdateSettings& settings) {
    if (!settings.enabled || !latest || !(*latest > current)) return false;
    return !settings.skipped || *settings.skipped != *latest;
}

UpdateSettings load_update_settings(const std::filesystem::path& file) {
    UpdateSettings settings;
    try {
        const auto bytes = host::json_file::read_bounded(file, maximum_settings_bytes, settings_subject);
        if (!bytes) return settings;  // no file: the defaults
        if (!host::json_file::valid_utf8(*bytes)) host::json_file::reject(settings_subject, "not UTF-8");
        host::json_file::Reader reader(*bytes, settings_subject);
        static constexpr std::array<host::json_file::Member, 5> members{{{"version", true},
                                                                         {"enabled", true},
                                                                         {"skipped", false},
                                                                         {"notified", false},
                                                                         {"last_check", false}}};
        UpdateSettings read;
        reader.object(members, [&](const std::string_view name) {
            if (name == "version") {
                if (reader.unsigned_integer(1) != 1) reader.fail("unknown version");
            } else if (name == "enabled") {
                read.enabled = reader.boolean();
            } else if (name == "last_check") {
                read.last_check = std::chrono::system_clock::time_point(
                    std::chrono::duration_cast<std::chrono::system_clock::duration>(
                        std::chrono::seconds(reader.unsigned_integer(maximum_epoch_seconds))));
            } else {
                const auto version = parse_version(std::string_view(reader.string(32)));
                if (!version) reader.fail("invalid version");
                (name == "skipped" ? read.skipped : read.notified) = version;
            }
        });
        reader.finish();
        return read;
    } catch (const std::exception&) {
        // Present but not ours: the user's choice is unknown, so no request.
        settings.enabled = false;
        return settings;
    }
}

bool save_update_settings(const std::filesystem::path& file, const UpdateSettings& settings) {
    std::string out = R"({"version":1,"enabled":)";
    out += settings.enabled ? "true" : "false";
    for (const auto& [name, version] : {std::pair{"skipped", &settings.skipped}, std::pair{"notified", &settings.notified}}) {
        if (!*version) continue;
        out += ",\"";
        out += name;
        out += "\":";
        host::json_file::append_string(out, version_string(**version));
    }
    if (settings.last_check) {
        const auto seconds =
            std::chrono::duration_cast<std::chrono::seconds>(settings.last_check->time_since_epoch()).count();
        if (seconds >= 0 && static_cast<std::uint64_t>(seconds) <= maximum_epoch_seconds) {
            out += ",\"last_check\":";
            out += std::to_string(seconds);
        }
    }
    out += "}";
    try {
        std::error_code ignored;
        if (file.has_parent_path()) std::filesystem::create_directories(file.parent_path(), ignored);
        host::json_file::replace(file, out, settings_subject);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

#ifdef _WIN32
namespace {

struct Internet {
    HINTERNET handle{};
    explicit Internet(const HINTERNET value) noexcept : handle(value) {}
    ~Internet() {
        if (handle) WinHttpCloseHandle(handle);
    }
    Internet(const Internet&) = delete;
    Internet& operator=(const Internet&) = delete;
};

void set_dword(const HINTERNET handle, const DWORD option, DWORD value) noexcept {
    WinHttpSetOption(handle, option, &value, sizeof(value));
}

std::optional<std::string> fetch_latest_release(const std::wstring& agent) {
    // The system's proxy settings (WPAD included); before Windows 8.1, the
    // WinHTTP default proxy.
    Internet session(WinHttpOpen(agent.c_str(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
                                 WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session.handle)
        session.handle = WinHttpOpen(agent.c_str(), WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME,
                                     WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session.handle) return std::nullopt;
    const int timeout = static_cast<int>(update_request_timeout.count());
    if (!WinHttpSetTimeouts(session.handle, timeout, timeout, timeout, timeout)) return std::nullopt;
    // TLS 1.2 or later, validated by the system (no certificate error is
    // ignored anywhere here).
    DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    if (!WinHttpSetOption(session.handle, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols))) {
        protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        if (!WinHttpSetOption(session.handle, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols)))
            return std::nullopt;
    }
    set_dword(session.handle, WINHTTP_OPTION_REDIRECT_POLICY, WINHTTP_OPTION_REDIRECT_POLICY_NEVER);
    const std::wstring host(update_endpoint_host);
    const std::wstring path(update_endpoint_path);
    Internet connection(WinHttpConnect(session.handle, host.c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0));
    if (!connection.handle) return std::nullopt;
    Internet request(WinHttpOpenRequest(connection.handle, L"GET", path.c_str(), nullptr, WINHTTP_NO_REFERER,
                                        WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE));
    if (!request.handle) return std::nullopt;
    // Nothing about the user: no cookies, no automatic (Windows) logon to a
    // server or proxy, no redirect to another URL.
    set_dword(request.handle, WINHTTP_OPTION_DISABLE_FEATURE,
              WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_AUTHENTICATION);
    set_dword(request.handle, WINHTTP_OPTION_AUTOLOGON_POLICY, WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH);
    const std::wstring headers(update_accept_header);
    if (!WinHttpSendRequest(request.handle, headers.c_str(), static_cast<DWORD>(headers.size()),
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(request.handle, nullptr))
        return std::nullopt;
    DWORD status = 0;
    DWORD size = sizeof(status);
    if (!WinHttpQueryHeaders(request.handle, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX) ||
        status != 200)
        return std::nullopt;
    std::string body;
    for (;;) {
        DWORD available = 0;
        if (!WinHttpQueryDataAvailable(request.handle, &available)) return std::nullopt;
        if (available == 0) break;
        if (available > update_response_limit - body.size()) return std::nullopt;  // the 1 MiB cap
        const auto at = body.size();
        body.resize(at + available);
        DWORD read = 0;
        if (!WinHttpReadData(request.handle, body.data() + at, available, &read)) return std::nullopt;
        body.resize(at + read);
    }
    return body;
}

}  // namespace

UpdateFetch github_release_fetch(std::wstring version) {
    return [agent = update_user_agent(version)]() -> std::optional<std::string> {
        try {
            return fetch_latest_release(agent);
        } catch (const std::exception&) {
            return std::nullopt;
        }
    };
}
#else
UpdateFetch github_release_fetch(std::wstring) {
    return [] { return std::optional<std::string>{}; };
}
#endif

}  // namespace rwn::app

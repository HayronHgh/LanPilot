#pragma once

// The update reminder (A: notify only). The per-user app asks GitHub for the
// latest public release of HayronHgh/LanPilot and, when it is newer than this
// build, shows a banner and one tray notice. Nothing is downloaded, installed
// or run from the network; the host service never checks.
//
// Everything here but the WinHTTP fetch is platform free and pure, so the
// policy (tag grammar, version order, when a check is due, what a response
// may look like) is unit tested without a network (tests/update_check_tests).
#include <chrono>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace rwn::app {

struct Version {
    std::uint32_t major{}, minor{}, patch{};

    friend auto operator<=>(const Version&, const Version&) = default;
    friend bool operator==(const Version&, const Version&) = default;
};

// The one request the app makes: GET https://<host><path>, with only these
// two headers besides the transport's own (Host). Never a cookie, credential,
// device or user detail.
inline constexpr std::wstring_view update_endpoint_host = L"api.github.com";
inline constexpr std::wstring_view update_endpoint_path = L"/repos/HayronHgh/LanPilot/releases/latest";
inline constexpr std::wstring_view update_endpoint = L"https://api.github.com/repos/HayronHgh/LanPilot/releases/latest";
inline constexpr std::wstring_view update_accept_header = L"Accept: application/vnd.github+json";
// "User-Agent: LanPilot/<version>"; WinHTTP sends the agent string as is.
[[nodiscard]] std::wstring update_user_agent(std::wstring_view version);

// Responses larger than this are refused, read or parsed.
inline constexpr std::size_t update_response_limit = 1024U * 1024U;
// Every WinHTTP timeout (resolve, connect, send, receive) is at most this.
inline constexpr std::chrono::milliseconds update_request_timeout{15000};
// The first check after start, then one every update_check_interval.
inline constexpr std::chrono::milliseconds update_first_delay{10000};
inline constexpr std::chrono::hours update_check_interval{24};

// Exactly "v" MAJOR "." MINOR "." PATCH, each 0 or 1-9 digits without a
// leading zero: v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8}).
[[nodiscard]] std::optional<Version> parse_release_tag(std::string_view tag);
// The same numbers without the "v" (PROJECT_VERSION, the settings file).
[[nodiscard]] std::optional<Version> parse_version(std::string_view text);
[[nodiscard]] std::optional<Version> parse_version(std::wstring_view text);
[[nodiscard]] std::string version_string(const Version& version);  // "0.3.1"
[[nodiscard]] std::wstring version_text(const Version& version);   // L"0.3.1"

// The release version a GitHub "latest release" response names: its
// top-level "tag_name" (by parse_release_tag), when its top-level "draft"
// and "prerelease" are both false. Anything else is nullopt: more than
// update_response_limit bytes, not UTF-8, not one JSON object, a member
// missing, repeated or of the wrong type, trailing data, nesting deeper
// than 64. Other members are skipped unread, so a "tag_name" inside
// "assets" or "author" is never taken for the release's own.
[[nodiscard]] std::optional<Version> latest_release_version(std::string_view response);

// A check is due when there was none, the last one is update_check_interval
// ago or more, or the clock went back past it.
[[nodiscard]] bool update_check_due(std::optional<std::chrono::system_clock::time_point> last,
                                    std::chrono::system_clock::time_point now);
// How long until the next check is due (zero when due now).
[[nodiscard]] std::chrono::milliseconds update_check_wait(std::optional<std::chrono::system_clock::time_point> last,
                                                          std::chrono::system_clock::time_point now);

// https://github.com/HayronHgh/LanPilot/releases/tag/v<X.Y.Z>, built from the
// parsed numbers only (never a URL from the response).
[[nodiscard]] std::wstring release_page_url(const Version& version);

// The three settings (and which version the tray already announced), kept
// in <data root>\update-check.json.
struct UpdateSettings {
    bool enabled = true;
    std::optional<Version> skipped;
    std::optional<std::chrono::system_clock::time_point> last_check;
    std::optional<Version> notified;  // the version the one tray notice was for

    friend bool operator==(const UpdateSettings&, const UpdateSettings&) = default;
};
inline constexpr wchar_t update_settings_file[] = L"update-check.json";
// A missing file gives the defaults. A file that is there but cannot be read
// or is not exactly what save_update_settings writes gives enabled = false
// (the user may have turned checks off; no request is made until the
// switch is turned on again, which rewrites the file).
[[nodiscard]] UpdateSettings load_update_settings(const std::filesystem::path& file);
// Atomic (temporary file, flush, replace). False when it could not be saved.
bool save_update_settings(const std::filesystem::path& file, const UpdateSettings& settings);

// Whether the banner shows `latest`: newer than this build and not skipped.
[[nodiscard]] bool update_worth_showing(const std::optional<Version>& latest, const Version& current,
                                        const UpdateSettings& settings);

// One check: the response body of a 200, or nullopt. Runs on a worker thread.
using UpdateFetch = std::function<std::optional<std::string>()>;
// The production fetch: WinHTTP (system TLS validation and proxy), the
// endpoint above, no redirects, cookies or automatic logon, every timeout
// update_request_timeout, at most update_response_limit bytes.
[[nodiscard]] UpdateFetch github_release_fetch(std::wstring version);

}  // namespace rwn::app

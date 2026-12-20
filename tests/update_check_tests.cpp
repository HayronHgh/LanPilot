// The update reminder's policy (viewer/update_check.hpp), without a network:
// the release tag grammar, which GitHub responses count, when a check is due,
// the release page it opens and the settings file.
#include "../viewer/update_check.hpp"

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {

using rwn::app::Version;
using namespace std::chrono_literals;
using Clock = std::chrono::system_clock;

int failures = 0;

void check(const bool condition, const std::string_view what) {
    if (!condition) {
        ++failures;
        std::cerr << "[FAIL] " << what << '\n';
    }
}

// A trimmed copy of what api.github.com returns for releases/latest: nested
// objects and arrays (author, assets, each asset's uploader), numbers, null,
// escapes, and a "tag_name" only at the top level.
std::string release_body(const std::string_view tag = "v0.3.1", const std::string_view draft = "false",
                         const std::string_view prerelease = "false") {
    std::string body = R"({
  "url": "https://api.github.com/repos/HayronHgh/LanPilot/releases/1",
  "html_url": "https://evil.example/should-never-be-opened",
  "id": 123456789,
  "author": {"login": "HayronHgh", "id": 92578582, "site_admin": false, "type": "User"},
  "node_id": "RE_kwDO\u0041BC",
  "tag_name": ")";
    body += tag;
    body += R"(",
  "target_commitish": "main",
  "name": "LanPilot \"0.3.1\" \\ release",
  "draft": )";
    body += draft;
    body += R"(,
  "immutable": false,
  "prerelease": )";
    body += prerelease;
    body += R"(,
  "created_at": "2026-12-20T00:00:00Z",
  "published_at": null,
  "assets": [
    {"name": "LanPilot-Setup-0.3.1.exe", "size": 12345678, "download_count": 0, "tag_name": "v9.9.9",
     "uploader": {"login": "github-actions[bot]", "id": 41898282}, "label": null, "ratio": -1.5e+3},
    {"name": "SHA256SUMS.txt", "size": 98, "state": "uploaded", "nested": [[[], {}], [1, 2.5, true, false, null]]}
  ],
  "body": "* fixes\n* \u4e2d\u6587 \ud83d\ude00"
})";
    return body;
}

void tag_grammar() {
    const auto tag = rwn::app::parse_release_tag;
    check(tag("v0.3.1") == Version{0, 3, 1}, "v0.3.1 parses");
    check(tag("v0.0.0") == Version{0, 0, 0}, "v0.0.0 parses");
    check(tag("v10.20.30") == Version{10, 20, 30}, "v10.20.30 parses");
    check(tag("v999999999.999999999.999999999") == Version{999999999, 999999999, 999999999},
          "nine-digit numbers parse");
    for (const std::string_view bad : std::vector<std::string_view>
         {"v0.3.0-beta", "v00.3.1", "V0.3.1", "0.3.1", "v0.03.1", "v0.3.01", "v1234567890.0.0", "v0.1234567890.0",
          "v0.0.1234567890", "v4294967296.0.0", "v99999999999999999999.0.0", "v0.3", "v0.3.1.4", "", "v", "v..",
          "v0..1", "v.0.1", "v0.3.", "v0.3.1 ", " v0.3.1", "v0.3.1\n", "v+1.2.3", "v-1.2.3", "v1.-2.3",
          "v0.3.1+build", "vv0.3.1", "v0x1.2.3", "v1e3.0.0", "\xef\xbd\x96" "0.3.1", "v\xef\xbc\x91.2.3",
          std::string_view("v0.3.1\0", 7)})
        check(!tag(bad), std::string("tag is ignored: ") + std::string(bad));
    check(rwn::app::parse_version(std::string_view("0.3.0")) == Version{0, 3, 0}, "a project version parses");
    check(rwn::app::parse_version(std::wstring_view(L"1.2.3")) == Version{1, 2, 3}, "a wide version parses");
    check(!rwn::app::parse_version(std::string_view("v0.3.0")) && !rwn::app::parse_version(std::wstring_view(L"0.3")),
          "a version is three bare numbers");
    check(rwn::app::version_string({0, 3, 1}) == "0.3.1" && rwn::app::version_text({12, 0, 7}) == L"12.0.7",
          "versions print as X.Y.Z");
    check(Version{0, 3, 1} > Version{0, 3, 0} && Version{0, 10, 0} > Version{0, 9, 99} && Version{1, 0, 0} > Version{0, 99, 99},
          "versions order numerically, major first");
}

void responses() {
    const auto latest = rwn::app::latest_release_version;
    check(latest(R"({"tag_name":"v0.3.1","draft":false,"prerelease":false})") == Version{0, 3, 1},
          "a minimal release names its version");
    check(latest(release_body()) == Version{0, 3, 1}, "a full GitHub release names its top-level tag, not an asset's");
    check(latest(" \r\n\t" + release_body() + " \r\n\t") == Version{0, 3, 1}, "JSON whitespace around the object");
    check(!latest(release_body("v0.3.1", "true")), "a draft is ignored");
    check(!latest(release_body("v0.3.1", "false", "true")), "a prerelease is ignored");
    check(!latest(release_body("v0.3.1", "true", "true")), "a draft prerelease is ignored");
    for (const std::string_view tag : {"v0.3.0-beta", "v00.3.1", "V0.3.1", "0.3.1", "v1234567890.0.0", ""})
        check(!latest(release_body(tag)), std::string("a release with tag ") + std::string(tag) + " is ignored");
    check(latest(R"({"tag_name":"\u0076\u0030.3.1","draft":false,"prerelease":false})") == Version{0, 3, 1},
          "an escaped tag is read as its characters");
    check(latest(R"({"tag\u005fname":"v0.3.1","draft":false,"prerelease":false})") == Version{0, 3, 1},
          "an escaped member name is the same member");

    // Review focus 1: the unexpected shapes.
    check(!latest("<!DOCTYPE html><html><body><h1>Unicorn! 503</h1></body></html>"), "an HTML error page");
    check(!latest(R"({"message":"API rate limit exceeded for 203.0.113.9.","documentation_url":"https://docs.github.com/rest/overview/resources-in-the-rest-api#rate-limiting"})"),
          "the 403 rate-limit JSON");
    check(!latest(R"({"message":"Not Found","documentation_url":"https://docs.github.com/rest","status":"404"})"),
          "the 404 JSON");
    const auto full = release_body();
    int truncations = 0;
    for (std::size_t cut = 0; cut < full.size(); ++cut) {
        const auto trimmed = full.find_last_not_of(" \r\n\t");
        if (cut > trimmed) break;
        if (latest(std::string_view(full).substr(0, cut))) ++truncations;
    }
    check(truncations == 0, "no truncation of a release body is accepted");
    check(!latest(R"({"draft":false,"prerelease":false,"assets":[{"tag_name":"v9.9.9"}]})"),
          "a tag_name only inside assets is not the release's");
    check(!latest(R"({"draft":false,"prerelease":false,"author":{"tag_name":"v9.9.9"}})"),
          "a tag_name only inside author is not the release's");
    check(!latest(R"({"tag_name":"v0.3.1","tag_name":"v0.3.2","draft":false,"prerelease":false})"), "a repeated tag_name");
    check(!latest(R"({"tag_name":"v0.3.1","draft":false,"draft":false,"prerelease":false})"), "a repeated draft");
    check(!latest(R"({"tag_name":"v0.3.1","prerelease":false})"), "draft missing");
    check(!latest(R"({"tag_name":"v0.3.1","draft":false})"), "prerelease missing");
    check(!latest(R"({"draft":false,"prerelease":false})"), "tag_name missing");
    check(!latest(R"({"tag_name":["v0.3.1"],"draft":false,"prerelease":false})"), "tag_name not a string");
    check(!latest(R"({"tag_name":"v0.3.1","draft":"false","prerelease":false})"), "draft not a boolean");
    check(!latest(R"({"tag_name":"v0.3.1","draft":0,"prerelease":false})"), "draft a number");
    check(!latest(R"({"tag_name":"v0.3.1","draft":null,"prerelease":false})"), "draft null");
    check(!latest(R"([{"tag_name":"v0.3.1","draft":false,"prerelease":false}])"), "an array of releases");
    check(!latest(R"({"tag_name":"v0.3.1","draft":false,"prerelease":false}{})"), "trailing data");
    check(!latest(R"({"tag_name":"v0.3.1","draft":false,"prerelease":false},)"), "a trailing comma after the root");
    check(!latest(R"({"tag_name":"v0.3.1","draft":false,"prerelease":false,})"), "a trailing comma in the object");
    check(!latest(R"({"tag_name":"v0.3.1" "draft":false,"prerelease":false})"), "a missing comma");
    check(!latest(R"({"tag_name":"v0.3.1","draft":falsey,"prerelease":false})"), "a bad literal");
    check(!latest(R"({"tag_name":"v0.3.1","draft":false,"prerelease":false,"id":01})"), "a number with a leading zero");
    check(!latest(R"({"tag_name":"v0.3.1","draft":false,"prerelease":false,"id":1.})"), "a number without fraction digits");
    check(!latest(R"({"tag_name":"v0.3.1","draft":false,"prerelease":false,"x":"\q"})"), "an invalid escape");
    check(!latest(R"({"tag_name":"v0.3.1","draft":false,"prerelease":false,"x":"\ud800"})"), "an unpaired surrogate");
    check(!latest("{\"tag_name\":\"v0.3.1\",\"draft\":false,\"prerelease\":false,\"x\":\"a\tb\"}"),
          "a raw control character in a string");
    check(!latest("{\"tag_name\":\"v0.3.1\",\"draft\":false,\"prerelease\":false,\"x\":\"\xc3\x28\"}"), "invalid UTF-8");
    check(!latest("\xef\xbb\xbf{\"tag_name\":\"v0.3.1\",\"draft\":false,\"prerelease\":false}"), "a byte order mark");
    check(!latest(""), "an empty body");
    check(!latest("null") && !latest("true") && !latest("\"v0.3.1\"") && !latest("{}"), "other JSON roots");
    // Deep nesting: refused, not a stack overflow.
    std::string deep = R"({"tag_name":"v0.3.1","draft":false,"prerelease":false,"x":)";
    deep += std::string(200000, '[') + std::string(200000, ']') + "}";
    check(!latest(deep), "nesting deeper than the limit is refused");
    std::string fine = R"({"tag_name":"v0.3.1","draft":false,"prerelease":false,"x":)";
    fine += std::string(60, '[') + std::string(60, ']') + "}";
    check(latest(fine) == Version{0, 3, 1}, "ordinary nesting is skipped");
    // The 1 MiB cap.
    const std::string head = R"({"tag_name":"v0.3.1","draft":false,"prerelease":false,"body":")";
    const std::string tail = "\"}";
    const std::size_t room = rwn::app::update_response_limit - head.size() - tail.size();
    check(latest(head + std::string(room, 'a') + tail) == Version{0, 3, 1}, "exactly 1 MiB is read");
    check(!latest(head + std::string(room + 1, 'a') + tail), "1 MiB and one byte is refused");
}

void timing_and_links() {
    using rwn::app::update_check_due;
    using rwn::app::update_check_wait;
    const auto now = Clock::now();
    check(update_check_due(std::nullopt, now), "never checked: due");
    check(!update_check_due(now - 23h - 59min, now), "checked 23:59 ago: not due");
    check(update_check_due(now - 24h, now), "checked 24 h ago: due");
    check(update_check_due(now - 72h, now), "checked days ago: due");
    check(update_check_due(now + 1h, now), "the clock went back past the last check: due");
    check(update_check_wait(std::nullopt, now) == 0ms, "never checked: no wait");
    check(update_check_wait(now - 20h, now) == std::chrono::milliseconds(4h), "the wait is what is left of 24 h");
    check(update_check_wait(now - 25h, now) == 0ms, "overdue: no wait");
    check(rwn::app::update_first_delay == 10s && rwn::app::update_check_interval == 24h, "10 s, then every 24 h");
    check(rwn::app::update_request_timeout <= 15s, "request timeouts are at most 15 s");
    check(rwn::app::update_response_limit == 1048576U, "the response cap is 1 MiB");
    check(rwn::app::release_page_url({0, 3, 1}) == L"https://github.com/HayronHgh/LanPilot/releases/tag/v0.3.1",
          "the release page comes from the validated numbers");
    check(rwn::app::release_page_url({999999999, 0, 10}) ==
              L"https://github.com/HayronHgh/LanPilot/releases/tag/v999999999.0.10",
          "large numbers print whole");
    check(std::wstring(L"https://") + std::wstring(rwn::app::update_endpoint_host) +
                  std::wstring(rwn::app::update_endpoint_path) ==
              rwn::app::update_endpoint &&
              rwn::app::update_endpoint == L"https://api.github.com/repos/HayronHgh/LanPilot/releases/latest",
          "the endpoint is exactly the latest-release API");
    check(rwn::app::update_accept_header == L"Accept: application/vnd.github+json", "the Accept header");
    check(rwn::app::update_user_agent(L"0.3.0") == L"LanPilot/0.3.0", "the User-Agent names only the version");
}

void showing() {
    using rwn::app::UpdateSettings;
    using rwn::app::update_worth_showing;
    const Version current{0, 3, 0};
    check(update_worth_showing(Version{0, 3, 1}, current, {}), "a newer version shows");
    check(!update_worth_showing(Version{0, 3, 0}, current, {}), "the same version does not");
    check(!update_worth_showing(Version{0, 2, 9}, current, {}), "an older version does not");
    check(!update_worth_showing(std::nullopt, current, {}), "no version does not");
    UpdateSettings skipped;
    skipped.skipped = Version{0, 3, 1};
    check(!update_worth_showing(Version{0, 3, 1}, current, skipped), "a skipped version stays hidden");
    check(update_worth_showing(Version{0, 3, 2}, current, skipped), "a version newer than the skipped one shows again");
    UpdateSettings off;
    off.enabled = false;
    check(!update_worth_showing(Version{0, 3, 1}, current, off), "nothing shows with checks off");
}

void settings_file() {
    namespace fs = std::filesystem;
    std::error_code ignored;
    const auto root = fs::temp_directory_path(ignored) /
                      ("lanpilot-update-check-test-" + std::to_string(Clock::now().time_since_epoch().count()));
    fs::create_directories(root, ignored);
    const auto file = root / rwn::app::update_settings_file;
    check(rwn::app::load_update_settings(file) == rwn::app::UpdateSettings{}, "no file: the defaults (checks on)");
    check(rwn::app::UpdateSettings{}.enabled, "checks are on by default");
    rwn::app::UpdateSettings saved;
    saved.enabled = false;
    saved.skipped = Version{0, 3, 1};
    saved.notified = Version{0, 3, 2};
    saved.last_check = Clock::time_point(std::chrono::seconds(1766140800));
    check(rwn::app::save_update_settings(file, saved), "settings save");
    check(rwn::app::load_update_settings(file) == saved, "settings load as saved (last check included)");
    rwn::app::UpdateSettings plain;
    plain.last_check = Clock::time_point(std::chrono::seconds(1766140800) + std::chrono::milliseconds(999));
    check(rwn::app::save_update_settings(file, plain), "settings save again");
    const auto reread = rwn::app::load_update_settings(file);
    check(reread.enabled && !reread.skipped && !reread.notified &&
              reread.last_check == Clock::time_point(std::chrono::seconds(1766140800)),
          "the last check is kept to the second; absent versions stay absent");
    int leftovers = 0;
    for (const auto& entry : fs::directory_iterator(root, ignored))
        if (entry.path().filename() != rwn::app::update_settings_file) ++leftovers;
    check(leftovers == 0, "the atomic save leaves no temporary file");
    const auto write = [&](const std::string& bytes) {
        std::ofstream out(file, std::ios::binary | std::ios::trunc);
        out << bytes;
    };
    for (const std::string& bad :
         {std::string("not json"), std::string(R"({"version":1,"enabled":true,"extra":1})"),
          std::string(R"({"version":2,"enabled":true})"), std::string(R"({"version":1,"enabled":true,"skipped":"v0.3.1"})"),
          std::string(R"({"version":1})"), std::string(""), std::string(5000, ' ')}) {
        write(bad);
        const auto loaded = rwn::app::load_update_settings(file);
        check(!loaded.enabled, "an unreadable settings file never turns checks on");
    }
    fs::remove_all(root, ignored);
}

}  // namespace

int main() {
    tag_grammar();
    responses();
    timing_and_links();
    showing();
    settings_file();
    std::printf("update_check=%s failures=%d\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}

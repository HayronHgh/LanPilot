#include "installed_runtime.hpp"

#include "rwn/platform/windows/detached_thread.hpp"

#include <bcrypt.h>
#include <shellapi.h>
#include <shlobj.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <utility>
#include <vector>

namespace rwn::app {
namespace {

namespace fs = std::filesystem;

[[nodiscard]] bool same_text(const std::wstring_view a, const std::wstring_view b) {
    return a.size() == b.size() &&
           CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(), static_cast<int>(b.size()), TRUE) ==
               CSTR_EQUAL;
}

// ---- a bounded JSON reader (the journal is ConvertTo-Json output) ---------------

struct Json {
    enum class Type { null, boolean, number, string, object, array } type{Type::null};
    std::string text;  // string value (UTF-8) or number literal
    std::vector<std::pair<std::string, Json>> members;
    std::vector<Json> items;

    [[nodiscard]] const Json* member(const std::string_view name) const {
        for (const auto& [key, value] : members)
            if (key == name) return &value;
        return nullptr;
    }
};

class Reader {
public:
    explicit Reader(const std::string_view input) : input_(input) {}

    std::optional<Json> document() {
        if (input_.size() >= 3 && input_.substr(0, 3) == "\xEF\xBB\xBF") at_ = 3;  // UTF-8 BOM
        auto value = parse(0);
        skip();
        if (!value || at_ != input_.size()) return std::nullopt;
        return value;
    }

private:
    void skip() {
        while (at_ < input_.size() &&
               (input_[at_] == ' ' || input_[at_] == '\t' || input_[at_] == '\r' || input_[at_] == '\n'))
            ++at_;
    }
    bool literal(const std::string_view word) {
        if (input_.substr(at_, word.size()) != word) return false;
        at_ += word.size();
        return true;
    }
    static void append_utf8(std::string& out, const std::uint32_t code) {
        if (code < 0x80) {
            out += static_cast<char>(code);
        } else if (code < 0x800) {
            out += static_cast<char>(0xC0 | (code >> 6));
            out += static_cast<char>(0x80 | (code & 0x3F));
        } else if (code < 0x10000) {
            out += static_cast<char>(0xE0 | (code >> 12));
            out += static_cast<char>(0x80 | ((code >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (code & 0x3F));
        } else {
            out += static_cast<char>(0xF0 | (code >> 18));
            out += static_cast<char>(0x80 | ((code >> 12) & 0x3F));
            out += static_cast<char>(0x80 | ((code >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (code & 0x3F));
        }
    }
    std::optional<std::uint32_t> hex4() {
        if (at_ + 4 > input_.size()) return std::nullopt;
        std::uint32_t value = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = input_[at_++];
            value <<= 4;
            if (c >= '0' && c <= '9') value |= static_cast<std::uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') value |= static_cast<std::uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') value |= static_cast<std::uint32_t>(c - 'A' + 10);
            else return std::nullopt;
        }
        return value;
    }
    std::optional<std::string> string() {
        if (at_ >= input_.size() || input_[at_] != '"') return std::nullopt;
        ++at_;
        std::string out;
        while (at_ < input_.size()) {
            const char c = input_[at_++];
            if (c == '"') return out;
            if (static_cast<unsigned char>(c) < 0x20) return std::nullopt;
            if (c != '\\') {
                out += c;
                continue;
            }
            if (at_ >= input_.size()) return std::nullopt;
            switch (input_[at_++]) {
            case '"': out += '"'; break;
            case '\\': out += '\\'; break;
            case '/': out += '/'; break;
            case 'b': out += '\b'; break;
            case 'f': out += '\f'; break;
            case 'n': out += '\n'; break;
            case 'r': out += '\r'; break;
            case 't': out += '\t'; break;
            case 'u': {
                auto code = hex4();
                if (!code) return std::nullopt;
                if (*code >= 0xD800 && *code <= 0xDBFF) {
                    if (!literal("\\u")) return std::nullopt;
                    const auto low = hex4();
                    if (!low || *low < 0xDC00 || *low > 0xDFFF) return std::nullopt;
                    code = 0x10000 + ((*code - 0xD800) << 10) + (*low - 0xDC00);
                } else if (*code >= 0xDC00 && *code <= 0xDFFF) {
                    return std::nullopt;
                }
                append_utf8(out, *code);
                break;
            }
            default: return std::nullopt;
            }
        }
        return std::nullopt;
    }
    std::optional<Json> parse(const int depth) {
        if (depth > 8) return std::nullopt;
        skip();
        if (at_ >= input_.size()) return std::nullopt;
        Json value;
        const char c = input_[at_];
        if (c == '{') {
            ++at_;
            value.type = Json::Type::object;
            skip();
            if (at_ < input_.size() && input_[at_] == '}') {
                ++at_;
                return value;
            }
            for (;;) {
                skip();
                auto key = string();
                if (!key || value.member(*key)) return std::nullopt;  // duplicates refused
                skip();
                if (at_ >= input_.size() || input_[at_++] != ':') return std::nullopt;
                auto member = parse(depth + 1);
                if (!member || value.members.size() >= 64) return std::nullopt;
                value.members.emplace_back(std::move(*key), std::move(*member));
                skip();
                if (at_ >= input_.size()) return std::nullopt;
                if (input_[at_] == ',') {
                    ++at_;
                    continue;
                }
                if (input_[at_++] != '}') return std::nullopt;
                return value;
            }
        }
        if (c == '[') {
            ++at_;
            value.type = Json::Type::array;
            skip();
            if (at_ < input_.size() && input_[at_] == ']') {
                ++at_;
                return value;
            }
            for (;;) {
                auto item = parse(depth + 1);
                if (!item || value.items.size() >= 64) return std::nullopt;
                value.items.push_back(std::move(*item));
                skip();
                if (at_ >= input_.size()) return std::nullopt;
                if (input_[at_] == ',') {
                    ++at_;
                    continue;
                }
                if (input_[at_++] != ']') return std::nullopt;
                return value;
            }
        }
        if (c == '"') {
            auto text = string();
            if (!text) return std::nullopt;
            value.type = Json::Type::string;
            value.text = std::move(*text);
            return value;
        }
        if (literal("null")) return value;
        if (literal("true") || literal("false")) {
            value.type = Json::Type::boolean;
            return value;
        }
        const auto start = at_;
        if (at_ < input_.size() && input_[at_] == '-') ++at_;
        while (at_ < input_.size() && input_[at_] >= '0' && input_[at_] <= '9') ++at_;
        if (at_ == start || at_ - start > 20) return std::nullopt;
        value.type = Json::Type::number;
        value.text = std::string(input_.substr(start, at_ - start));
        return value;
    }

    std::string_view input_;
    std::size_t at_{};
};

[[nodiscard]] std::optional<std::wstring> wide(const std::string& utf8) {
    if (utf8.empty()) return std::wstring{};
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()),
                                         nullptr, 0);
    if (size <= 0) return std::nullopt;
    std::wstring out(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), out.data(), size);
    return out;
}

// ProductInstall's Get-LanPilotProgramFiles, and the inventory of a runtime
// installed before rwn-desktop-agent.exe joined it.
constexpr std::array<std::wstring_view, 14> program_files{
    L"rwn-viewer.exe", L"rwn-maintenance-launcher.exe", L"Start-DesktopPreview.ps1", L"Start-LanPilot.ps1",
    L"Start-LanPilotTls.ps1", L"TlsConnectionSettings.psm1", L"TrustMaintenance.psm1", L"ProductInstall.psm1",
    L"Maintain-LanPilotTrust.ps1", L"Invoke-LanPilotTrustMaintenance.ps1", L"Register-LanPilotMaintenance.ps1",
    L"Update-LanPilotTrustBundle.ps1", L"Uninstall-DesktopPreview.ps1", L"rwn-desktop-agent.exe"};

[[nodiscard]] bool valid_hash(const std::string& value) {
    return value.size() == 64 &&
           std::ranges::all_of(value, [](const char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

// Exactly the current names or the legacy ones (all but the agent), each a hash.
[[nodiscard]] bool valid_inventory(const Json& map) {
    if (map.type != Json::Type::object) return false;
    const bool legacy = map.members.size() == program_files.size() - 1;
    if (!legacy && map.members.size() != program_files.size()) return false;
    for (std::size_t i = 0; i < program_files.size(); ++i) {
        const auto name = program_files[i];
        if (legacy && name == host_agent_file) continue;
        const std::string key(name.begin(), name.end());  // ASCII names
        const auto* value = map.member(key);
        if (!value || value->type != Json::Type::string || !valid_hash(value->text)) return false;
    }
    return true;
}

[[nodiscard]] bool process_runs(const DWORD process_id, const std::wstring_view image) {
    if (image.empty()) return false;
    const auto process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process_id);
    if (!process) return false;
    std::wstring other(32768, L'\0');
    auto size = static_cast<DWORD>(other.size());
    const bool ok = QueryFullProcessImageNameW(process, 0, other.data(), &size) != FALSE;
    CloseHandle(process);
    if (!ok) return false;
    other.resize(size);
    return same_text(other, image);
}

}  // namespace

fs::path default_data_root() {
    PWSTR known{};
    if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DEFAULT, nullptr, &known)) || !known) return {};
    fs::path root(known);
    CoTaskMemFree(known);
    return root / L"LanPilot";
}

bool unlinked_path(const fs::path& path) {
    const auto& text = path.native();
    if (!path.is_absolute() || text.starts_with(LR"(\\)") || text.size() < 3) return false;
    for (auto current = path; !current.empty(); current = current.parent_path()) {
        const auto attributes = GetFileAttributesW(current.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
        if (current.parent_path() == current) break;
    }
    return true;
}

std::optional<fs::path> install_root_of(const fs::path& executable) {
    const auto runtime = executable.parent_path();
    const auto install = runtime.parent_path();
    if (!same_text(runtime.filename().native(), L"runtime") || !same_text(install.filename().native(), L"LanPilot"))
        return std::nullopt;
    const auto launcher = install / L"LanPilot.exe";
    const auto attributes = GetFileAttributesW(launcher.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) return std::nullopt;
    if (!unlinked_path(launcher) || !unlinked_path(executable)) return std::nullopt;
    return install;
}

std::optional<std::string> runtime_inventory_hash(const std::string_view journal, const fs::path& install_root,
                                                  const std::wstring_view file) {
    if (journal.empty() || journal.size() > 8192) return std::nullopt;
    const auto document = Reader(journal).document();
    if (!document || document->type != Json::Type::object) return std::nullopt;
    constexpr std::array<std::string_view, 7> fields{"schema", "phase", "installRoot", "stage",
                                                     "previous", "beforeHashes", "afterHashes"};
    if (document->members.size() != fields.size()) return std::nullopt;
    for (const auto field : fields)
        if (!document->member(field)) return std::nullopt;
    const auto& schema = *document->member("schema");
    const auto& phase = *document->member("phase");
    const auto& root = *document->member("installRoot");
    if (schema.type != Json::Type::number || schema.text != "2" || phase.type != Json::Type::string ||
        root.type != Json::Type::string)
        return std::nullopt;
    const auto recorded = wide(root.text);
    if (!recorded || !same_text(fs::path(*recorded).lexically_normal().native(),
                                fs::path(install_root).lexically_normal().native()))
        return std::nullopt;
    const Json* inventory = nullptr;
    if (phase.text == "committed") {
        inventory = document->member("afterHashes");
    } else if (phase.text == "rolled_back") {
        inventory = document->member("beforeHashes");
        if (inventory->type == Json::Type::null) return std::nullopt;  // a first install that never committed
    } else {
        return std::nullopt;  // prepared / activated: not a finished runtime
    }
    for (const auto* map : {document->member("afterHashes"), document->member("beforeHashes")})
        if (map->type != Json::Type::null && !valid_inventory(*map)) return std::nullopt;
    if (!valid_inventory(*inventory)) return std::nullopt;
    for (const auto name : program_files)
        if (same_text(name, file)) {
            const auto* value = inventory->member(std::string(name.begin(), name.end()));
            if (!value) return std::nullopt;
            return value->text;
        }
    return std::nullopt;
}

namespace {

// <data_root>\maintenance\program-transaction.json, at most 8 KiB, with no
// link on the way; nullopt when it cannot be read.
std::optional<std::string> read_runtime_journal(const fs::path& data_root) {
    const auto path = data_root / L"maintenance" / L"program-transaction.json";
    if (!unlinked_path(path)) return std::nullopt;
    const HANDLE handle = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return std::nullopt;
    LARGE_INTEGER size{};
    std::string bytes;
    if (GetFileSizeEx(handle, &size) && size.QuadPart > 0 && size.QuadPart <= 8192) {
        bytes.resize(static_cast<std::size_t>(size.QuadPart));
        DWORD read{};
        if (!ReadFile(handle, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr) || read != bytes.size())
            bytes.clear();
    }
    CloseHandle(handle);
    if (bytes.empty()) return std::nullopt;
    return bytes;
}

// Task 6 fix I2(c): the runtime folder holds only files its inventory
// lists: no folder, link or other file (a DLL the agent would load from
// beside itself) that ProductInstall did not put there.
bool runtime_holds_only_inventory(const fs::path& runtime, const std::string_view journal,
                                  const fs::path& install_root) {
    WIN32_FIND_DATAW found{};
    const HANDLE search = FindFirstFileExW((runtime / L"*").c_str(), FindExInfoBasic, &found, FindExSearchNameMatch,
                                          nullptr, 0);
    if (search == INVALID_HANDLE_VALUE) return false;
    bool only = true;
    std::size_t seen = 0;
    do {
        const std::wstring_view name(found.cFileName);
        if (name == L"." || name == L"..") continue;
        if (++seen > program_files.size() ||
            (found.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
            !runtime_inventory_hash(journal, install_root, name))
            only = false;
    } while (only && FindNextFileW(search, &found));
    const bool complete = !only || GetLastError() == ERROR_NO_MORE_FILES;
    FindClose(search);
    return only && complete;
}

}  // namespace

std::optional<std::string> installed_runtime_hash(const fs::path& data_root, const fs::path& install_root,
                                                  const std::wstring_view file) {
    const auto bytes = read_runtime_journal(data_root);
    if (!bytes) return std::nullopt;
    return runtime_inventory_hash(*bytes, install_root, file);
}

std::optional<std::string> sha256_of(const HANDLE file) {
    if (!file || file == INVALID_HANDLE_VALUE) return std::nullopt;
    LARGE_INTEGER start{};
    if (!SetFilePointerEx(file, start, nullptr, FILE_BEGIN)) return std::nullopt;
    BCRYPT_ALG_HANDLE algorithm{};
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0)))
        return std::nullopt;
    BCRYPT_HASH_HANDLE hash{};
    std::optional<std::string> out;
    if (BCRYPT_SUCCESS(BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0))) {
        std::vector<unsigned char> buffer(1U << 16);
        bool ok = true;
        std::uint64_t total = 0;
        for (;;) {
            DWORD read{};
            if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) {
                ok = false;
                break;
            }
            if (read == 0) break;
            total += read;
            if (total > (1ULL << 28) || !BCRYPT_SUCCESS(BCryptHashData(hash, buffer.data(), read, 0))) {
                ok = false;
                break;
            }
        }
        std::array<unsigned char, 32> digest{};
        if (ok && BCRYPT_SUCCESS(BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0))) {
            std::string text;
            for (const auto byte : digest) {
                text += "0123456789abcdef"[byte >> 4];
                text += "0123456789abcdef"[byte & 15];
            }
            out = std::move(text);
        }
        BCryptDestroyHash(hash);
    }
    BCryptCloseAlgorithmProvider(algorithm, 0);
    return out;
}

InstallResult wait_for_install(const HANDLE process, const std::atomic_bool& cancelled,
                               const std::chrono::milliseconds limit) {
    if (!process) return InstallResult::failed;
    // Never longer than `limit`; the elevated program is left to finish (or
    // not) on its own, and the next read shows what it did.
    const auto deadline = GetTickCount64() + static_cast<ULONGLONG>(std::max<std::int64_t>(0, limit.count()));
    DWORD wait = WAIT_TIMEOUT;
    while (!cancelled) {
        const auto now = GetTickCount64();
        if (now >= deadline) break;
        wait = WaitForSingleObject(process, static_cast<DWORD>(std::min<ULONGLONG>(200, deadline - now)));
        if (wait != WAIT_TIMEOUT) break;
    }
    DWORD code = 1;
    if (wait != WAIT_OBJECT_0 || !GetExitCodeProcess(process, &code)) return InstallResult::failed;
    return code == 0 ? InstallResult::installed : InstallResult::failed;
}

InstallResult shell_execute_elevated(const ElevationRequest& request) {
    const auto directory = request.program.parent_path();
    const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    SHELLEXECUTEINFOW info{};
    info.cbSize = sizeof(info);
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    info.hwnd = request.owner;
    info.lpVerb = L"runas";
    info.lpFile = request.program.c_str();
    info.lpParameters = request.parameters.c_str();
    info.lpDirectory = directory.c_str();
    info.nShow = SW_HIDE;
    const BOOL started = ShellExecuteExW(&info);
    const DWORD error = started ? ERROR_SUCCESS : GetLastError();
    if (SUCCEEDED(com)) CoUninitialize();
    // A refused administrator prompt: nothing ran, nothing changed.
    if (!started) return error == ERROR_CANCELLED ? InstallResult::declined : InstallResult::failed;
    if (!info.hProcess) return InstallResult::failed;
    static const std::atomic_bool never{false};
    const auto result = wait_for_install(info.hProcess, request.cancelled ? *request.cancelled : never);
    if (WaitForSingleObject(info.hProcess, 0) == WAIT_TIMEOUT) {
        // Still running at the limit: the pin outlives this call (d).
        HANDLE pinned{};
        if (request.pinned &&
            DuplicateHandle(GetCurrentProcess(), request.pinned, GetCurrentProcess(), &pinned, 0, FALSE,
                            DUPLICATE_SAME_ACCESS)) {
            platform::windows::start_detached([process = info.hProcess, pinned] {
                WaitForSingleObject(process, INFINITE);
                CloseHandle(pinned);
                CloseHandle(process);
            });
            return result;
        }
        // No duplicate: hold the caller until the process ends rather than unpin it.
        WaitForSingleObject(info.hProcess, INFINITE);
    }
    CloseHandle(info.hProcess);
    return result;
}

InstallResult run_verified_agent(const fs::path& install_root, const fs::path& data_root,
                                 const std::wstring_view parameters, const HWND owner,
                                 const std::atomic_bool& cancelled, const ElevationLauncher& launch) {
    if (!launch || install_root.empty() || data_root.empty()) return InstallResult::unavailable;
    const auto agent = install_root / L"runtime" / host_agent_file;
    if (!unlinked_path(agent)) return InstallResult::unavailable;
    const auto journal = read_runtime_journal(data_root);
    if (!journal) return InstallResult::unavailable;
    const auto expected = runtime_inventory_hash(*journal, install_root, host_agent_file);
    if (!expected) return InstallResult::unavailable;
    // (a) Share-read only: nobody can write, delete or rename it, or rename
    // a directory above it, while this handle is open.
    const HANDLE pinned = CreateFileW(agent.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (pinned == INVALID_HANDLE_VALUE) return InstallResult::unavailable;
    auto result = InstallResult::unavailable;
    BY_HANDLE_FILE_INFORMATION info{};
    std::wstring final_path(32768, L'\0');
    const auto length = GetFinalPathNameByHandleW(pinned, final_path.data(), static_cast<DWORD>(final_path.size()),
                                                  FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    const bool same_file = length > 0 && length < final_path.size() &&
                           same_text(std::wstring_view(final_path.data(), length), LR"(\\?\)" + agent.wstring());
    if (same_file && GetFileInformationByHandle(pinned, &info) &&
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) == 0 &&
        unlinked_path(agent) &&
        // Fix I2(c), checked while pinned (the runtime folder cannot be
        // renamed now): it holds only what the inventory lists.
        runtime_holds_only_inventory(agent.parent_path(), *journal, install_root)) {
        // (b) The bytes that will run are the ones the inventory recorded.
        if (const auto actual = sha256_of(pinned); actual && *actual == *expected) {
            // (c) One elevation; (d) the pin lasts until it has ended.
            result = launch(ElevationRequest{.owner = owner,
                                             .program = agent,
                                             .parameters = std::wstring(parameters),
                                             .pinned = pinned,
                                             .cancelled = &cancelled});
        }
    }
    CloseHandle(pinned);
    return result;
}

UINT app_quit_message() {
    static const UINT message = RegisterWindowMessageW(L"LanPilot.App.Quit.v1");
    return message;
}

AppQuit request_app_quit(const std::wstring_view window_class, const fs::path& image,
                         const std::chrono::milliseconds limit) {
    const std::wstring type(window_class);
    struct Target {
        HWND window;
        HANDLE process;
    };
    std::vector<Target> targets;
    for (HWND window = FindWindowExW(nullptr, nullptr, type.c_str(), nullptr); window;
         window = FindWindowExW(nullptr, window, type.c_str(), nullptr)) {
        DWORD process_id{};
        GetWindowThreadProcessId(window, &process_id);
        if (!process_runs(process_id, image.native())) continue;
        const HANDLE process =
            process_id == GetCurrentProcessId() ? nullptr : OpenProcess(SYNCHRONIZE, FALSE, process_id);
        targets.push_back({window, process});
    }
    if (targets.empty()) return AppQuit::none;
    for (const auto& target : targets) PostMessageW(target.window, app_quit_message(), 0, 0);
    const auto deadline = GetTickCount64() + static_cast<ULONGLONG>(std::max<std::int64_t>(0, limit.count()));
    bool gone = false;
    for (;;) {
        gone = std::ranges::all_of(targets, [](const Target& target) {
            return !IsWindow(target.window) &&
                   (!target.process || WaitForSingleObject(target.process, 0) == WAIT_OBJECT_0);
        });
        if (gone || GetTickCount64() >= deadline) break;
        Sleep(50);
    }
    for (const auto& target : targets)
        if (target.process) CloseHandle(target.process);
    return gone ? AppQuit::quit : AppQuit::still_running;
}

HANDLE open_runtime_lease(const fs::path& data_root) {
    const auto maintenance = data_root / L"maintenance";
    if (!unlinked_path(maintenance)) return nullptr;
    const auto attributes = GetFileAttributesW(maintenance.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) return nullptr;
    const HANDLE lease =
        CreateFileW((maintenance / L"runtime-in-use.lock").c_str(), GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    return lease == INVALID_HANDLE_VALUE ? nullptr : lease;
}

}  // namespace rwn::app

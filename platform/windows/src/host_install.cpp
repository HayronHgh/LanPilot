// The LanPilotHost service's protected runtime directory. See host_install.hpp.
#include "rwn/platform/windows/host_install.hpp"

#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>

#include <algorithm>
#include <cstdint>
#include <cwctype>
#include <deque>
#include <memory>
#include <stdexcept>
#include <system_error>
#include <type_traits>
#include <utility>

namespace rwn::platform::windows {
namespace {

// Bounds for reading a PE import table: descriptors, one name, local DLLs.
constexpr std::size_t maximum_import_descriptors = 512;
constexpr std::size_t maximum_import_name = 260;
constexpr std::size_t maximum_local_imports = 64;
constexpr wchar_t trusted_installer_sid[] = L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

[[noreturn]] void fail(const char* what, const DWORD error = GetLastError()) {
    throw std::system_error(static_cast<int>(error), std::system_category(), what);
}

struct Handle {
    HANDLE value{INVALID_HANDLE_VALUE};
    explicit Handle(const HANDLE handle = INVALID_HANDLE_VALUE) : value(handle) {}
    ~Handle() {
        if (value != INVALID_HANDLE_VALUE) CloseHandle(value);
    }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : value(std::exchange(other.value, INVALID_HANDLE_VALUE)) {}
    Handle& operator=(Handle&& other) noexcept {
        if (this != &other) {
            if (value != INVALID_HANDLE_VALUE) CloseHandle(value);
            value = std::exchange(other.value, INVALID_HANDLE_VALUE);
        }
        return *this;
    }
};

struct LocalMemory {
    void* value{};
    LocalMemory() = default;
    explicit LocalMemory(void* memory) : value(memory) {}
    ~LocalMemory() {
        if (value) LocalFree(value);
    }
    LocalMemory(const LocalMemory&) = delete;
    LocalMemory& operator=(const LocalMemory&) = delete;
};

// What an object that is not trusted may not let anyone else do.
enum class Rule {
    // The image directory and its files: nothing that changes content,
    // names or security.
    strict,
    // An ancestor: nothing that removes, renames or re-ACLs it or a child.
    ancestor,
};

constexpr ACCESS_MASK strict_forbidden = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_DELETE_CHILD |
                                         FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE |
                                         GENERIC_ALL;
constexpr ACCESS_MASK ancestor_forbidden = FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;

bool trusted_sid(const PSID sid, const std::span<const OwnedSid> trusted) {
    return sid && IsValidSid(sid) && std::any_of(trusted.begin(), trusted.end(), [sid](const OwnedSid& item) {
               return EqualSid(sid, item.get()) != FALSE;
           });
}

// Opens the object itself (never what a reparse point names) without
// FILE_SHARE_DELETE, so it cannot be renamed while it is checked.
Handle open_object(const std::filesystem::path& path) {
    return Handle(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                              nullptr));
}

std::string object_failure(const HANDLE handle, const bool directory, const std::span<const OwnedSid> trusted,
                           const Rule rule) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (handle == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(handle, &info)) return "object unavailable";
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) return "path contains a reparse point";
    if (((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != directory)
        return directory ? "not a directory" : "not a file";
    PSID owner{};
    PACL dacl{};
    LocalMemory descriptor;
    if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner,
                        nullptr, &dacl, nullptr, &descriptor.value) != ERROR_SUCCESS)
        return "security unavailable";
    // An owner can always rewrite the DACL.
    if (!trusted_sid(owner, trusted)) return "owner is not SYSTEM, Administrators or TrustedInstaller";
    // A missing DACL grants everyone everything.
    if (!dacl) return "no DACL";
    const auto forbidden = rule == Rule::strict ? strict_forbidden : ancestor_forbidden;
    for (DWORD index = 0; index < dacl->AceCount; ++index) {
        void* entry{};
        if (!GetAce(dacl, index, &entry)) return "security unavailable";
        const auto* header = static_cast<const ACE_HEADER*>(entry);
        if (header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        // Callback, object and compound grants are not judged: refused.
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) return "a grant of a kind that is not checked";
        // An ancestor's inherit-only ACEs reach its other children, not the
        // path checked. In the image directory they reach every new file.
        if (rule == Rule::ancestor && (header->AceFlags & INHERIT_ONLY_ACE) != 0) continue;
        auto* allowed = static_cast<ACCESS_ALLOWED_ACE*>(entry);
        if (trusted_sid(&allowed->SidStart, trusted)) continue;
        if ((allowed->Mask & forbidden) != 0)
            return rule == Rule::strict ? "someone else may change the image directory"
                                        : "someone else may replace a directory above the image";
    }
    return {};
}

// Local paths only: absolute, normal, no UNC or device prefix, no "." or "..".
bool local_path(const std::filesystem::path& path) {
    if (!path.is_absolute() || path != path.lexically_normal() || path.native().starts_with(L"\\\\") ||
        !path.has_relative_path())
        return false;
    for (const auto& part : path.relative_path())
        if (part.empty() || part == L"." || part == L"..") return false;
    return true;
}

// Checks every ancestor of `path` from `from` (an ancestor; empty: the
// volume root) down (ancestor rule), keeping each open so that none can be
// renamed meanwhile.
std::string ancestors_failure(const std::filesystem::path& path, const std::filesystem::path& from,
                              const std::span<const OwnedSid> trusted, std::vector<Handle>& pinned) {
    const auto top = from.empty() ? path.root_path() : from;
    const auto below = path.parent_path().lexically_relative(top);
    if (top != path.root_path() && (!local_path(top) || below.empty() || *below.begin() == L".."))
        return "not below the checked directory";
    auto current = top;
    auto handle = open_object(current);
    if (auto failure = object_failure(handle.value, true, trusted, Rule::ancestor); !failure.empty()) return failure;
    pinned.push_back(std::move(handle));
    for (const auto& part : below) {
        if (part == L".") continue;
        current /= part;
        handle = open_object(current);
        if (auto failure = object_failure(handle.value, true, trusted, Rule::ancestor); !failure.empty())
            return failure;
        pinned.push_back(std::move(handle));
    }
    return {};
}

struct Security {
    LocalMemory descriptor;
    PSID owner{};
    PACL dacl{};
    explicit Security(const bool directory) {
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(detail::program_object_sddl(directory).c_str(),
                                                                  SDDL_REVISION_1, &descriptor.value, nullptr))
            fail("program files security");
        BOOL defaulted{};
        BOOL present{};
        if (!GetSecurityDescriptorOwner(descriptor.value, &owner, &defaulted) ||
            !GetSecurityDescriptorDacl(descriptor.value, &present, &dacl, &defaulted) || !present || !dacl)
            fail("program files security");
    }
    [[nodiscard]] SECURITY_ATTRIBUTES attributes() const {
        return {sizeof(SECURITY_ATTRIBUTES), descriptor.value, FALSE};
    }
    void apply(const std::filesystem::path& path) const {
        const auto result = SetNamedSecurityInfoW(
            const_cast<wchar_t*>(path.c_str()), SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, owner,
            nullptr, dacl, nullptr);
        if (result != ERROR_SUCCESS) fail("program files security", result);
    }
};

std::wstring lower(std::wstring text) {
    std::transform(text.begin(), text.end(), text.begin(), [](const wchar_t c) {
        return static_cast<wchar_t>(std::towlower(static_cast<wint_t>(c)));
    });
    return text;
}

// The import names of one image, mapped as an image resource (not run),
// every read bounded by its SizeOfImage.
std::vector<std::wstring> imported_names(const std::filesystem::path& image) {
    const HMODULE module = LoadLibraryExW(image.c_str(), nullptr, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    if (!module) fail("image unreadable");
    const std::unique_ptr<std::remove_pointer_t<HMODULE>, decltype(&FreeLibrary)> held(module, &FreeLibrary);
    // An image resource handle carries flags in its low bits.
    const auto* base =
        reinterpret_cast<const std::byte*>(reinterpret_cast<std::uintptr_t>(module) & ~std::uintptr_t{3});
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 2048)
        throw std::runtime_error("image is not a PE file");
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) throw std::runtime_error("image is not a PE file");
    std::uint64_t size{};
    IMAGE_DATA_DIRECTORY imports{};
    if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        const auto& header = reinterpret_cast<const IMAGE_NT_HEADERS64*>(nt)->OptionalHeader;
        size = header.SizeOfImage;
        if (header.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT)
            imports = header.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    } else if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        const auto& header = reinterpret_cast<const IMAGE_NT_HEADERS32*>(nt)->OptionalHeader;
        size = header.SizeOfImage;
        if (header.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT)
            imports = header.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    } else {
        throw std::runtime_error("image is not a PE file");
    }
    std::vector<std::wstring> names;
    if (imports.VirtualAddress == 0) return names;
    for (std::size_t index = 0;; ++index) {
        if (index >= maximum_import_descriptors) throw std::runtime_error("image imports too many DLLs");
        const auto offset = std::uint64_t{imports.VirtualAddress} + index * sizeof(IMAGE_IMPORT_DESCRIPTOR);
        if (offset + sizeof(IMAGE_IMPORT_DESCRIPTOR) > size)
            throw std::runtime_error("image import table is malformed");
        const auto* descriptor = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + offset);
        if (descriptor->Name == 0) break;
        if (descriptor->Name >= size) throw std::runtime_error("image import table is malformed");
        const auto* name = reinterpret_cast<const char*>(base + descriptor->Name);
        const auto limit =
            static_cast<std::size_t>(std::min<std::uint64_t>(maximum_import_name, size - descriptor->Name));
        std::size_t length = 0;
        while (length < limit && name[length] != '\0') ++length;
        if (length == 0 || length == limit) throw std::runtime_error("image import table is malformed");
        std::wstring wide;
        for (std::size_t i = 0; i < length; ++i) {
            const auto c = static_cast<unsigned char>(name[i]);
            // DLL names are printable ASCII; a separator would leave the directory.
            if (c < 0x20 || c > 0x7e || c == '\\' || c == '/' || c == ':')
                throw std::runtime_error("image import table is malformed");
            wide.push_back(static_cast<wchar_t>(c));
        }
        names.push_back(std::move(wide));
    }
    return names;
}

std::string files_failure(const std::filesystem::path& image, const std::span<const OwnedSid> trusted) {
    if (auto failure = detail::program_directory_failure(image.parent_path(), trusted); !failure.empty())
        return failure;
    if (auto failure = detail::program_file_failure(image, trusted); !failure.empty()) return failure;
    for (const auto& name : detail::local_imports(image))
        if (auto failure = detail::program_file_failure(image.parent_path() / name, trusted); !failure.empty())
            return failure;
    return {};
}

}  // namespace

std::filesystem::path host_program_directory(const std::wstring_view leaf) {
    PWSTR raw{};
    const auto found = SHGetKnownFolderPath(FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, nullptr, &raw);
    if (found != S_OK || !raw) {
        if (raw) CoTaskMemFree(raw);
        throw std::runtime_error("Program Files folder unavailable");
    }
    const std::filesystem::path program_files(raw);
    CoTaskMemFree(raw);
    return program_files / L"LanPilot" / std::wstring(leaf);
}

namespace detail {

std::vector<OwnedSid> program_directory_owners() {
    std::vector<OwnedSid> owners;
    owners.push_back(OwnedSid::well_known(WinLocalSystemSid));
    owners.push_back(OwnedSid::well_known(WinBuiltinAdministratorsSid));
    PSID installer{};
    if (!ConvertStringSidToSidW(trusted_installer_sid, &installer)) fail("TrustedInstaller SID");
    const LocalMemory held(installer);
    owners.emplace_back(installer);
    return owners;
}

std::wstring program_object_sddl(const bool directory) {
    return directory ? L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
                     : L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)";
}

std::string program_directory_failure(const std::filesystem::path& directory,
                                      const std::span<const OwnedSid> trusted, const std::filesystem::path& from) {
    if (!local_path(directory)) return "not a local absolute path";
    std::vector<Handle> pinned;
    if (auto failure = ancestors_failure(directory, from, trusted, pinned); !failure.empty()) return failure;
    const auto handle = open_object(directory);
    return object_failure(handle.value, true, trusted, Rule::strict);
}

std::string program_file_failure(const std::filesystem::path& file, const std::span<const OwnedSid> trusted) {
    if (!local_path(file)) return "not a local absolute path";
    const auto handle = open_object(file);
    return object_failure(handle.value, false, trusted, Rule::strict);
}

std::string own_image_failure() {
    std::wstring path(MAX_PATH, L'\0');
    for (int attempt = 0; attempt < 4; ++attempt) {
        const auto length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
        if (length == 0) return "image path unavailable";
        if (length < path.size()) {
            path.resize(length);
            try {
                return files_failure(std::filesystem::path(path), program_directory_owners());
            } catch (const std::exception&) {
                // Unreadable counts as unprotected.
                return "image unreadable";
            }
        }
        path.resize(path.size() * 2U);
    }
    return "image path unavailable";
}

std::vector<std::wstring> local_imports(const std::filesystem::path& image) {
    const auto directory = image.parent_path();
    std::vector<std::wstring> found;
    std::vector<std::wstring> seen{lower(image.filename().wstring())};
    std::deque<std::filesystem::path> pending{image};
    while (!pending.empty()) {
        const auto next = pending.front();
        pending.pop_front();
        for (auto& name : imported_names(next)) {
            const auto key = lower(name);
            if (std::find(seen.begin(), seen.end(), key) != seen.end()) continue;
            seen.push_back(key);
            std::error_code error;
            if (!std::filesystem::is_regular_file(directory / name, error)) continue;
            if (found.size() >= maximum_local_imports) throw std::runtime_error("image loads too many local DLLs");
            pending.push_back(directory / name);
            found.push_back(std::move(name));
        }
    }
    return found;
}

std::wstring pending_reboot_operations() {
    constexpr DWORD maximum_bytes = 16U * 1024U * 1024U;
    std::wstring all;
    for (const wchar_t* name : {L"PendingFileRenameOperations", L"PendingFileRenameOperations2"}) {
        std::wstring value;
        LSTATUS status = ERROR_MORE_DATA;
        for (int attempt = 0; attempt < 4 && status == ERROR_MORE_DATA; ++attempt) {
            DWORD bytes{};
            status = RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", name,
                                  RRF_RT_REG_MULTI_SZ, nullptr, nullptr, &bytes);
            if (status != ERROR_SUCCESS) break;
            if (bytes > maximum_bytes) throw std::runtime_error("pending restart operations are too large");
            value.assign(bytes / sizeof(wchar_t) + 1U, L'\0');
            bytes = static_cast<DWORD>(value.size() * sizeof(wchar_t));
            status = RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", name,
                                  RRF_RT_REG_MULTI_SZ, nullptr, value.data(), &bytes);
            if (status == ERROR_SUCCESS) value.resize(bytes / sizeof(wchar_t));
        }
        if (status == ERROR_FILE_NOT_FOUND) continue;
        if (status != ERROR_SUCCESS)
            throw std::system_error(static_cast<int>(status), std::system_category(), "pending restart operations");
        all += value;
        all.push_back(L'\0');
    }
    return all;
}

bool pending_reboot_operations_touch(const std::wstring_view operations, const std::filesystem::path& directory) {
    std::wstring_view folder = directory.native();
    while (!folder.empty() && (folder.back() == L'\\' || folder.back() == L'/')) folder.remove_suffix(1);
    if (folder.empty()) throw std::invalid_argument("pending restart folder");
    std::size_t start = 0;
    while (start < operations.size()) {
        const auto end = std::min(operations.find(L'\0', start), operations.size());
        auto entry = operations.substr(start, end - start);
        start = end + 1U;
        if (entry.starts_with(L'!')) entry.remove_prefix(1);  // replace an existing file
        if (entry.starts_with(LR"(\??\)")) entry.remove_prefix(4);
        if (entry.size() < folder.size()) continue;
        if (entry.size() > folder.size() && entry[folder.size()] != L'\\') continue;
        if (CompareStringOrdinal(entry.data(), static_cast<int>(folder.size()), folder.data(),
                                 static_cast<int>(folder.size()), TRUE) == CSTR_EQUAL)
            return true;
    }
    return false;
}

std::vector<std::wstring> program_files_to_copy(const std::filesystem::path& agent_exe,
                                                const std::filesystem::path& destination) {
    std::vector<std::wstring> files{agent_exe.filename().wstring()};
    auto imports = local_imports(agent_exe);
    std::error_code error;
    const bool in_place = std::filesystem::equivalent(agent_exe, destination / files.front(), error);
    // I2(a): the package ships no DLLs. One beside an agent in a folder its
    // user can write would be loaded by, and copied next to, a SYSTEM service.
    if (!in_place && !imports.empty())
        throw std::runtime_error(
            "the agent's folder holds a DLL it would load, and LanPilot ships none; nothing was installed. "
            "Reinstall LanPilot, then try again");
    for (auto& name : imports) files.push_back(std::move(name));
    return files;
}

HANDLE open_pinned_image(const std::filesystem::path& image) {
    if (!local_path(image)) throw std::invalid_argument("agent image path");
    // Share-read only: no writer, and no delete or rename (of it or a folder
    // above it) while this handle is open.
    const HANDLE handle = CreateFileW(image.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) fail("agent image");
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(handle, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        CloseHandle(handle);
        throw std::runtime_error("the agent image is not a plain file");
    }
    return handle;
}

void copy_pinned_file(const HANDLE source, const std::filesystem::path& target) {
    if (!source || source == INVALID_HANDLE_VALUE) throw std::invalid_argument("pinned file");
    LARGE_INTEGER start{};
    if (!SetFilePointerEx(source, start, nullptr, FILE_BEGIN)) fail("pinned file");
    const Handle out(CreateFileW(target.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                                 nullptr));
    if (out.value == INVALID_HANDLE_VALUE) fail("program file copy");
    std::vector<char> buffer(1U << 16);
    for (;;) {
        DWORD read{};
        if (!ReadFile(source, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) fail("pinned file");
        if (read == 0) break;
        DWORD written{};
        if (!WriteFile(out.value, buffer.data(), read, &written, nullptr) || written != read)
            fail("program file copy");
    }
    if (!FlushFileBuffers(out.value)) fail("program file copy");
}

bool install_program_files(const std::filesystem::path& agent_exe, const std::filesystem::path& destination,
                           HANDLE agent_image) {
    if (!local_path(agent_exe) || !local_path(destination)) throw std::invalid_argument("program files path");
    // N3: a restart would delete what this installs.
    if (pending_reboot_operations_touch(pending_reboot_operations(), destination))
        throw std::runtime_error(
            "an earlier uninstall left the program folder to be deleted at the next restart; restart Windows, "
            "then install again");
    const auto owners = program_directory_owners();
    const Security directory_security(true);
    const Security file_security(false);
    auto attributes = directory_security.attributes();
    // %ProgramFiles%\LanPilot: created protected, or used as it is (and then
    // checked as an ancestor below).
    if (!CreateDirectoryW(destination.parent_path().c_str(), &attributes) && GetLastError() != ERROR_ALREADY_EXISTS)
        fail("program files directory");
    bool created = false;
    if (CreateDirectoryW(destination.c_str(), &attributes)) {
        created = true;
    } else {
        if (GetLastError() != ERROR_ALREADY_EXISTS) fail("program files directory");
        // Never write into a directory someone else could have filled.
        if (auto failure = program_directory_failure(destination, owners); !failure.empty())
            throw std::runtime_error("the existing host program directory is not protected (" + failure +
                                     "); remove it and install again");
    }
    try {
        const auto files = program_files_to_copy(agent_exe, destination);
        std::error_code error;
        const bool in_place = std::filesystem::equivalent(agent_exe, destination / files.front(), error);
        if (!in_place) {
            // M5: from the image pinned since the elevated process started,
            // never again by its (user-writable) path. Only the agent itself:
            // program_files_to_copy refused any DLL beside it.
            Handle own;
            if (!agent_image || agent_image == INVALID_HANDLE_VALUE) {
                own.value = open_pinned_image(agent_exe);
                agent_image = own.value;
            }
            const auto target = destination / files.front();
            copy_pinned_file(agent_image, target);
            file_security.apply(target);
        }
        if (auto failure = program_directory_failure(destination, owners); !failure.empty())
            throw std::runtime_error("the host program directory is not protected: " + failure);
        for (const auto& name : files)
            if (auto failure = program_file_failure(destination / name, owners); !failure.empty())
                throw std::runtime_error("a host program file is not protected: " + failure);
    } catch (const std::exception&) {
        // Undo what this call created, then report the original failure.
        if (created) remove_program_files(destination);
        throw;
    }
    return created;
}

void remove_program_files(const std::filesystem::path& destination) {
    if (!local_path(destination)) throw std::invalid_argument("program files path");
    std::error_code error;
    if (!std::filesystem::exists(destination, error)) {
        if (error) throw std::system_error(error, "program files lookup");
        return;
    }
    if (std::filesystem::remove_all(destination, error) == static_cast<std::uintmax_t>(-1) || error) {
        // A file still in use (the running uninstaller itself) is deleted at
        // the next restart, children before their directory.
        error.clear();
        std::vector<std::filesystem::path> left;
        for (std::filesystem::recursive_directory_iterator it(destination, error), end; !error && it != end;
             it.increment(error))
            left.push_back(it->path());
        if (error) throw std::system_error(error, "program files removal");
        std::reverse(left.begin(), left.end());
        left.push_back(destination);
        for (const auto& path : left)
            if (!MoveFileExW(path.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) fail("program files removal");
    }
    // %ProgramFiles%\LanPilot goes too once empty. remove() refuses a
    // directory that still holds anything, which is expected and kept.
    std::error_code kept;
    static_cast<void>(std::filesystem::remove(destination.parent_path(), kept));
}

}  // namespace detail
}  // namespace rwn::platform::windows

// Windows backend of detail::replace_file_atomically. This is the only
// rwn_host source that includes <windows.h>; host/CMakeLists.txt compiles it
// only when WIN32, so the library still builds on macOS.
#include "atomic_file.hpp"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>

#include <algorithm>
#include <cstddef>
#include <memory>
#include <optional>
#include <stdexcept>
#include <vector>

namespace rwn::host::detail {
namespace {
constexpr ULONGLONG replace_patience_milliseconds = 2000;
constexpr DWORD replace_retry_milliseconds = 20;

[[noreturn]] void unsupported() {
    throw std::runtime_error("trusted devices directory security is unsupported");
}

// The security a new file in `directory` gets. A directory with a protected
// DACL (the host data root: SYSTEM and Administrators only) passes the file
// its file ACEs as the file's own protected DACL, so the saved file is
// protected by itself (verify_protected_object accepts it) and not only by
// what it inherits. Any other directory: nullopt, the file inherits as usual.
class FileSecurity {
public:
    explicit FileSecurity(const std::filesystem::path& directory) {
        PACL parent{};
        PSECURITY_DESCRIPTOR raw{};
        if (GetNamedSecurityInfoW(directory.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr,
                                  &parent, nullptr, &raw) != ERROR_SUCCESS)
            throw std::runtime_error("trusted devices directory security unavailable");
        const std::unique_ptr<void, decltype(&LocalFree)> held(raw, LocalFree);
        SECURITY_DESCRIPTOR_CONTROL control{};
        DWORD revision{};
        if (!GetSecurityDescriptorControl(raw, &control, &revision))
            throw std::runtime_error("trusted devices directory security unavailable");
        if ((control & SE_DACL_PROTECTED) == 0) return;
        if (!parent) unsupported();
        // Allow and deny ACEs that reach files (OBJECT_INHERIT), made explicit.
        DWORD size = sizeof(ACL);
        std::vector<std::pair<const ACE_HEADER*, PSID>> entries;
        for (DWORD index = 0; index < parent->AceCount; ++index) {
            void* entry{};
            if (!GetAce(parent, index, &entry)) unsupported();
            const auto* header = static_cast<const ACE_HEADER*>(entry);
            if (header->AceType != ACCESS_ALLOWED_ACE_TYPE && header->AceType != ACCESS_DENIED_ACE_TYPE)
                unsupported();
            if ((header->AceFlags & OBJECT_INHERIT_ACE) == 0) continue;
            // Both ACE types share ACCESS_ALLOWED_ACE's layout.
            const auto sid = static_cast<PSID>(&static_cast<ACCESS_ALLOWED_ACE*>(entry)->SidStart);
            if (!IsValidSid(sid)) unsupported();
            size += static_cast<DWORD>(sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD)) + GetLengthSid(sid);
            entries.emplace_back(header, sid);
        }
        acl_.resize(size);
        auto* acl = reinterpret_cast<PACL>(acl_.data());
        if (!InitializeAcl(acl, size, ACL_REVISION)) unsupported();
        // Deny entries first, as Windows orders them.
        for (const bool deny : {true, false})
            for (const auto& [header, sid] : entries) {
                if ((header->AceType == ACCESS_DENIED_ACE_TYPE) != deny) continue;
                const auto mask = reinterpret_cast<const ACCESS_ALLOWED_ACE*>(header)->Mask;
                if (!(deny ? AddAccessDeniedAce(acl, ACL_REVISION, mask, sid)
                           : AddAccessAllowedAce(acl, ACL_REVISION, mask, sid)))
                    unsupported();
            }
        descriptor_.emplace();
        if (!InitializeSecurityDescriptor(&*descriptor_, SECURITY_DESCRIPTOR_REVISION) ||
            !SetSecurityDescriptorDacl(&*descriptor_, TRUE, acl, FALSE) ||
            !SetSecurityDescriptorControl(&*descriptor_, SE_DACL_PROTECTED, SE_DACL_PROTECTED))
            unsupported();
        attributes_ = {sizeof(SECURITY_ATTRIBUTES), &*descriptor_, FALSE};
    }
    FileSecurity(const FileSecurity&) = delete;
    FileSecurity& operator=(const FileSecurity&) = delete;
    [[nodiscard]] SECURITY_ATTRIBUTES* attributes() noexcept { return descriptor_ ? &attributes_ : nullptr; }

private:
    std::vector<std::byte> acl_;
    std::optional<SECURITY_DESCRIPTOR> descriptor_;
    SECURITY_ATTRIBUTES attributes_{};
};
}  // namespace

void replace_file_atomically(const std::filesystem::path& staging,
                             const std::filesystem::path& destination,
                             const std::string_view bytes) {
    // CREATE_NEW: never follow or reuse an existing name. In the protected
    // host data directory the file gets its own protected DACL (above);
    // MoveFileExW keeps it on the replaced file.
    auto parent = staging.parent_path();
    if (parent.empty()) parent = std::filesystem::path(L".");
    FileSecurity security(parent);
    const HANDLE file = CreateFileW(staging.c_str(), GENERIC_WRITE, 0, security.attributes(), CREATE_NEW,
                                    FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE)
        throw std::runtime_error("trusted devices staging file could not be created");

    bool written = true;
    std::size_t offset = 0;
    while (written && offset < bytes.size()) {
        const auto chunk = static_cast<DWORD>(
            std::min<std::size_t>(bytes.size() - offset, std::size_t{1} << 20U));
        DWORD count{};
        written = WriteFile(file, bytes.data() + offset, chunk, &count, nullptr) != FALSE && count != 0U;
        offset += count;
    }
    // The data must be on disk before the rename can make it visible.
    written = written && FlushFileBuffers(file) != FALSE;
    written = CloseHandle(file) != FALSE && written;
    // WRITE_THROUGH: MoveFileExW returns only after the rename is flushed.
    // A reader holding the destination open (even with FILE_SHARE_DELETE)
    // makes the replace fail with access denied or a sharing violation for
    // as long as it holds it: a scanner or a backup lets go within moments.
    bool replaced = false;
    if (written) {
        const auto until = GetTickCount64() + replace_patience_milliseconds;
        for (;;) {
            if (MoveFileExW(staging.c_str(), destination.c_str(),
                            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE) {
                replaced = true;
                break;
            }
            const auto error = GetLastError();
            if (GetTickCount64() >= until ||
                (error != ERROR_ACCESS_DENIED && error != ERROR_SHARING_VIOLATION))
                break;
            Sleep(replace_retry_milliseconds);
        }
    }
    if (!replaced) {
        static_cast<void>(DeleteFileW(staging.c_str()));
        throw std::runtime_error("trusted devices file could not be replaced atomically");
    }
}

}  // namespace rwn::host::detail

#include "preview_host_cleanup.hpp"

#include "installed_runtime.hpp"
#include "rwn/platform/windows/enrollment_journal.hpp"
#include "rwn/core/enrollment_credentials.hpp"
#include "rwn/core/enrollment_journal.hpp"
#include "rwn/platform/windows/enrollment_identity.hpp"
#include "rwn/platform/windows/enrollment_key.hpp"

#include <windows.h>

#include <iostream>
#include <stdexcept>
#include <system_error>

namespace rwn::app {
namespace {

namespace fs = std::filesystem;
namespace win = rwn::platform::windows;

[[nodiscard]] bool same_directory(const fs::path& a, const fs::path& b) {
    const auto left = a.lexically_normal().native();
    const auto right = b.lexically_normal().native();
    return left.size() == right.size() &&
           CompareStringOrdinal(left.c_str(), static_cast<int>(left.size()), right.c_str(),
                                static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

}  // namespace

PreviewHostCleanup retire_preview_host(const fs::path& data_root) {
    return retire_preview_host(data_root, [](core::enrollment::FileEnrollmentJournal& journal) {
        const auto keys = win::enrollment_key_store(win::EnrollmentScope::user);
        const auto identities = win::enrollment_identity_store(win::EnrollmentScope::user);
        const auto verifier = win::enrollment_pairing_verifier();
        return core::enrollment::CredentialInstaller::forget(journal, *keys, *identities, *verifier);
    });
}

PreviewHostCleanup retire_preview_host(const fs::path& data_root, const ForgetPreviewRecords& forget) {
    if (!forget) throw std::invalid_argument("forget");
    if (!data_root.is_absolute() || !unlinked_path(data_root))
        throw std::invalid_argument("data root");
    const auto slot = data_root / L"windows-lan-host";
    const auto attributes = GetFileAttributesW(slot.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const auto error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return PreviewHostCleanup::absent;
        throw std::runtime_error("preview slot lookup");
    }
    if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
        throw std::runtime_error("the preview slot is not a plain directory");
    // Nothing inside may lead elsewhere: remove_all below must stay in the slot.
    std::error_code walk;
    for (fs::recursive_directory_iterator it(slot, fs::directory_options::none, walk), end; !walk && it != end;
         it.increment(walk)) {
        const auto inner = GetFileAttributesW(it->path().c_str());
        if (inner == INVALID_FILE_ATTRIBUTES || (inner & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            throw std::runtime_error("the preview slot holds a link");
    }
    if (walk) throw std::system_error(walk, "preview slot walk");
    // The slot's own journal (it pins the slot and checks its protection),
    // then its records: only what they name is removed.
    const auto production = default_data_root();
    auto journal = !production.empty() && same_directory(data_root, production)
                       ? win::enrollment_journal(win::EnrollmentSlot::windows_host)
                       : win::enrollment_journal_fixture(slot, win::EnrollmentSlot::windows_host);
    // Fix M2: the certificates and keys first. Only when every one is gone do
    // the records (the slot) go; otherwise they stay for a later attempt.
    bool all = false;
    try {
        all = forget(*journal);
    } catch (const std::exception&) {
        all = false;
    }
    journal.reset();  // its lease ends before its directory goes
    if (!all) return PreviewHostCleanup::incomplete;
    std::error_code error;
    fs::remove_all(slot, error);
    const bool left = fs::exists(slot, error) || error;
    return left ? PreviewHostCleanup::incomplete : PreviewHostCleanup::removed;
}

int run_retire_preview_host(const std::wstring& data_root) {
    const char* status = "refused";
    int code = 1;
    try {
        switch (retire_preview_host(fs::path(data_root))) {
        case PreviewHostCleanup::absent:
            status = "absent";
            code = 0;
            break;
        case PreviewHostCleanup::removed:
            status = "removed";
            code = 0;
            break;
        case PreviewHostCleanup::incomplete:
            status = "incomplete";
            break;
        }
    } catch (const std::exception&) {
        // Never a path, key name or secret: only the outcome.
    }
    std::cout << "preview_host=" << status << '\n';
    return code;
}

}  // namespace rwn::app

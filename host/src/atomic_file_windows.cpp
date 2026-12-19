// Windows backend of detail::replace_file_atomically. This is the only
// rwn_host source that includes <windows.h>; host/CMakeLists.txt compiles it
// only when WIN32, so the library still builds on macOS.
#include "atomic_file.hpp"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <algorithm>
#include <cstddef>
#include <stdexcept>

namespace rwn::host::detail {
namespace {
constexpr unsigned replace_attempts = 6;            // the first try and 5 retries
constexpr DWORD replace_retry_milliseconds = 20;
}  // namespace

void replace_file_atomically(const std::filesystem::path& staging,
                             const std::filesystem::path& destination,
                             const std::string_view bytes) {
    // CREATE_NEW: never follow or reuse an existing name. The file inherits
    // the protected DACL of the host data directory.
    const HANDLE file = CreateFileW(staging.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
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
    // as long as it holds it: retry a few times, about 100 ms in all.
    bool replaced = false;
    if (written) {
        for (unsigned attempt = 0;; ++attempt) {
            if (MoveFileExW(staging.c_str(), destination.c_str(),
                            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE) {
                replaced = true;
                break;
            }
            const auto error = GetLastError();
            if (attempt + 1U >= replace_attempts ||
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

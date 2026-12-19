// POSIX (macOS) backend of detail::replace_file_atomically. Compiled instead
// of atomic_file_windows.cpp on every non-Windows build.
#include "atomic_file.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <fcntl.h>
#include <stdexcept>
#include <unistd.h>

namespace rwn::host::detail {
namespace {

// fsync only reaches the drive cache on macOS; F_FULLFSYNC asks the drive to
// flush it. Fall back to fsync where the file system does not support it.
[[nodiscard]] bool flush_descriptor(const int descriptor) {
#if defined(F_FULLFSYNC)
    if (::fcntl(descriptor, F_FULLFSYNC) == 0) return true;
#endif
    return ::fsync(descriptor) == 0;
}

}  // namespace

void replace_file_atomically(const std::filesystem::path& staging,
                             const std::filesystem::path& destination,
                             const std::string_view bytes) {
    const int file = ::open(staging.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (file < 0) throw std::runtime_error("trusted devices staging file could not be created");

    bool written = true;
    std::size_t offset = 0;
    while (written && offset < bytes.size()) {
        const auto count = ::write(file, bytes.data() + offset, bytes.size() - offset);
        if (count < 0 && errno == EINTR) continue;
        written = count > 0;
        if (written) offset += static_cast<std::size_t>(count);
    }
    // The data must be on disk before the rename can make it visible.
    written = written && flush_descriptor(file);
    written = ::close(file) == 0 && written;
    if (!written || ::rename(staging.c_str(), destination.c_str()) != 0) {
        static_cast<void>(::unlink(staging.c_str()));
        throw std::runtime_error("trusted devices file could not be replaced atomically");
    }

    // Persist the directory entry so the rename itself survives a crash.
    const auto parent = destination.parent_path().empty() ? std::filesystem::path(".")
                                                          : destination.parent_path();
    const int directory = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (directory < 0) throw std::runtime_error("trusted devices directory could not be flushed");
    const bool synced = flush_descriptor(directory);
    if (::close(directory) != 0 || !synced)
        throw std::runtime_error("trusted devices directory could not be flushed");
}

}  // namespace rwn::host::detail

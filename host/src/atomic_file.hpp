#pragma once

#include <filesystem>
#include <string_view>

namespace rwn::host::detail {

// Creates `staging` exclusively (it must not exist), writes `bytes`, flushes
// the file to stable storage and atomically replaces `destination` with it.
// `staging` must be in the same directory as `destination`. On any failure
// the staging file is removed, `destination` keeps its previous content and
// std::runtime_error is thrown.
//
// One backend is compiled per platform (host/CMakeLists.txt):
// atomic_file_windows.cpp uses FlushFileBuffers and
// MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
// atomic_file_posix.cpp uses fsync (F_FULLFSYNC on Apple), rename and a
// directory fsync. This header stays free of platform includes.
void replace_file_atomically(const std::filesystem::path& staging,
                             const std::filesystem::path& destination,
                             std::string_view bytes);

}  // namespace rwn::host::detail

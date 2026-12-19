#pragma once
#include "rwn/transport/pairing_selector.hpp"
#include <array>
#include <cstddef>
#include <filesystem>
#include <span>
#include <string>

namespace rwn::platform::windows {
// %ProgramData%\LanPilot\host. %ProgramData%\LanPilot and this directory are
// created with a protected DACL (inheritance off) of exactly SYSTEM and
// Administrators, full control, inherited by their children. An existing
// directory with wider access or a non-administrative owner, and a reparse
// point anywhere in the path, are errors; nothing is repaired. Needs an
// administrator or SYSTEM.
std::filesystem::path host_data_root();
// host_data_root()\pairings\<pairing_id(tag)>. Creates the protected
// pairings directory; enrollment_journal_at(..., EnrollmentScope::machine)
// creates the pairing directory itself.
std::filesystem::path pairing_directory(const transport::PairingTag&);
// host_data_root()\device-id: 16 BCryptGenRandom bytes as 32 lowercase hex
// characters, created on the first call and read back afterwards. A
// malformed file is an error and is never regenerated.
std::string host_device_id();

namespace detail {
// Native building blocks of the functions above, shared with the machine-scope
// journal and exercised by tests. None of them chooses a storage location.
// SDDL of every host directory (inheritable ACEs) and file.
std::wstring protected_object_sddl(bool directory);
// Creates this one directory (its parent must exist) or opens it, then
// verifies its protection; rejects reparse points in the whole path.
void ensure_protected_directory(const std::filesystem::path&);
// Verifies an open file or directory handle (a HANDLE): no reparse point, a
// single link for files, a protected DACL allowing only SYSTEM and
// Administrators, and SYSTEM or Administrators as owner.
void verify_protected_object(void* handle, bool directory);
std::string format_host_device_id(const std::array<std::byte, 16>&);
// Exactly 32 lowercase hex characters, or throws.
std::string parse_host_device_id(std::span<const std::byte>);
// The device id kept in `directory` (already protected): created once,
// atomically, then read back.
std::string host_device_id_in(const std::filesystem::path& directory);
}
}

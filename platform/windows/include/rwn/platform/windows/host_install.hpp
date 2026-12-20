#pragma once
// Where the LanPilotHost service runs from, and the check that keeps it
// there. The service runs as LocalSystem, so its image, every DLL it loads
// from beside it and every directory above them must be writable only by
// SYSTEM, Administrators or TrustedInstaller: anything else would let a
// standard user replace code that runs as SYSTEM.
#include "rwn/platform/windows/secure_pipe.hpp"

#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace rwn::platform::windows {

// %ProgramFiles%\LanPilot\<leaf> ("host", or "host-test" for the elevated
// probe's test instance). Not created.
[[nodiscard]] std::filesystem::path host_program_directory(std::wstring_view leaf = L"host");

namespace detail {

// SYSTEM, Administrators and TrustedInstaller: who may own or write the
// service's image directory and its ancestors.
[[nodiscard]] std::vector<OwnedSid> program_directory_owners();

// SDDL of the copied runtime: owner Administrators; protected DACL with full
// control for SYSTEM and Administrators and read and execute for Users
// (directory ACEs inherited by files).
[[nodiscard]] std::wstring program_object_sddl(bool directory);

// Empty when `directory` is a directory that nobody outside `trusted` may
// change, and no ancestor up to its volume root lets anyone else delete,
// rename or re-ACL it; otherwise the rule that failed (never a path).
// `from` (tests only) starts the ancestor walk at that ancestor instead of
// the volume root, whose path above a temporary directory varies by machine.
//  - every object: an owner in `trusted`, a DACL, no reparse point;
//  - the directory: no allow ACE (inherit-only included) for another SID
//    with write, append, write EA or attributes, delete child, delete,
//    WRITE_DAC, WRITE_OWNER, or generic write or all;
//  - each ancestor: no ACE that applies to it for another SID with delete
//    child, delete, WRITE_DAC, WRITE_OWNER or generic all. Adding files or
//    folders is allowed there (every volume root grants Authenticated Users
//    "create folders"); it cannot replace a component that exists.
[[nodiscard]] std::string program_directory_failure(const std::filesystem::path& directory,
                                                    std::span<const OwnedSid> trusted,
                                                    const std::filesystem::path& from = {});
// The same for one file inside such a directory: its owner and DACL as the
// directory's own rules.
[[nodiscard]] std::string program_file_failure(const std::filesystem::path& file, std::span<const OwnedSid> trusted);
// This process's image and its directory, checked with
// program_directory_owners(). Empty when protected.
[[nodiscard]] std::string own_image_failure();

// The DLL names `image` imports (its import table, bounded) that exist as
// files beside it, and theirs in turn: what the loader takes from the
// application directory first.
[[nodiscard]] std::vector<std::wstring> local_imports(const std::filesystem::path& image);

// The files install_program_files puts in (or, in place, verifies in)
// `destination`: the agent's own name first, then local_imports(agent_exe).
// Task 6 fix I2(a): the package ships no DLLs, so an agent outside
// `destination` (the per-user runtime, which its user can write) with any
// DLL it would load beside it is refused (std::runtime_error): nothing from
// there is copied into Program Files. In place, the imports are verified.
[[nodiscard]] std::vector<std::wstring> program_files_to_copy(const std::filesystem::path& agent_exe,
                                                             const std::filesystem::path& destination);
// Task 6 fix M5: `image` opened for reading, sharing read only: while the
// handle is open nobody can write, delete or rename it (or a directory
// above it). Throws on failure. The caller closes the handle.
[[nodiscard]] HANDLE open_pinned_image(const std::filesystem::path& image);
// Writes everything `source` reads from its start into a new `target`
// (replaced if it exists). Throws on failure.
void copy_pinned_file(HANDLE source, const std::filesystem::path& target);

// Copies `agent_exe` and local_imports(agent_exe) into `destination`
// (created if missing; its parent must exist), each with
// program_object_sddl, then verifies the result with
// program_directory_failure / program_file_failure and
// program_directory_owners(). Copying onto itself only verifies. Refuses
// while an earlier uninstall's deletes of `destination` wait for a restart
// (N3). Throws on any failure. Returns whether it created `destination`.
// `agent_image`, when given, is open_pinned_image(agent_exe): the agent is
// copied from it, never again by path (fix M5); without it this opens one.
bool install_program_files(const std::filesystem::path& agent_exe, const std::filesystem::path& destination,
                           HANDLE agent_image = nullptr);
// N3: the renames and deletes Windows will do at the next restart: both
// PendingFileRenameOperations values, concatenated as stored (NUL-separated
// source/destination pairs). Empty when there are none.
[[nodiscard]] std::wstring pending_reboot_operations();
// Whether any of `operations` (as above) renames or deletes `directory` or
// anything in it, compared without case.
[[nodiscard]] bool pending_reboot_operations_touch(std::wstring_view operations,
                                                   const std::filesystem::path& directory);
// Deletes `destination` and everything in it; files still in use are
// deleted at the next restart. Throws when neither is possible.
void remove_program_files(const std::filesystem::path& destination);

}  // namespace detail
}  // namespace rwn::platform::windows

#pragma once
#include "rwn/core/enrollment_journal.hpp"
#include "rwn/platform/windows/enrollment_key.hpp"
#include <filesystem>
namespace rwn::platform::windows {
enum class EnrollmentSlot { mac_client, windows_client, windows_host };
std::unique_ptr<core::enrollment::FileEnrollmentJournal> enrollment_journal(
    EnrollmentSlot slot = EnrollmentSlot::mac_client);
// Local isolated fixture directory. Creates only this one directory with a
// protected CurrentUser/SYSTEM DACL. No remote path/store selector is exposed.
std::unique_ptr<core::enrollment::FileEnrollmentJournal> enrollment_journal_fixture(
    const std::filesystem::path&, EnrollmentSlot slot = EnrollmentSlot::mac_client);
// One pairing's journal in a fixed local directory; creates only that
// directory, and its parent must exist. user: a controller pairing
// (windows_client layout) protected for the current user and SYSTEM, as
// today. machine: a host pairing (windows_host layout) whose directory and
// files hold exactly SYSTEM and Administrators with inheritance off; an
// existing directory with any wider access, a non-administrative owner or a
// reparse point anywhere in the path is an error.
std::unique_ptr<core::enrollment::FileEnrollmentJournal> enrollment_journal_at(
    const std::filesystem::path& directory, EnrollmentScope scope);
}

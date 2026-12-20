#pragma once
// Task 6 (R6.3): on upgrade, the preview's v1 Windows LAN host pairing (the
// EnrollmentSlot::windows_host slot, <data>\windows-lan-host) goes: its
// certificates (CurrentUser\MY) and user-scope keys as the slot's own
// records name them (CredentialInstaller::forget, which never deletes a key
// or certificate that existed before the pairing), then the slot directory.
// Nothing else under <data> is read or changed: Mac pairings, other slots,
// connections\default.json and maintenance\trust-renewal.json stay. No path,
// key name or secret is printed or logged.
#include <filesystem>
#include <string>

namespace rwn::app {

enum class PreviewHostCleanup { absent, removed, incomplete };

// <data_root>\windows-lan-host. The default data root uses the production
// journal (enrollment_journal(windows_host)); any other uses a journal of
// that directory with the same protections (tests). Throws when the slot
// is linked or not protected for this user (nothing is removed then).
PreviewHostCleanup retire_preview_host(const std::filesystem::path& data_root);

// `rwn-viewer.exe --retire-preview-host --data-root <absolute path>`: prints
// "preview_host=absent|removed|incomplete|refused"; exit 0 for absent and
// removed, 1 otherwise.
int run_retire_preview_host(const std::wstring& data_root);

// `rwn-viewer.exe --check-installed-runtime` (viewer/installed_runtime_check.cpp).
int check_installed_runtime();

}  // namespace rwn::app

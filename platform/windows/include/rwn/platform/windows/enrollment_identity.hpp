#pragma once
#include "rwn/core/enrollment_identity.hpp"
#include "rwn/platform/windows/enrollment_key.hpp"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
namespace rwn::platform::windows {
// user: CurrentUser\MY with current-user keys (unchanged default). machine:
// LocalMachine\MY with machine-scope keys. Opened for mutation only after
// approval validation. Roots stay in memory.
std::unique_ptr<core::enrollment::IdentityStore> enrollment_identity_store(EnrollmentScope scope = EnrollmentScope::user);
// Explicit locally owned store with current-user keys, for isolated native
// fixtures; never used as a remote-configurable trust/identity store selector.
std::unique_ptr<core::enrollment::IdentityStore> enrollment_identity_store(HCERTSTORE local_store);
}

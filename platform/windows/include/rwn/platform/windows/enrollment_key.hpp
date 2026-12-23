#pragma once
#include "rwn/core/enrollment_key.hpp"
#include "rwn/core/enrollment_pairing.hpp"
#include <string>
namespace rwn::platform::windows {
// user: the current user's CNG software KSP (today's stores and paths).
// machine: the unattended host's machine-scope stores (NCRYPT_MACHINE_KEY_FLAG
// keys, LocalMachine\MY, SYSTEM/Administrators-only directories); needs an
// administrator or SYSTEM.
enum class EnrollmentScope { user, machine };
// Nonexportable P-256 signing keys. Does not create a key until create_new is
// called by the explicit local enrollment controller. Machine scope tries the
// TPM (MS_PLATFORM_CRYPTO_PROVIDER) first for a key that may be there
// (machine_key_may_use_tpm) and falls back to the software KSP, logged once
// per process without key names.
std::unique_ptr<core::enrollment::KeyStore> enrollment_key_store(EnrollmentScope scope = EnrollmentScope::user);
std::unique_ptr<core::enrollment::PairProofVerifier> enrollment_pairing_verifier();
// Whether a new machine-scope key of this purpose may be made in the TPM. Only
// the key that signs this computer's certificates: the app uses that one
// itself. A key that proves who a computer is in a TLS connection is used by
// Windows (Schannel, in LSASS), which refuses every TPM-held key of a server
// (SEC_E_UNKNOWN_CREDENTIALS, System event 36870): nobody could connect.
[[nodiscard]] bool machine_key_may_use_tpm(core::enrollment::KeyPurpose purpose) noexcept;
// The CNG provider that holds this existing key, for binding a certificate to
// it. Throws when the key is absent or present in more than one provider.
std::wstring enrollment_key_provider(const core::enrollment::KeyReference&, EnrollmentScope scope);
}

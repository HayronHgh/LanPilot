#pragma once
#include "rwn/core/enrollment_status.hpp"

namespace rwn::core::enrollment {
// Local native association transaction. Original consent/LPJ2/settings remain
// immutable. Only same-key, issuer-signed, currently native-valid credentials
// may reach this installer; no new key, trust root or desktop grant is created.
class CredentialInstaller final {
public:
    static AssociatedIdentity install(FileEnrollmentJournal&,KeyStore&,IdentityStore&,
        const PairProofVerifier&,Time);
    // Forgets a pairing that is no longer trusted (the host's `remove <id>`):
    // deletes each certificate it installed (the original and any renewal,
    // never one that existed before it) and each key it created. True when
    // none is left; it keeps going past a failure. The journal files are the
    // caller's to delete afterwards.
    static bool forget(FileEnrollmentJournal&,KeyStore&,IdentityStore&,const PairProofVerifier&);
};
}

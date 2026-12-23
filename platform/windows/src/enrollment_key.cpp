#include "rwn/platform/windows/enrollment_key.hpp"
#include "rwn/core/content_hash.hpp"
#include "rwn/core/release_compatibility.hpp"
#include "rwn/platform/windows/update_signature.hpp"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <tbs.h>
#include <algorithm>
#include <charconv>
#include <cstring>
#include <iostream>
#include <mutex>
#include <optional>
#include <stdexcept>

namespace rwn::platform::windows {
namespace {
namespace e=core::enrollment;
void require(bool ok){if(!ok)throw std::runtime_error("protected enrollment key operation failed");}
std::wstring name(const e::KeyReference& reference){const auto s=e::key_reference_name(reference);return {s.begin(),s.end()};}
struct Handle {
    NCRYPT_HANDLE value{};
    ~Handle(){if(value)NCryptFreeObject(value);}
    Handle()=default;Handle(const Handle&)=delete;
};
class Key final:public e::Signer {
public:
    // The TPM provider rejects NCRYPT_SILENT_FLAG on delete; it has no UI.
    explicit Key(NCRYPT_KEY_HANDLE key,DWORD delete_flags=NCRYPT_SILENT_FLAG):key_(key),delete_flags_(delete_flags){
            DWORD policy{},usage{},length{},size{};
            require(NCryptGetProperty(key_,NCRYPT_EXPORT_POLICY_PROPERTY,reinterpret_cast<PBYTE>(&policy),sizeof(policy),&size,0)==ERROR_SUCCESS && size==sizeof(policy) && policy==0);
            require(NCryptGetProperty(key_,NCRYPT_KEY_USAGE_PROPERTY,reinterpret_cast<PBYTE>(&usage),sizeof(usage),&size,0)==ERROR_SUCCESS && size==sizeof(usage) && usage==NCRYPT_ALLOW_SIGNING_FLAG);
            require(NCryptGetProperty(key_,NCRYPT_LENGTH_PROPERTY,reinterpret_cast<PBYTE>(&length),sizeof(length),&size,0)==ERROR_SUCCESS && length==256);
            (void)public_key();
    }
    ~Key(){if(key_)NCryptFreeObject(key_);}
    e::PublicKey public_key()const override {
        std::array<std::byte,sizeof(BCRYPT_ECCKEY_BLOB)+64> data{};DWORD size{};
        require(NCryptExportKey(key_,0,BCRYPT_ECCPUBLIC_BLOB,nullptr,reinterpret_cast<PBYTE>(data.data()),static_cast<DWORD>(data.size()),&size,0)==ERROR_SUCCESS && size==data.size());
        BCRYPT_ECCKEY_BLOB header{};std::memcpy(&header,data.data(),sizeof(header));
        require(header.dwMagic==BCRYPT_ECDSA_PUBLIC_P256_MAGIC && header.cbKey==32);
        e::PublicKey result{};std::copy_n(data.begin()+sizeof(header),64,result.begin());return result;
    }
    bool accepts_public_key(const e::PublicKey& point)const override {
        BCRYPT_ALG_HANDLE algorithm{};
        if(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_ECDSA_P256_ALGORITHM,nullptr,0)<0)return false;
        std::array<std::byte,sizeof(BCRYPT_ECCKEY_BLOB)+64> data{};
        const BCRYPT_ECCKEY_BLOB header{BCRYPT_ECDSA_PUBLIC_P256_MAGIC,32};std::memcpy(data.data(),&header,sizeof(header));
        std::copy(point.begin(),point.end(),data.begin()+sizeof(header));BCRYPT_KEY_HANDLE key{};
        const auto status=BCryptImportKeyPair(algorithm,nullptr,BCRYPT_ECCPUBLIC_BLOB,&key,reinterpret_cast<PUCHAR>(data.data()),static_cast<ULONG>(data.size()),0);
        if(key)BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(algorithm,0);return status>=0;
    }
    e::Bytes sign_sha256(std::span<const std::byte> message)override {
        const auto digest=core::sha256(message);e::Bytes result(64);DWORD size{};
        require(NCryptSignHash(key_,nullptr,reinterpret_cast<PBYTE>(const_cast<std::byte*>(digest.data())),32,reinterpret_cast<PBYTE>(result.data()),64,&size,NCRYPT_SILENT_FLAG)==ERROR_SUCCESS && size==64);
        return core::ecdsa_p256_signature_der(result);
    }
    bool erase(){const auto status=NCryptDeleteKey(key_,delete_flags_);if(status==ERROR_SUCCESS)key_=0;return status==ERROR_SUCCESS;}
private:NCRYPT_KEY_HANDLE key_{};DWORD delete_flags_{};
};
class Store final:public e::KeyStore {
public:
    Store(){require(NCryptOpenStorageProvider(&provider_.value,MS_KEY_STORAGE_PROVIDER,0)==ERROR_SUCCESS);}
    std::unique_ptr<e::Signer> create_new(const e::KeyReference& reference)override {
        const auto label=name(reference);Handle key;
        require(NCryptCreatePersistedKey(provider_.value,&key.value,BCRYPT_ECDSA_P256_ALGORITHM,label.c_str(),0,0)==ERROR_SUCCESS);
        bool finalized=false;
        try {
            DWORD export_policy=0,usage=NCRYPT_ALLOW_SIGNING_FLAG;
            require(NCryptSetProperty(key.value,NCRYPT_EXPORT_POLICY_PROPERTY,reinterpret_cast<PBYTE>(&export_policy),sizeof(export_policy),0)==ERROR_SUCCESS);
            require(NCryptSetProperty(key.value,NCRYPT_KEY_USAGE_PROPERTY,reinterpret_cast<PBYTE>(&usage),sizeof(usage),0)==ERROR_SUCCESS);
            require(NCryptFinalizeKey(key.value,NCRYPT_SILENT_FLAG)==ERROR_SUCCESS);finalized=true;
            auto result=std::make_unique<Key>(key.value);key.value=0;return result;
        }catch(...) {
            if(finalized && key.value && NCryptDeleteKey(key.value,NCRYPT_SILENT_FLAG)==ERROR_SUCCESS)key.value=0;
            throw;
        }
    }
    std::unique_ptr<e::Signer> open(const e::KeyReference& reference)override {
        const auto label=name(reference);Handle key;
        const auto status=NCryptOpenKey(provider_.value,&key.value,label.c_str(),0,NCRYPT_SILENT_FLAG);
        if(status==NTE_BAD_KEYSET || status==NTE_NOT_FOUND)return {};
        require(status==ERROR_SUCCESS);auto result=std::make_unique<Key>(key.value);key.value=0;return result;
    }
    bool remove_if_matches(const e::KeyReference& reference,const e::PublicKey& expected)override {
        auto key=open(reference);if(!key || key->public_key()!=expected)return false;
        return static_cast<Key&>(*key).erase();
    }
private:Handle provider_;
};
std::string hex_status(SECURITY_STATUS status){
    std::array<char,8> text{};
    const auto end=std::to_chars(text.data(),text.data()+text.size(),static_cast<unsigned long>(status),16).ptr;
    return {text.data(),end};
}
// Once per process and without key names: which provider holds host keys is
// useful to an administrator, the names are not.
void log_software_fallback(SECURITY_STATUS status){
    static std::once_flag once;
    std::call_once(once,[status]{
        std::cerr<<"LanPilot host keys: TPM key storage unavailable (status 0x"<<std::hex
                 <<static_cast<unsigned long>(status)<<std::dec<<"); using the software key storage provider\n";
    });
}
// TBS itself reports TBS_E_TPM_NOT_FOUND only when the machine has no TPM.
bool tbs_reports_no_tpm(){
    constexpr auto tbs_tpm_not_found=static_cast<TBS_RESULT>(0x8028400FL); // TBS_E_TPM_NOT_FOUND
    TPM_DEVICE_INFO info{};
    return Tbsi_GetDeviceInfo(sizeof(info),&info)==tbs_tpm_not_found;
}
// Statuses that prove no TPM exists, so no key can be in it. Any other TPM
// failure (not ready, service stopped, access denied) proves nothing.
bool tpm_not_present(SECURITY_STATUS status){
    constexpr auto tbs_tpm_not_found=static_cast<SECURITY_STATUS>(0x8028400FL); // TBS_E_TPM_NOT_FOUND
    if(status==NTE_DEVICE_NOT_FOUND || status==NTE_PROV_DLL_NOT_FOUND || status==NTE_BAD_PROVIDER ||
        status==tbs_tpm_not_found)return true;
    // The TPM provider returns NTE_DEVICE_NOT_READY both on a machine with no
    // TPM (e.g. a VM without a virtual TPM) and for a TPM that exists but is
    // not ready; only TBS confirming the absence makes it a proof.
    return status==NTE_DEVICE_NOT_READY && tbs_reports_no_tpm();
}
// Unattended host keys: NCRYPT_MACHINE_KEY_FLAG in the TPM provider when it
// can create a P-256 key, otherwise in the software KSP. The export policy is
// only ever set to 0 (not exportable). Lookups always consult every provider
// that can hold a key, so open() is null only when every provider reports
// the key absent to this caller.
class MachineStore final:public e::KeyStore {
public:
    MachineStore(){
        require(NCryptOpenStorageProvider(&software_.value,MS_KEY_STORAGE_PROVIDER,0)==ERROR_SUCCESS);
        tpm_status_=NCryptOpenStorageProvider(&tpm_.value,MS_PLATFORM_CRYPTO_PROVIDER,0);
        if(tpm_status_!=ERROR_SUCCESS){
            tpm_.value=0;
            // A TPM that exists but cannot be opened may hold keys.
            if(!tpm_not_present(tpm_status_))
                throw std::runtime_error("protected enrollment key operation failed: TPM key storage unavailable (status 0x"+
                    hex_status(tpm_status_)+")");
            return;
        }
        // The provider can open without a working TPM behind it. Only a TPM
        // that reports its platform type is used for NEW keys; lookups still
        // consult the provider.
        std::array<BYTE,1024> platform{};DWORD size{};
        tpm_status_=NCryptGetProperty(tpm_.value,L"PCP_PLATFORM_TYPE",platform.data(),static_cast<DWORD>(platform.size()),&size,0);
        tpm_usable_=tpm_status_==ERROR_SUCCESS;
    }
    std::unique_ptr<e::Signer> create_new(const e::KeyReference& reference)override {
        const auto label=name(reference);
        // Never create beside an existing key in either provider.
        require(!locate(label));
        std::unique_ptr<e::Signer> created;
        if(machine_key_may_use_tpm(reference.purpose)){
            auto status=tpm_status_;
            if(tpm_usable_ && (status=create_in(tpm_.value,true,label,created))==ERROR_SUCCESS)return created;
            log_software_fallback(status);
        }
        require(create_in(software_.value,false,label,created)==ERROR_SUCCESS);
        return created;
    }
    std::unique_ptr<e::Signer> open(const e::KeyReference& reference)override {
        auto found=locate(name(reference));if(!found)return {};
        return std::move(found->key);
    }
    bool remove_if_matches(const e::KeyReference& reference,const e::PublicKey& expected)override {
        auto key=open(reference);if(!key || key->public_key()!=expected)return false;
        return static_cast<Key&>(*key).erase();
    }
    std::wstring provider(const e::KeyReference& reference){
        const auto found=locate(name(reference));require(found.has_value());
        return found->tpm?MS_PLATFORM_CRYPTO_PROVIDER:MS_KEY_STORAGE_PROVIDER;
    }
private:
    struct Located{std::unique_ptr<Key> key;bool tpm{};};
    // Absent in both providers: nullopt. In both: an error, not a choice.
    std::optional<Located> locate(const std::wstring& label){
        std::optional<Located> found;
        if(tpm_.value)if(auto key=open_in(tpm_.value,true,label))found=Located{std::move(key),true};
        if(auto key=open_in(software_.value,false,label)){require(!found);found=Located{std::move(key),false};}
        return found;
    }
    std::unique_ptr<Key> open_in(NCRYPT_PROV_HANDLE provider,bool tpm,const std::wstring& label){
        Handle key;
        const auto status=NCryptOpenKey(provider,&key.value,label.c_str(),0,NCRYPT_MACHINE_KEY_FLAG|NCRYPT_SILENT_FLAG);
        if(status==NTE_BAD_KEYSET || status==NTE_NOT_FOUND)return {};
        if(tpm && tpm_not_present(status))return {};
        require(status==ERROR_SUCCESS);
        DWORD type{},size{};
        require(NCryptGetProperty(key.value,NCRYPT_KEY_TYPE_PROPERTY,reinterpret_cast<PBYTE>(&type),sizeof(type),&size,0)==ERROR_SUCCESS &&
            size==sizeof(type) && (type&NCRYPT_MACHINE_KEY_FLAG)!=0);
        auto result=std::make_unique<Key>(key.value,tpm?0:NCRYPT_SILENT_FLAG);key.value=0;return result;
    }
    // Returns the native failure status. A key that was finalized but then
    // fails validation is deleted before reporting failure; if it cannot be
    // deleted this throws, so no second key is created in another provider.
    SECURITY_STATUS create_in(NCRYPT_PROV_HANDLE provider,bool tpm,const std::wstring& label,std::unique_ptr<e::Signer>& out){
        {
            Handle key;
            auto status=NCryptCreatePersistedKey(provider,&key.value,BCRYPT_ECDSA_P256_ALGORITHM,label.c_str(),0,NCRYPT_MACHINE_KEY_FLAG);
            if(status!=ERROR_SUCCESS)return status;
            DWORD export_policy=0,usage=NCRYPT_ALLOW_SIGNING_FLAG;
            status=NCryptSetProperty(key.value,NCRYPT_EXPORT_POLICY_PROPERTY,reinterpret_cast<PBYTE>(&export_policy),sizeof(export_policy),0);
            if(status==ERROR_SUCCESS)status=NCryptSetProperty(key.value,NCRYPT_KEY_USAGE_PROPERTY,reinterpret_cast<PBYTE>(&usage),sizeof(usage),0);
            // Nothing is persisted before a successful finalize.
            if(status==ERROR_SUCCESS)status=NCryptFinalizeKey(key.value,NCRYPT_SILENT_FLAG);
            if(status!=ERROR_SUCCESS)return status;
        }
        // Validate through a fresh handle: the TPM provider reports the key
        // length only once the key is reopened.
        std::unique_ptr<Key> key;
        try{key=open_in(provider,tpm,label);}catch(const std::runtime_error&){}
        if(key){out=std::move(key);return ERROR_SUCCESS;}
        Handle stale;
        const auto opened=NCryptOpenKey(provider,&stale.value,label.c_str(),0,NCRYPT_MACHINE_KEY_FLAG|NCRYPT_SILENT_FLAG);
        if(opened==NTE_BAD_KEYSET || opened==NTE_NOT_FOUND)return NTE_BAD_KEY;
        require(opened==ERROR_SUCCESS && NCryptDeleteKey(stale.value,tpm?0:NCRYPT_SILENT_FLAG)==ERROR_SUCCESS);
        stale.value=0;  // NCryptDeleteKey freed the handle.
        return NTE_BAD_KEY;
    }
    Handle software_,tpm_;SECURITY_STATUS tpm_status_{};bool tpm_usable_{};
};
class ProofVerifier final:public e::PairProofVerifier {
public:
    bool verify(const e::PublicKey& key,std::span<const std::byte> message,std::span<const std::byte> signature)const override {
        if(message.empty() || message.size()>512)return false;
        try {const auto raw=e::pairing_signature_raw(signature);return CngEcdsaP256UpdateVerifier(key).verify(message,raw);}
        catch(...){return false;}
    }
};
}
std::unique_ptr<core::enrollment::KeyStore> enrollment_key_store(EnrollmentScope scope){
    if(scope==EnrollmentScope::machine)return std::make_unique<MachineStore>();
    return std::make_unique<Store>();
}
std::unique_ptr<core::enrollment::PairProofVerifier> enrollment_pairing_verifier(){return std::make_unique<ProofVerifier>();}
bool machine_key_may_use_tpm(const core::enrollment::KeyPurpose purpose)noexcept{
    return purpose==core::enrollment::KeyPurpose::authority;
}
std::wstring enrollment_key_provider(const core::enrollment::KeyReference& reference,EnrollmentScope scope){
    if(scope==EnrollmentScope::machine)return MachineStore().provider(reference);
    require(Store().open(reference)!=nullptr);
    return MS_KEY_STORAGE_PROVIDER;
}
}

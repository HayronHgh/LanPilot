#include "rwn/platform/windows/enrollment_journal.hpp"
#include "rwn/platform/windows/host_paths.hpp"
#include "rwn/core/enrollment_configuration.hpp"
#include "rwn/core/enrollment_status.hpp"
#include "rwn/transport/tls_byte_channel.hpp"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <algorithm>
#include <source_location>
#include <thread>

namespace rwn::platform::windows {
namespace {
namespace e=core::enrollment;
// Where it stopped and Windows' last error, for the debug log; never a path.
[[noreturn]]void fail(const std::source_location at=std::source_location::current()){
    const auto error=GetLastError();
    throw std::runtime_error("protected enrollment journal unavailable (at "+std::to_string(at.line())+", last error "+std::to_string(error)+")");}
struct Handle {
    HANDLE value{INVALID_HANDLE_VALUE};explicit Handle(HANDLE h=INVALID_HANDLE_VALUE):value(h){}~Handle(){if(value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
    Handle(const Handle&)=delete;Handle& operator=(const Handle&)=delete;
    Handle(Handle&& o)noexcept:value(o.value){o.value=INVALID_HANDLE_VALUE;}
    HANDLE release()noexcept{const auto h=value;value=INVALID_HANDLE_VALUE;return h;}
};
// A scanner or a backup that has just noticed a file has it open for moments,
// and nobody else can have it to themselves, replace or remove it then.
template<class Attempt>bool briefly(Attempt attempt,const bool also_denied){
    const auto until=GetTickCount64()+2000;
    for(;;){
        if(attempt())return true;
        const auto error=GetLastError();
        if((error!=ERROR_SHARING_VIOLATION && !(also_denied && error==ERROR_ACCESS_DENIED)) || GetTickCount64()>=until){SetLastError(error);return false;}
        Sleep(10);
    }
}
bool move_file(const std::filesystem::path& from,const std::filesystem::path& to,const DWORD flags){return briefly([&]{return MoveFileExW(from.c_str(),to.c_str(),flags)!=FALSE;},true);}
bool delete_file(const std::filesystem::path& p){return briefly([&]{return DeleteFileW(p.c_str())!=FALSE;},true);}
struct Local {void* value{};~Local(){if(value)LocalFree(value);}};
// User scope: the current user and SYSTEM (today's protection). Machine
// scope: exactly SYSTEM and Administrators, checked by the host storage rules.
struct User {
    std::vector<std::byte> token;PSID sid{};PSECURITY_DESCRIPTOR security{},directory_security{};bool machine{};
    explicit User(EnrollmentScope scope=EnrollmentScope::user):machine(scope==EnrollmentScope::machine){
        if(machine){
            if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(detail::protected_object_sddl(false).c_str(),SDDL_REVISION_1,&security,nullptr) ||
               !ConvertStringSecurityDescriptorToSecurityDescriptorW(detail::protected_object_sddl(true).c_str(),SDDL_REVISION_1,&directory_security,nullptr))fail();
            return;
        }
        HANDLE raw{};if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&raw))fail();Handle h(raw);DWORD size{};
        GetTokenInformation(raw,TokenUser,nullptr,0,&size);if(size<sizeof(TOKEN_USER) || size>65536)fail();token.resize(size);
        if(!GetTokenInformation(raw,TokenUser,token.data(),size,&size))fail();
        sid=reinterpret_cast<TOKEN_USER*>(token.data())->User.Sid;
        LPWSTR text{};if(!ConvertSidToStringSidW(sid,&text))fail();Local owner{text};
        std::wstring sddl=L"O:";sddl+=text;sddl+=L"D:P(A;;FA;;;";sddl+=text;sddl+=L")(A;;FA;;;SY)";
        if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(),SDDL_REVISION_1,&security,nullptr))fail();}
    ~User(){if(security)LocalFree(security);if(directory_security)LocalFree(directory_security);}
    User(const User&)=delete;User& operator=(const User&)=delete;
    SECURITY_ATTRIBUTES attributes(){return {sizeof(SECURITY_ATTRIBUTES),security,FALSE};}
    SECURITY_ATTRIBUTES directory_attributes(){return {sizeof(SECURITY_ATTRIBUTES),machine?directory_security:security,FALSE};}
    void check(HANDLE handle,bool directory,bool private_object,const std::source_location at=std::source_location::current()){
        if(machine){if(!private_object)fail(at);detail::verify_protected_object(handle,directory);return;}
        BY_HANDLE_FILE_INFORMATION info{};if(handle==INVALID_HANDLE_VALUE || !GetFileInformationByHandle(handle,&info) ||
            (info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) || ((info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0)!=directory || (!directory && info.nNumberOfLinks!=1))fail(at);
        PSID owner{};PACL acl{};PSECURITY_DESCRIPTOR raw{};
        if(GetSecurityInfo(handle,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&acl,nullptr,&raw)!=ERROR_SUCCESS)fail(at);
        Local sd{raw};
        if(!owner || !EqualSid(owner,sid) || !acl)fail(at);
        SECURITY_DESCRIPTOR_CONTROL control{};DWORD revision{};if(!GetSecurityDescriptorControl(raw,&control,&revision) || (private_object && !(control&SE_DACL_PROTECTED)))fail(at);
        std::array<std::byte,SECURITY_MAX_SID_SIZE> system{},admin{};DWORD s=static_cast<DWORD>(system.size()),a=static_cast<DWORD>(admin.size());
        if(!CreateWellKnownSid(WinLocalSystemSid,nullptr,system.data(),&s) || !CreateWellKnownSid(WinBuiltinAdministratorsSid,nullptr,admin.data(),&a))fail(at);
        for(DWORD i=0;i<acl->AceCount;++i){void* raw_ace{};if(!GetAce(acl,i,&raw_ace))fail(at);auto* header=static_cast<ACE_HEADER*>(raw_ace);
            if(header->AceFlags&INHERIT_ONLY_ACE)continue;
            if(header->AceType==ACCESS_DENIED_ACE_TYPE)continue;
            if(header->AceType!=ACCESS_ALLOWED_ACE_TYPE)fail(at);
            auto* ace=static_cast<ACCESS_ALLOWED_ACE*>(raw_ace);auto* granted=&ace->SidStart;
            if(EqualSid(granted,sid) || EqualSid(granted,system.data()) || (!private_object && EqualSid(granted,admin.data())))continue;
            const DWORD unsafe=private_object?0xffffffffU:(FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_EA|FILE_WRITE_ATTRIBUTES|DELETE|WRITE_DAC|WRITE_OWNER|GENERIC_WRITE|GENERIC_ALL|FILE_DELETE_CHILD);
            if(ace->Mask&unsafe)fail(at);
        }
    }
};
bool exists_local(const std::filesystem::path& p){const auto a=GetFileAttributesW(p.c_str());if(a!=INVALID_FILE_ATTRIBUTES)return true;const auto error=GetLastError();if(error!=ERROR_FILE_NOT_FOUND && error!=ERROR_PATH_NOT_FOUND)fail();return false;}
std::wstring hex(const core::Sha256Digest& hash){std::wstring s;for(auto x:hash){const auto n=std::to_integer<unsigned>(x);s+=L"0123456789abcdef"[n>>4];s+=L"0123456789abcdef"[n&15];}return s;}
std::string utf8(const std::filesystem::path& path){const auto& w=path.native();if(w.empty() || w.size()>32768)fail();
    const auto size=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,w.data(),static_cast<int>(w.size()),nullptr,0,nullptr,nullptr);if(size<=0)fail();std::string text(static_cast<std::size_t>(size),'\0');
    if(WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,w.data(),static_cast<int>(w.size()),text.data(),size,nullptr,nullptr)!=size)fail();
    return text;}
class Journal final:public e::FileEnrollmentJournal {
public:
    Journal(std::filesystem::path root,std::filesystem::path operation={},std::filesystem::path product={},
            EnrollmentSlot slot=EnrollmentSlot::mac_client,EnrollmentScope scope=EnrollmentScope::user)
        :user_(scope),root_(std::move(root)),product_(product.empty()?root_:std::move(product)),slot_(slot){
        if(!root_.is_absolute() || root_!=root_.lexically_normal() || root_.wstring().starts_with(L"\\\\"))fail();
        if(product_!=root_ && product_!=root_.parent_path())fail();
        // Pin all ancestors against rename; reject every junction/symlink.
        auto current=root_.root_path();for(const auto& part:root_.relative_path()){
            if(part==L"." || part==L".." || part.empty())fail();
            current/=part;
            if(current==root_){auto sa=user_.directory_attributes();if(!CreateDirectoryW(current.c_str(),&sa) && GetLastError()!=ERROR_ALREADY_EXISTS)fail();}
            Handle h(CreateFileW(current.c_str(),FILE_READ_ATTRIBUTES|READ_CONTROL,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
            BY_HANDLE_FILE_INFORMATION info{};if(h.value==INVALID_HANDLE_VALUE || !GetFileInformationByHandle(h.value,&info) || (info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) || !(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))fail();
            if(current==root_)user_.check(h.value,true,true);
            parents_.push_back(std::move(h));
        }
        if(!operation.empty())lock(operation,false);
        lock(root_/L"owner.lock",true);
        const auto staging=root_/L".enrollment.next";
        if(exists_local(staging)){auto stale=open(staging,GENERIC_READ,OPEN_EXISTING,0);user_.check(stale.value,false,true);
            LARGE_INTEGER size{};if(!GetFileSizeEx(stale.value,&size) || size.QuadPart<0 || size.QuadPart>static_cast<LONGLONG>(e::enrollment_storage_cap))fail();
            // Scope-close before deleting a validated interrupted staging file.
        }
        if(exists_local(staging) && !delete_file(staging))fail();
    }
private:
    Handle directory(const std::filesystem::path& path,bool private_object){auto sa=user_.directory_attributes();if(!CreateDirectoryW(path.c_str(),&sa) && GetLastError()!=ERROR_ALREADY_EXISTS)fail();
        Handle h(CreateFileW(path.c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));user_.check(h.value,true,private_object);return h;}
    std::optional<e::Bytes> read_file(const std::filesystem::path& path,std::size_t cap){
        if(!exists_local(path))return {};
        auto h=open(path,GENERIC_READ,OPEN_EXISTING,0);user_.check(h.value,false,true);LARGE_INTEGER size{};
        if(!GetFileSizeEx(h.value,&size) || size.QuadPart<=0 || size.QuadPart>static_cast<LONGLONG>(cap))fail();
        e::Bytes bytes(static_cast<std::size_t>(size.QuadPart));DWORD n{};
        if(!ReadFile(h.value,bytes.data(),static_cast<DWORD>(bytes.size()),&n,nullptr) || n!=bytes.size())fail();
        char extra{};if(!ReadFile(h.value,&extra,1,&n,nullptr) || n!=0)fail();return bytes;
    }
    void create_file(const std::filesystem::path& path,std::span<const std::byte> bytes,std::size_t cap){
        if(bytes.empty() || bytes.size()>cap)fail();
        if(const auto old=read_file(path,cap)){if(!std::ranges::equal(*old,bytes))fail();return;}
        auto staging=path;staging+=L".enrollment-next";
        if(exists_local(staging)){{auto h=open(staging,GENERIC_READ,OPEN_EXISTING,0);user_.check(h.value,false,true);LARGE_INTEGER size{};
            if(!GetFileSizeEx(h.value,&size) || size.QuadPart<0 || size.QuadPart>static_cast<LONGLONG>(cap))fail();}if(!delete_file(staging))fail();}
        {auto h=open(staging,GENERIC_WRITE,CREATE_NEW,FILE_FLAG_WRITE_THROUGH);user_.check(h.value,false,true);DWORD n{};
            if(!WriteFile(h.value,bytes.data(),static_cast<DWORD>(bytes.size()),&n,nullptr) || n!=bytes.size() || !FlushFileBuffers(h.value))fail();}
        if(!move_file(staging,path,MOVEFILE_WRITE_THROUGH))fail();
    }
    std::filesystem::path profile_path()const{
        if(slot_==EnrollmentSlot::windows_client)return root_/L"connection.json";
        if(slot_==EnrollmentSlot::windows_host)return root_/L"host.json";
        return product_/L"connections"/L"default.json";
    }
    std::filesystem::path trust_root()const{
        if(slot_!=EnrollmentSlot::mac_client)return root_/L"trust";
        return product_/L"identity"/L"enrolled-v1";
    }
    e::EnrollmentConfigurationLayout configuration_layout(const core::Sha256Digest& g)override{
        using Kind=e::EnrollmentConfigurationLayout::Kind;
        const auto kind=slot_==EnrollmentSlot::windows_host?Kind::windows_lan_host:
                        slot_==EnrollmentSlot::windows_client?Kind::windows_lan_client:Kind::windows_client;
        return {kind,utf8(profile_path()),utf8(trust_root()/hex(g))};
    }
    bool publish_configuration(const core::Sha256Digest& g,const std::array<e::Bytes,6>& objects,std::span<const std::byte> profile)override{
        if(profile.empty() || profile.size()>16384)fail();
        std::optional<Handle> connections,identity;
        if(slot_==EnrollmentSlot::mac_client){
            connections.emplace(directory(product_/L"connections",false));
            identity.emplace(directory(product_/L"identity",false));
        }
        const auto config=profile_path();
        const auto old=read_file(config,16384);if(old && !std::ranges::equal(*old,profile))fail();
        const auto trust=trust_root();
        const auto resources=trust/hex(g);
        auto enrolled=directory(trust,true),target=directory(resources,true);
        for(std::size_t i=0;i<objects.size();++i)create_file(resources/e::enrollment_resource_names[i],objects[i],65536);
        create_file(config,profile,16384);return !old.has_value();
    }
    Handle open(const std::filesystem::path& p,DWORD access,DWORD disposition,DWORD flags){Handle h;
        (void)briefly([&]{h.value=open_now(p,access,disposition,flags).release();return h.value!=INVALID_HANDLE_VALUE;},false);return h;}
    Handle open_now(const std::filesystem::path& p,DWORD access,DWORD disposition,DWORD flags){auto sa=user_.attributes();
        return Handle(CreateFileW(p.c_str(),access|READ_CONTROL,0,&sa,disposition,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT|flags,nullptr));}
    void lock(const std::filesystem::path& p,bool private_object){auto h=open_now(p,GENERIC_READ|GENERIC_WRITE,OPEN_ALWAYS,0);
        if(h.value==INVALID_HANDLE_VALUE && GetLastError()==ERROR_SHARING_VIOLATION)throw EnrollmentJournalInUse("the pairing's files are in use by another LanPilot program");
        user_.check(h.value,false,private_object);leases_.push_back(std::move(h));}
    std::optional<e::Bytes> read_record()override{
        auto p=root_/L"enrollment.pending";if(!exists_local(p))return {};auto h=open(p,GENERIC_READ,OPEN_EXISTING,0);user_.check(h.value,false,true);LARGE_INTEGER size{};
        if(!GetFileSizeEx(h.value,&size) || size.QuadPart<=0 || size.QuadPart>static_cast<LONGLONG>(e::enrollment_storage_cap))fail();
        e::Bytes bytes(static_cast<std::size_t>(size.QuadPart));DWORD read{};
        if(!ReadFile(h.value,bytes.data(),static_cast<DWORD>(bytes.size()),&read,nullptr) || read!=bytes.size())fail();
        char extra{};if(!ReadFile(h.value,&extra,1,&read,nullptr) || read!=0)fail();return bytes;
    }
    void replace_record(std::span<const std::byte> bytes)override{
        const auto stage=root_/L".enrollment.next",target=root_/L"enrollment.pending";
        {auto h=open(stage,GENERIC_WRITE,CREATE_NEW,FILE_FLAG_WRITE_THROUGH);user_.check(h.value,false,true);DWORD written{};
            if(!WriteFile(h.value,bytes.data(),static_cast<DWORD>(bytes.size()),&written,nullptr) || written!=bytes.size() || !FlushFileBuffers(h.value))fail();}
        if(!move_file(stage,target,MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH))fail();
    }
    void remove_record()override{if(!delete_file(root_/L"enrollment.pending"))fail();}
    std::optional<e::Bytes> read_status()override{return read_file(root_/L"revocation.current",e::status_wire_cap);}
    std::optional<e::Bytes> read_credential(bool retired)override{return read_file(root_/(retired?L"credential.retired":L"credential.current"),e::enrollment_record_cap);}
    void store_credential(bool retired,std::span<const std::byte> bytes)override{
        if(bytes.empty() || bytes.size()>e::enrollment_record_cap)fail();
        (void)read_credential(retired);
        const auto target=root_/(retired?L"credential.retired":L"credential.current");auto stage=target;stage+=L".next";
        if(exists_local(stage)){{auto h=open(stage,GENERIC_READ,OPEN_EXISTING,0);user_.check(h.value,false,true);LARGE_INTEGER size{};
            if(!GetFileSizeEx(h.value,&size) || size.QuadPart<0 || size.QuadPart>static_cast<LONGLONG>(e::enrollment_record_cap))fail();}if(!delete_file(stage))fail();}
        {auto h=open(stage,GENERIC_WRITE,CREATE_NEW,FILE_FLAG_WRITE_THROUGH);user_.check(h.value,false,true);DWORD n{};
            if(!WriteFile(h.value,bytes.data(),static_cast<DWORD>(bytes.size()),&n,nullptr) || n!=bytes.size() || !FlushFileBuffers(h.value))fail();}
        if(!move_file(stage,target,MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH))fail();
    }
    void clear_credential(bool retired)override{
        if(!read_credential(retired) || !delete_file(root_/(retired?L"credential.retired":L"credential.current")))fail();
    }
    void store_status(std::span<const std::byte> bytes)override{
        if(bytes.empty() || bytes.size()>e::status_wire_cap)fail();
        (void)read_status();const auto stage=root_/L".revocation.next";
        if(exists_local(stage)){{auto h=open(stage,GENERIC_READ,OPEN_EXISTING,0);user_.check(h.value,false,true);LARGE_INTEGER size{};
            if(!GetFileSizeEx(h.value,&size) || size.QuadPart<0 || size.QuadPart>static_cast<LONGLONG>(e::status_wire_cap))fail();}
            if(!delete_file(stage))fail();}
        {auto h=open(stage,GENERIC_WRITE,CREATE_NEW,FILE_FLAG_WRITE_THROUGH);user_.check(h.value,false,true);DWORD n{};
            if(!WriteFile(h.value,bytes.data(),static_cast<DWORD>(bytes.size()),&n,nullptr) || n!=bytes.size() || !FlushFileBuffers(h.value))fail();}
        if(!move_file(stage,root_/L"revocation.current",MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH))fail();
    }
    std::optional<e::Bytes> read_abort(const std::array<std::byte,32>& round)override{
        const auto path=root_/L"aborted";if(!exists_local(path))return {};
        Handle pinned(CreateFileW(path.c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        user_.check(pinned.value,true,true);return read_file(path/(hex(round)+L".lpj"),e::enrollment_storage_cap);
    }
    void store_abort(const std::array<std::byte,32>& round,std::span<const std::byte> bytes)override{
        const auto path=root_/L"aborted";auto pinned=directory(path,true);std::size_t count{};
        WIN32_FIND_DATAW data{};const auto finder=FindFirstFileW((path/L"*").c_str(),&data);
        if(finder==INVALID_HANDLE_VALUE && GetLastError()!=ERROR_FILE_NOT_FOUND)fail();
        struct CloseFind{HANDLE h;~CloseFind(){if(h!=INVALID_HANDLE_VALUE)FindClose(h);}} close{finder};
        if(finder!=INVALID_HANDLE_VALUE){do {const std::wstring name(data.cFileName);if(name==L"." || name==L"..")continue;
            const auto current=hex(round)+L".lpj.enrollment-next";if(name==current)continue;
            if(name.size()!=68 || name.substr(64)!=L".lpj" || name.substr(0,64).find_first_not_of(L"0123456789abcdef")!=std::wstring::npos)fail();
            if(++count>e::enrollment_abort_history_cap)fail();
        }while(FindNextFileW(finder,&data));if(GetLastError()!=ERROR_NO_MORE_FILES)fail();}
        const auto target=path/(hex(round)+L".lpj");if(!exists_local(target) && count>=e::enrollment_abort_history_cap)fail();
        create_file(target,bytes,e::enrollment_storage_cap);
    }
    User user_;std::filesystem::path root_,product_;EnrollmentSlot slot_;std::vector<Handle> parents_,leases_;
};
template<class Open>auto when_free(Open open_now,const core::CancellationToken stop,const std::chrono::milliseconds limit){
    using Interrupted=transport::TlsTransportInterrupted;
    const auto deadline=std::chrono::steady_clock::now()+limit;
    for(;;){
        if(stop.stop_requested())throw Interrupted(Interrupted::Reason::cancelled,"the wait for the pairing's files was cancelled");
        try{return open_now();}catch(const EnrollmentJournalInUse& error){
            if(std::chrono::steady_clock::now()>=deadline)throw Interrupted(Interrupted::Reason::unavailable,error.what());}
        std::this_thread::sleep_for(std::chrono::milliseconds{50});
    }
}
}
std::unique_ptr<core::enrollment::FileEnrollmentJournal> enrollment_journal_fixture(
    const std::filesystem::path& root,EnrollmentSlot slot){
    return std::make_unique<Journal>(root,std::filesystem::path{},std::filesystem::path{},slot);
}
std::unique_ptr<core::enrollment::FileEnrollmentJournal> enrollment_journal_at(
    const std::filesystem::path& directory,EnrollmentScope scope){
    // A machine-scope journal is a host pairing; a user-scope one is the
    // controller side of a pairing.
    const auto slot=scope==EnrollmentScope::machine?EnrollmentSlot::windows_host:EnrollmentSlot::windows_client;
    return std::make_unique<Journal>(directory,std::filesystem::path{},std::filesystem::path{},slot,scope);
}
std::unique_ptr<core::enrollment::FileEnrollmentJournal> enrollment_journal(EnrollmentSlot slot){
    PWSTR raw{};if(SHGetKnownFolderPath(FOLDERID_LocalAppData,0,nullptr,&raw)!=S_OK || !raw)fail();const std::filesystem::path local(raw);CoTaskMemFree(raw);
    // Installer supplies the product/maintenance parents. Reuse its operation
    // lease; activation must borrow this lease rather than recursively acquire.
    const auto product=local/L"LanPilot",maintenance=product/L"maintenance";
    if(slot!=EnrollmentSlot::mac_client){
        User user;
        auto sa=user.attributes();
        if(!CreateDirectoryW(product.c_str(),&sa) && GetLastError()!=ERROR_ALREADY_EXISTS)fail();
        Handle pinned(CreateFileW(product.c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
            nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        user.check(pinned.value,true,false);
        const auto directory=slot==EnrollmentSlot::windows_host?L"windows-lan-host":L"windows-lan-client";
        return std::make_unique<Journal>(product/directory,std::filesystem::path{},product,slot);
    }
    User user;for(const auto& path:{product,maintenance}){Handle h(CreateFileW(path.c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));user.check(h.value,true,false);}
    return std::make_unique<Journal>(product/L"enrollment",maintenance/L"program-update.lock",product);
}
std::unique_ptr<core::enrollment::FileEnrollmentJournal> enrollment_journal_when_free(
    const EnrollmentSlot slot,const core::CancellationToken stop,const std::chrono::milliseconds limit){
    return when_free([&]{return enrollment_journal(slot);},stop,limit);
}
std::unique_ptr<core::enrollment::FileEnrollmentJournal> enrollment_journal_when_free(
    const std::filesystem::path& directory,const EnrollmentScope scope,const core::CancellationToken stop,
    const std::chrono::milliseconds limit){
    return when_free([&]{return enrollment_journal_at(directory,scope);},stop,limit);
}
}

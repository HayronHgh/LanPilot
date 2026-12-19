#include "rwn/platform/windows/host_paths.hpp"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>
#include <shlobj.h>
#include <optional>
#include <stdexcept>
#include <vector>

namespace rwn::platform::windows {
namespace {
// Messages name the failed rule, never a path.
[[noreturn]] void fail(const char* reason){throw std::runtime_error(std::string("host storage ")+reason);}
[[noreturn]] void malformed(){throw std::runtime_error("host device id file is malformed");}
constexpr std::size_t device_id_characters=32;
struct Handle {
    HANDLE value{INVALID_HANDLE_VALUE};explicit Handle(HANDLE h=INVALID_HANDLE_VALUE):value(h){}
    ~Handle(){if(value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
    Handle(const Handle&)=delete;Handle& operator=(const Handle&)=delete;
    Handle(Handle&& o)noexcept:value(o.value){o.value=INVALID_HANDLE_VALUE;}
};
struct Local {void* value{};~Local(){if(value)LocalFree(value);}};
struct Protected {
    PSECURITY_DESCRIPTOR value{};
    explicit Protected(bool directory){
        if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(detail::protected_object_sddl(directory).c_str(),SDDL_REVISION_1,&value,nullptr))fail("unavailable");
    }
    ~Protected(){if(value)LocalFree(value);}
    Protected(const Protected&)=delete;Protected& operator=(const Protected&)=delete;
    SECURITY_ATTRIBUTES attributes()const{return {sizeof(SECURITY_ATTRIBUTES),value,FALSE};}
};
struct Sid {
    std::array<std::byte,SECURITY_MAX_SID_SIZE> value{};
    explicit Sid(WELL_KNOWN_SID_TYPE type){DWORD size=static_cast<DWORD>(value.size());if(!CreateWellKnownSid(type,nullptr,value.data(),&size))fail("unavailable");}
    bool equals(PSID other)const{return other && EqualSid(other,const_cast<std::byte*>(value.data()));}
};
// Local fixed-drive style paths only: absolute, normal, no UNC or device
// prefix, no "." or ".." parts.
void require_local(const std::filesystem::path& path){
    if(!path.is_absolute() || path!=path.lexically_normal() || path.native().starts_with(L"\\\\") || !path.has_relative_path())fail("unavailable");
    for(const auto& part:path.relative_path())if(part.empty() || part==L"." || part==L"..")fail("unavailable");
}
// Opens the object itself, not what a reparse point names. No
// FILE_SHARE_DELETE: the object cannot be renamed while the handle is held.
Handle open_directory(const std::filesystem::path& path){
    return Handle(CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES|READ_CONTROL,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,
        OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
}
void require_plain(HANDLE handle,bool directory){
    BY_HANDLE_FILE_INFORMATION info{};
    if(handle==INVALID_HANDLE_VALUE || !GetFileInformationByHandle(handle,&info))fail("unavailable");
    if(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)fail("path contains a reparse point");
    if(((info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0)!=directory || (!directory && info.nNumberOfLinks!=1))fail("unavailable");
}
std::optional<std::string> read_device_id(const std::filesystem::path& file){
    Handle h(CreateFileW(file.c_str(),GENERIC_READ|READ_CONTROL,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    if(h.value==INVALID_HANDLE_VALUE){if(GetLastError()==ERROR_FILE_NOT_FOUND)return {};fail("unavailable");}
    detail::verify_protected_object(h.value,false);
    LARGE_INTEGER size{};if(!GetFileSizeEx(h.value,&size))fail("unavailable");
    if(size.QuadPart!=static_cast<LONGLONG>(device_id_characters))malformed();
    // One byte more than allowed, so growth after the size check is caught.
    std::array<std::byte,device_id_characters+1> bytes{};DWORD read{};
    if(!ReadFile(h.value,bytes.data(),static_cast<DWORD>(bytes.size()),&read,nullptr))fail("unavailable");
    return detail::parse_host_device_id(std::span<const std::byte>(bytes.data(),read));
}
}

namespace detail {
std::wstring protected_object_sddl(bool directory){
    // Owner Administrators; protected DACL (no inheritance from the parent)
    // with full control for SYSTEM and Administrators only. Directory ACEs
    // are inherited by files created inside without explicit security.
    return directory?L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)":L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
}

void verify_protected_object(void* handle,bool directory){
    require_plain(handle,directory);
    PSID owner{};PACL dacl{};PSECURITY_DESCRIPTOR raw{};
    if(GetSecurityInfo(handle,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&dacl,nullptr,&raw)!=ERROR_SUCCESS)fail("unavailable");
    Local held{raw};
    SECURITY_DESCRIPTOR_CONTROL control{};DWORD revision{};
    if(!GetSecurityDescriptorControl(raw,&control,&revision))fail("unavailable");
    // A missing DACL grants everyone everything; an unprotected one takes
    // whatever the parent passes down.
    if(!dacl || !(control&SE_DACL_PROTECTED))fail("grants access beyond SYSTEM and Administrators");
    const Sid system(WinLocalSystemSid),administrators(WinBuiltinAdministratorsSid);
    for(DWORD i=0;i<dacl->AceCount;++i){
        void* entry{};if(!GetAce(dacl,i,&entry))fail("unavailable");
        const auto* header=static_cast<const ACE_HEADER*>(entry);
        if(header->AceType==ACCESS_DENIED_ACE_TYPE)continue;
        // Inherit-only allow ACEs count too: they would grant on children.
        if(header->AceType!=ACCESS_ALLOWED_ACE_TYPE)fail("grants access beyond SYSTEM and Administrators");
        auto* granted=&static_cast<ACCESS_ALLOWED_ACE*>(entry)->SidStart;
        if(!system.equals(granted) && !administrators.equals(granted))fail("grants access beyond SYSTEM and Administrators");
    }
    // An owner can always rewrite the DACL, so a standard user's directory
    // with the right DACL is still not protected.
    if(!system.equals(owner) && !administrators.equals(owner))fail("owner is not SYSTEM or Administrators");
}

void ensure_protected_directory(const std::filesystem::path& path){
    require_local(path);
    std::vector<Handle> pinned;
    auto current=path.root_path();
    for(const auto& part:path.relative_path()){
        current/=part;
        const bool last=current==path;
        if(last){
            const Protected security(true);auto sa=security.attributes();
            if(!CreateDirectoryW(current.c_str(),&sa) && GetLastError()!=ERROR_ALREADY_EXISTS)fail("unavailable");
        }
        auto h=open_directory(current);
        if(last)verify_protected_object(h.value,true);else require_plain(h.value,true);
        pinned.push_back(std::move(h));
    }
}

std::string format_host_device_id(const std::array<std::byte,16>& bytes){
    std::string text;text.reserve(device_id_characters);
    for(const auto b:bytes){const auto n=std::to_integer<unsigned>(b);text+="0123456789abcdef"[n>>4];text+="0123456789abcdef"[n&15];}
    return text;
}

std::string parse_host_device_id(std::span<const std::byte> bytes){
    if(bytes.size()!=device_id_characters)malformed();
    std::string text;text.reserve(device_id_characters);
    for(const auto b:bytes){
        const auto c=static_cast<char>(std::to_integer<unsigned char>(b));
        if(!((c>='0' && c<='9') || (c>='a' && c<='f')))malformed();
        text+=c;
    }
    return text;
}

std::string host_device_id_in(const std::filesystem::path& directory){
    require_local(directory);
    auto pinned=open_directory(directory);verify_protected_object(pinned.value,true);
    const auto file=directory/L"device-id";
    if(auto existing=read_device_id(file))return *existing;
    std::array<std::byte,16> random{};
    if(BCryptGenRandom(nullptr,reinterpret_cast<PUCHAR>(random.data()),static_cast<ULONG>(random.size()),BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0)fail("unavailable");
    const auto text=format_host_device_id(random);
    // Write a complete staging file, then move it into place without
    // replacing: device-id is either absent or whole, and a concurrent
    // creator's value wins over ours.
    const auto staging=directory/L"device-id.new";
    if(!DeleteFileW(staging.c_str()) && GetLastError()!=ERROR_FILE_NOT_FOUND)fail("unavailable");
    {
        const Protected security(false);auto sa=security.attributes();
        Handle h(CreateFileW(staging.c_str(),GENERIC_WRITE|FILE_READ_ATTRIBUTES|READ_CONTROL,0,&sa,CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        if(h.value==INVALID_HANDLE_VALUE)fail("unavailable");
        verify_protected_object(h.value,false);
        DWORD written{};
        if(!WriteFile(h.value,text.data(),static_cast<DWORD>(text.size()),&written,nullptr) || written!=text.size() || !FlushFileBuffers(h.value))fail("unavailable");
    }
    if(!MoveFileExW(staging.c_str(),file.c_str(),MOVEFILE_WRITE_THROUGH)){
        const auto error=GetLastError();
        DeleteFileW(staging.c_str());
        if(error!=ERROR_ALREADY_EXISTS && error!=ERROR_FILE_EXISTS)fail("unavailable");
    }
    if(auto stored=read_device_id(file))return *stored;
    fail("unavailable");
}
}

std::filesystem::path host_data_root(){
    PWSTR raw{};
    const auto found=SHGetKnownFolderPath(FOLDERID_ProgramData,KF_FLAG_DEFAULT,nullptr,&raw);
    if(found!=S_OK || !raw){if(raw)CoTaskMemFree(raw);fail("unavailable");}
    const std::filesystem::path data(raw);CoTaskMemFree(raw);
    const auto product=data/L"LanPilot",root=product/L"host";
    detail::ensure_protected_directory(product);
    detail::ensure_protected_directory(root);
    return root;
}

std::filesystem::path pairing_directory(const transport::PairingTag& tag){
    const auto pairings=host_data_root()/L"pairings";
    detail::ensure_protected_directory(pairings);
    const auto id=transport::pairing_id(tag);
    return pairings/std::wstring(id.begin(),id.end());
}

std::string host_device_id(){return detail::host_device_id_in(host_data_root());}
}

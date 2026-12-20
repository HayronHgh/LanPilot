#include "rwn/platform/windows/secure_pipe.hpp"

#include "rwn/platform/windows/host_install.hpp"

#include <aclapi.h>
#include <sddl.h>
#include <wtsapi32.h>

#include <algorithm>
#include <array>
#include <exception>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>

namespace rwn::platform::windows {
namespace {

constexpr std::wstring_view pipe_prefix = L"\\\\.\\pipe\\";
// Longest wait accepted by read, write, accept and connect.
constexpr std::chrono::milliseconds maximum_wait{std::chrono::hours{1}};
// What an allowed SID may do with the pipe: connect, read, write, set its
// own handle's read mode and read the security descriptor. Deliberately
// without FILE_CREATE_PIPE_INSTANCE (FILE_APPEND_DATA), WRITE_DAC and
// WRITE_OWNER.
constexpr ACCESS_MASK client_access =
    FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
// What connect_secure_pipe asks for.
constexpr ACCESS_MASK connect_access =
    FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;
// What the server's own identity needs to add a duplex instance to the
// existing pipe: CreateNamedPipeW opens it for FILE_GENERIC_READ |
// FILE_GENERIC_WRITE, which includes FILE_CREATE_PIPE_INSTANCE.
constexpr ACCESS_MASK server_access = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_CREATE_PIPE_INSTANCE;

// Messages name the failed step, never a pipe name, SID or path.
[[noreturn]] void fail(const char* what, const DWORD error = GetLastError()) {
    throw std::system_error(static_cast<int>(error), std::system_category(), what);
}

struct Handle {
    HANDLE value{INVALID_HANDLE_VALUE};
    explicit Handle(const HANDLE h = INVALID_HANDLE_VALUE) noexcept : value(h) {}
    ~Handle() {
        if (valid()) CloseHandle(value);
    }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    [[nodiscard]] bool valid() const noexcept { return value != INVALID_HANDLE_VALUE && value != nullptr; }
    [[nodiscard]] HANDLE release() noexcept { return std::exchange(value, INVALID_HANDLE_VALUE); }
};

[[nodiscard]] HANDLE new_event() {
    const auto event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!event) fail("pipe event unavailable");
    return event;
}

[[nodiscard]] DWORD wait_milliseconds(const std::chrono::milliseconds timeout) {
    if (timeout < std::chrono::milliseconds::zero() || timeout > maximum_wait)
        throw std::invalid_argument("pipe timeout out of range");
    return static_cast<DWORD>(timeout.count());
}

void validate_name(const std::wstring& name) {
    if (!name.starts_with(pipe_prefix)) throw std::invalid_argument("pipe name is not local");
    const auto rest = std::wstring_view(name).substr(pipe_prefix.size());
    if (rest.empty() || rest.size() > secure_pipe_maximum_name_characters)
        throw std::invalid_argument("pipe name length");
    for (const auto character : rest) {
        const bool allowed = (character >= L'a' && character <= L'z') || (character >= L'A' && character <= L'Z') ||
                             (character >= L'0' && character <= L'9') || character == L'.' || character == L'-' ||
                             character == L'_';
        if (!allowed) throw std::invalid_argument("pipe name character");
    }
}

void validate_message_cap(const std::size_t maximum) {
    if (maximum == 0 || maximum > secure_pipe_maximum_message_bytes)
        throw std::invalid_argument("pipe message cap out of range");
}

[[nodiscard]] bool broad_sid(const PSID sid) noexcept {
    for (const auto type : {WinWorldSid, WinAnonymousSid, WinAuthenticatedUserSid, WinNetworkSid, WinLocalSid,
                            WinBuiltinUsersSid})
        if (IsWellKnownSid(sid, type)) return true;
    return false;
}

[[nodiscard]] std::uint64_t utc_now() noexcept {
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    return (static_cast<std::uint64_t>(now.dwHighDateTime) << 32U) | now.dwLowDateTime;
}

[[nodiscard]] OwnedSid token_user(const HANDLE token) {
    DWORD size{};
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    if (size == 0 || size > 4096) fail("token user unavailable");
    std::vector<std::byte> buffer(size);
    if (!GetTokenInformation(token, TokenUser, buffer.data(), size, &size)) fail("token user unavailable");
    return OwnedSid(reinterpret_cast<const TOKEN_USER*>(buffer.data())->User.Sid);
}

// Volume serial number and 128-bit file id of a directory. CreateFileW is
// called without FILE_FLAG_OPEN_REPARSE_POINT, so it FOLLOWS reparse points:
// a junction or symbolic link yields the identity of its target. Comparing
// two such identities therefore compares the directories they resolve to,
// which is what the image-directory check wants (the process image path is
// already resolved); it does not detect a link on either path.
[[nodiscard]] std::optional<FILE_ID_INFO> directory_identity(const std::filesystem::path& directory) {
    Handle handle(CreateFileW(directory.c_str(), FILE_READ_ATTRIBUTES,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                              FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (!handle.valid()) return std::nullopt;
    FILE_ID_INFO info{};
    if (!GetFileInformationByHandleEx(handle.value, FileIdInfo, &info, sizeof(info))) return std::nullopt;
    return info;
}

// Adds one allow ACE for `user` to the DACL of a kernel object handle.
void grant(const HANDLE object, const OwnedSid& user, const ACCESS_MASK access) {
    PACL dacl{};
    PSECURITY_DESCRIPTOR descriptor{};
    if (const auto error = GetSecurityInfo(object, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr,
                                           &dacl, nullptr, &descriptor);
        error != ERROR_SUCCESS)
        fail("object security unavailable", error);
    const std::unique_ptr<void, decltype(&LocalFree)> held(descriptor, LocalFree);
    // A NULL DACL grants everyone everything; replacing it with one ACE
    // would lock out everyone else instead, so refuse.
    if (!dacl) fail("object has no DACL", ERROR_INVALID_SECURITY_DESCR);
    EXPLICIT_ACCESS_W entry{};
    entry.grfAccessPermissions = access;
    entry.grfAccessMode = GRANT_ACCESS;
    entry.grfInheritance = NO_INHERITANCE;
    entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entry.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;  // a user or a group: ignored with TRUSTEE_IS_SID
    entry.Trustee.ptstrName = static_cast<LPWSTR>(user.get());
    PACL updated{};
    if (const auto error = SetEntriesInAclW(1, &entry, dacl, &updated); error != ERROR_SUCCESS)
        fail("object DACL update failed", error);
    const std::unique_ptr<void, decltype(&LocalFree)> held_updated(updated, LocalFree);
    if (const auto error = SetSecurityInfo(object, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr,
                                           updated, nullptr);
        error != ERROR_SUCCESS)
        fail("object DACL update failed", error);
}

}  // namespace

OwnedSid::OwnedSid(const PSID sid) {
    if (!sid || !IsValidSid(sid)) throw std::invalid_argument("invalid SID");
    const auto length = GetLengthSid(sid);
    bytes_.resize(length);
    if (!CopySid(length, bytes_.data(), sid)) fail("SID copy failed");
}

OwnedSid OwnedSid::well_known(const WELL_KNOWN_SID_TYPE type) {
    std::array<std::byte, SECURITY_MAX_SID_SIZE> buffer{};
    DWORD size = static_cast<DWORD>(buffer.size());
    if (!CreateWellKnownSid(type, nullptr, buffer.data(), &size)) fail("well-known SID unavailable");
    return OwnedSid(buffer.data());
}

OwnedSid OwnedSid::current_user() {
    HANDLE raw{};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) fail("own token unavailable");
    const Handle token(raw);
    return token_user(token.value);
}

PSID OwnedSid::get() const noexcept { return const_cast<std::byte*>(bytes_.data()); }

SecurePipe::SecurePipe(const HANDLE pipe, const std::size_t maximum_message_bytes)
    : pipe_(pipe), maximum_message_bytes_(maximum_message_bytes), connected_at_(utc_now()) {
    Handle owned(pipe);
    read_event_ = new_event();
    try {
        write_event_ = new_event();
    } catch (...) {
        CloseHandle(read_event_);
        throw;
    }
    static_cast<void>(owned.release());
}

SecurePipe::~SecurePipe() {
    CancelIoEx(pipe_, nullptr);
    CloseHandle(pipe_);
    CloseHandle(read_event_);
    CloseHandle(write_event_);
}

void SecurePipe::write(const std::span<const std::byte> message, const std::chrono::milliseconds timeout) {
    const auto wait = wait_milliseconds(timeout);
    if (message.empty() || message.size() > maximum_message_bytes_)
        throw std::invalid_argument("pipe message size out of range");
    const std::lock_guard lock(write_mutex_);
    if (failed_) throw std::runtime_error("pipe failed earlier");
    OVERLAPPED overlapped{};
    overlapped.hEvent = write_event_;
    ResetEvent(write_event_);
    DWORD written{};
    if (!WriteFile(pipe_, message.data(), static_cast<DWORD>(message.size()), nullptr, &overlapped)) {
        const auto error = GetLastError();
        if (error != ERROR_IO_PENDING) {
            failed_ = true;
            fail("pipe write failed", error);
        }
        if (WaitForSingleObject(write_event_, wait) != WAIT_OBJECT_0) CancelIoEx(pipe_, &overlapped);
    }
    if (!GetOverlappedResult(pipe_, &overlapped, &written, TRUE)) {
        const auto error = GetLastError();
        failed_ = true;
        fail(error == ERROR_OPERATION_ABORTED ? "pipe write timed out" : "pipe write failed", error);
    }
    if (written != message.size()) {
        failed_ = true;
        throw std::runtime_error("pipe write incomplete");
    }
}

std::optional<std::vector<std::byte>> SecurePipe::read(const std::chrono::milliseconds timeout) {
    const auto wait = wait_milliseconds(timeout);
    const std::lock_guard lock(read_mutex_);
    if (failed_) throw std::runtime_error("pipe failed earlier");
    // The buffer is the cap: a longer message fails with ERROR_MORE_DATA
    // instead of being read in pieces or allocated by its own length.
    std::vector<std::byte> buffer(maximum_message_bytes_);
    OVERLAPPED overlapped{};
    overlapped.hEvent = read_event_;
    ResetEvent(read_event_);
    bool cancelled{};
    if (!ReadFile(pipe_, buffer.data(), static_cast<DWORD>(buffer.size()), nullptr, &overlapped)) {
        const auto error = GetLastError();
        if (error != ERROR_IO_PENDING && error != ERROR_MORE_DATA) {
            failed_ = true;
            fail("pipe read failed", error);
        }
        if (error == ERROR_IO_PENDING && WaitForSingleObject(read_event_, wait) != WAIT_OBJECT_0) {
            CancelIoEx(pipe_, &overlapped);
            cancelled = true;
        }
    }
    DWORD received{};
    if (!GetOverlappedResult(pipe_, &overlapped, &received, TRUE)) {
        const auto error = GetLastError();
        // Cancelled before any message arrived: a plain timeout.
        if (cancelled && error == ERROR_OPERATION_ABORTED) return std::nullopt;
        failed_ = true;
        if (error == ERROR_MORE_DATA) throw std::length_error("pipe message exceeds the cap");
        fail("pipe read failed", error);
    }
    // Completed, even if the cancel raced with it: nothing is dropped.
    buffer.resize(received);
    return buffer;
}

DWORD SecurePipe::client_session_id() const {
    ULONG session{};
    if (!GetNamedPipeClientSessionId(pipe_, &session)) fail("pipe client session unavailable");
    return session;
}

DWORD SecurePipe::server_process_id() const {
    ULONG process{};
    if (!GetNamedPipeServerProcessId(pipe_, &process)) fail("pipe server process unavailable");
    return process;
}

DWORD SecurePipe::client_process_id() const {
    ULONG process{};
    if (!GetNamedPipeClientProcessId(pipe_, &process)) fail("pipe client process unavailable");
    return process;
}

PipeClientIdentity SecurePipe::client_identity() const {
    if (!ImpersonateNamedPipeClient(pipe_)) fail("pipe client identity unavailable");
    HANDLE raw{};
    const bool opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &raw) != FALSE;
    const auto open_error = GetLastError();
    // Never continue as the client.
    if (!RevertToSelf()) std::terminate();
    if (!opened) fail("pipe client token unavailable", open_error);
    const Handle token(raw);
    const auto member = [&](const WELL_KNOWN_SID_TYPE type) {
        const auto sid = OwnedSid::well_known(type);
        BOOL is_member{};
        if (!CheckTokenMembership(token.value, sid.get(), &is_member)) fail("pipe client groups unavailable");
        return is_member != FALSE;
    };
    const auto user = token_user(token.value);
    PipeClientIdentity identity;
    identity.interactive = member(WinInteractiveSid);
    identity.service_account = member(WinServiceSid) || user == OwnedSid::well_known(WinLocalSystemSid) ||
                               user == OwnedSid::well_known(WinLocalServiceSid) ||
                               user == OwnedSid::well_known(WinNetworkServiceSid);
    identity.user = user;
    return identity;
}

SecurePipeServer::SecurePipeServer(std::wstring name, std::vector<PSID> allowed, const std::size_t maximum_message_bytes)
    : name_(std::move(name)), maximum_message_bytes_(maximum_message_bytes) {
    validate_name(name_);
    validate_message_cap(maximum_message_bytes_);
    if (allowed.empty() || allowed.size() > secure_pipe_maximum_allowed_sids)
        throw std::invalid_argument("pipe allow list size");
    std::vector<OwnedSid> sids;
    for (const auto sid : allowed) {
        OwnedSid copy(sid);
        if (broad_sid(copy.get())) throw std::invalid_argument("pipe allow list names a broad group");
        if (std::ranges::find(sids, copy) != sids.end()) throw std::invalid_argument("pipe allow list repeats a SID");
        sids.push_back(std::move(copy));
    }
    const auto self = OwnedSid::current_user();
    DWORD acl_size = sizeof(ACL);
    // At most 8 SIDs of at most SECURITY_MAX_SID_SIZE bytes each.
    for (const auto& sid : sids)
        acl_size += static_cast<DWORD>(sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD)) + GetLengthSid(sid.get());
    acl_.resize(acl_size);
    auto* acl = reinterpret_cast<PACL>(acl_.data());
    if (!InitializeAcl(acl, acl_size, ACL_REVISION)) fail("pipe ACL unavailable");
    for (const auto& sid : sids) {
        // Only the identity this server runs as may add instances, and only
        // when it is itself allowed.
        const auto access = sid == self ? server_access : client_access;
        if (!AddAccessAllowedAce(acl, ACL_REVISION, access, sid.get())) fail("pipe ACL unavailable");
    }
    if (!InitializeSecurityDescriptor(&descriptor_, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(&descriptor_, TRUE, acl, FALSE) ||
        !SetSecurityDescriptorControl(&descriptor_, SE_DACL_PROTECTED, SE_DACL_PROTECTED))
        fail("pipe security descriptor unavailable");
    connect_event_ = new_event();
    try {
        listening_ = create_instance(true);
    } catch (...) {
        CloseHandle(connect_event_);
        throw;
    }
}

SecurePipeServer::~SecurePipeServer() {
    if (listening_ != INVALID_HANDLE_VALUE) {
        CancelIoEx(listening_, nullptr);
        CloseHandle(listening_);
    }
    CloseHandle(connect_event_);
}

HANDLE SecurePipeServer::create_instance(const bool first) const {
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), const_cast<SECURITY_DESCRIPTOR*>(&descriptor_), FALSE};
    const auto size = static_cast<DWORD>(maximum_message_bytes_);
    const auto pipe = CreateNamedPipeW(
        name_.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0U),
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, PIPE_UNLIMITED_INSTANCES,
        size, size, 0, &attributes);
    if (pipe == INVALID_HANDLE_VALUE) fail(first ? "pipe name unavailable" : "pipe instance unavailable");
    return pipe;
}

std::unique_ptr<SecurePipe> SecurePipeServer::accept(const std::chrono::milliseconds timeout) {
    const auto wait = wait_milliseconds(timeout);
    if (listening_ == INVALID_HANDLE_VALUE) listening_ = create_instance(false);
    OVERLAPPED overlapped{};
    overlapped.hEvent = connect_event_;
    ResetEvent(connect_event_);
    bool connected = ConnectNamedPipe(listening_, &overlapped) != 0;
    if (!connected) {
        const auto error = GetLastError();
        if (error == ERROR_PIPE_CONNECTED) {
            connected = true;
        } else if (error == ERROR_NO_DATA) {
            // A client connected and already closed: reset the instance.
            DisconnectNamedPipe(listening_);
            return nullptr;
        } else if (error != ERROR_IO_PENDING) {
            fail("pipe listen failed", error);
        } else {
            if (WaitForSingleObject(connect_event_, wait) != WAIT_OBJECT_0) CancelIoEx(listening_, &overlapped);
            DWORD ignored{};
            if (GetOverlappedResult(listening_, &overlapped, &ignored, TRUE)) {
                connected = true;
            } else if (const auto result = GetLastError(); result != ERROR_OPERATION_ABORTED) {
                DisconnectNamedPipe(listening_);
                if (result == ERROR_NO_DATA || result == ERROR_BROKEN_PIPE) return nullptr;
                fail("pipe listen failed", result);
            }
        }
    }
    if (!connected) return nullptr;
    // The SecurePipe owns the connected instance from here, even if its
    // constructor fails.
    const auto connected_pipe = std::exchange(listening_, INVALID_HANDLE_VALUE);
    auto pipe = std::unique_ptr<SecurePipe>(new SecurePipe(connected_pipe, maximum_message_bytes_));
    // Keep the name owned: listen on a new instance before handing this one
    // over. If that fails, the next accept() retries and reports it.
    try {
        listening_ = create_instance(false);
    } catch (const std::system_error&) {
        listening_ = INVALID_HANDLE_VALUE;
    }
    return pipe;
}

std::unique_ptr<SecurePipe> connect_secure_pipe(std::wstring name, const std::chrono::milliseconds timeout,
                                                const std::size_t maximum_message_bytes) {
    validate_name(name);
    validate_message_cap(maximum_message_bytes);
    static_cast<void>(wait_milliseconds(timeout));
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    Handle pipe;
    for (;;) {
        // Identification only: the server may learn who connected but can
        // never act as this user.
        pipe.value = CreateFileW(name.c_str(), connect_access, 0, nullptr, OPEN_EXISTING,
                                 FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (pipe.valid()) break;
        const auto error = GetLastError();
        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        if (remaining <= std::chrono::milliseconds::zero()) {
            if (error == ERROR_PIPE_BUSY || error == ERROR_FILE_NOT_FOUND) return nullptr;
            fail("pipe connect failed", error);
        }
        const auto slice = static_cast<DWORD>(std::min<std::chrono::milliseconds::rep>(remaining.count(), 50));
        if (error == ERROR_PIPE_BUSY) {
            static_cast<void>(WaitNamedPipeW(name.c_str(), slice));
        } else if (error == ERROR_FILE_NOT_FOUND) {
            Sleep(slice);
        } else {
            fail("pipe connect failed", error);
        }
    }
    DWORD mode = PIPE_READMODE_MESSAGE;
    if (!SetNamedPipeHandleState(pipe.value, &mode, nullptr, nullptr)) fail("pipe mode unavailable");
    DWORD flags{};
    if (!GetNamedPipeInfo(pipe.value, &flags, nullptr, nullptr, nullptr)) fail("pipe info unavailable");
    if ((flags & PIPE_TYPE_MESSAGE) == 0 || (flags & PIPE_SERVER_END) != 0)
        fail("pipe is not a message pipe", ERROR_INVALID_FUNCTION);
    return std::unique_ptr<SecurePipe>(new SecurePipe(pipe.release(), maximum_message_bytes));
}

std::wstring consent_pipe_name(const DWORD session_id) {
    return std::wstring(pipe_prefix) + L"LanPilot.Consent." + std::to_wstring(session_id);
}

bool pipe_server_matches(const SecurePipe& pipe, const PipeServerExpectation& expected) noexcept {
    try {
        ULONG pid{};
        if (!GetNamedPipeServerProcessId(pipe.pipe_, &pid) || pid == 0) return false;
        Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
        if (!process.valid()) return false;
        // The handle pins this pid. A process created after the connection
        // is a recycled pid, not the server.
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!GetProcessTimes(process.value, &created, &exited, &kernel, &user)) return false;
        const auto created_at = (static_cast<std::uint64_t>(created.dwHighDateTime) << 32U) | created.dwLowDateTime;
        if (created_at > pipe.connected_at_) return false;
        DWORD exit_code{};
        if (!GetExitCodeProcess(process.value, &exit_code) || exit_code != STILL_ACTIVE) return false;

        std::wstring image(32768, L'\0');
        auto size = static_cast<DWORD>(image.size());
        if (!QueryFullProcessImageNameW(process.value, 0, image.data(), &size) || size == 0) return false;
        image.resize(size);
        const std::filesystem::path image_path(image);
        const auto name = image_path.filename().wstring();
        if (name.empty() || expected.image_name.empty() ||
            CompareStringOrdinal(name.c_str(), static_cast<int>(name.size()), expected.image_name.c_str(),
                                 static_cast<int>(expected.image_name.size()), TRUE) != CSTR_EQUAL)
            return false;
        const auto actual_directory = directory_identity(image_path.parent_path());
        const auto expected_directory = directory_identity(expected.directory);
        if (!actual_directory || !expected_directory ||
            actual_directory->VolumeSerialNumber != expected_directory->VolumeSerialNumber ||
            !std::ranges::equal(actual_directory->FileId.Identifier, expected_directory->FileId.Identifier))
            return false;

        HANDLE raw{};
        if (!OpenProcessToken(process.value, TOKEN_QUERY, &raw)) return false;
        const Handle token(raw);
        return token_user(token.value) == expected.user;
    } catch (const std::exception&) {
        return false;
    }
}

PipeServerExpectation consent_server_expectation() {
    return {L"rwn-desktop-agent.exe", host_program_directory(), OwnedSid::well_known(WinLocalSystemSid)};
}

std::vector<OwnedSid> consent_pipe_allowed_sids(const DWORD session_id) {
    HANDLE raw{};
    if (!WTSQueryUserToken(session_id, &raw)) fail("session user token unavailable");
    const Handle token(raw);
    std::vector<OwnedSid> sids;
    sids.push_back(OwnedSid::well_known(WinLocalSystemSid));
    sids.push_back(token_user(token.value));
    if (sids[1] == sids[0]) fail("session user is LocalSystem", ERROR_INVALID_ACCOUNT_NAME);
    return sids;
}

void allow_process_verification(const OwnedSid& user) {
    grant(GetCurrentProcess(), user, PROCESS_QUERY_LIMITED_INFORMATION);
    HANDLE raw{};
    if (!OpenProcessToken(GetCurrentProcess(), READ_CONTROL | WRITE_DAC, &raw)) fail("own token unavailable");
    const Handle token(raw);
    grant(token.value, user, TOKEN_QUERY);
}

}  // namespace rwn::platform::windows

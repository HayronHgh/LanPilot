#pragma once

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace rwn::platform::windows {

// Local named pipes for the consent, helper and management channels.
//
// Server pipes are message pipes created with FILE_FLAG_FIRST_PIPE_INSTANCE
// (an existing pipe of that name, e.g. a squatter, makes construction fail),
// PIPE_REJECT_REMOTE_CLIENTS, and an explicit protected DACL holding one
// allow ACE per allowed SID and nothing else. Allowed SIDs may read and write
// but not create pipe instances; only the SID the server runs as, when it is
// in the list, may add the instances the server itself creates, so no client
// can plant a server end on the name. Clients connect with an
// identification-only impersonation level, so a server cannot act as them.
//
// Every message is bounded: the pipe buffers are the message cap, a read
// with a larger message fails (the pipe is then unusable), and a write
// larger than the cap is refused before it is sent.
inline constexpr std::size_t secure_pipe_default_message_bytes = 512;
inline constexpr std::size_t secure_pipe_maximum_message_bytes = 64U * 1024U;
inline constexpr std::size_t secure_pipe_maximum_allowed_sids = 8;
// Longest pipe name after \\.\pipe\ (letters, digits, '.', '-', '_').
inline constexpr std::size_t secure_pipe_maximum_name_characters = 200;

// An owned copy of a SID.
class OwnedSid {
public:
    // Copies `sid`; throws std::invalid_argument when it is not a valid SID.
    explicit OwnedSid(PSID sid);
    [[nodiscard]] static OwnedSid well_known(WELL_KNOWN_SID_TYPE type);
    // The token user of this process.
    [[nodiscard]] static OwnedSid current_user();
    [[nodiscard]] PSID get() const noexcept;
    friend bool operator==(const OwnedSid&, const OwnedSid&) = default;

private:
    std::vector<std::byte> bytes_;
};

class SecurePipe;
struct PipeServerExpectation;

// The client of a server end, read from its token at identification level.
struct PipeClientIdentity {
    bool interactive{};      // INTERACTIVE (S-1-5-4) is an enabled group
    bool service_account{};  // LocalSystem, LocalService, NetworkService or SERVICE (S-1-5-6)
    std::optional<OwnedSid> user;  // the token user
};

// Connects to a secure pipe. Returns nullptr when no server instance became
// available within `timeout`; throws std::system_error for any other
// failure (for example ERROR_ACCESS_DENIED when this user is not allowed)
// and std::invalid_argument for a malformed name.
[[nodiscard]] std::unique_ptr<SecurePipe> connect_secure_pipe(
    std::wstring name, std::chrono::milliseconds timeout,
    std::size_t maximum_message_bytes = secure_pipe_default_message_bytes);

// R7.3, see PipeServerExpectation below.
[[nodiscard]] bool pipe_server_matches(const SecurePipe& pipe, const PipeServerExpectation& expected) noexcept;

// One connected end of a secure pipe. One thread may read while another
// writes. Any failure other than a read timeout leaves the pipe failed:
// every later read or write throws, and the caller must drop it.
class SecurePipe {
public:
    ~SecurePipe();
    SecurePipe(const SecurePipe&) = delete;
    SecurePipe& operator=(const SecurePipe&) = delete;

    // Sends one message of 1..cap bytes; std::invalid_argument for a size
    // outside that, std::runtime_error (std::system_error) for a timeout,
    // disconnect or other failure.
    void write(std::span<const std::byte> message,
               std::chrono::milliseconds timeout = std::chrono::seconds{5});
    // One whole message, or nullopt when none arrived within `timeout` (no
    // message is lost then). Throws std::length_error for a message over the
    // cap and std::runtime_error (std::system_error) for a disconnect or
    // other failure.
    [[nodiscard]] std::optional<std::vector<std::byte>> read(std::chrono::milliseconds timeout);
    // GetNamedPipeClientSessionId (server end): the client's session.
    [[nodiscard]] DWORD client_session_id() const;
    // GetNamedPipeClientProcessId (server end): the client's process id.
    [[nodiscard]] DWORD client_process_id() const;
    // GetNamedPipeServerProcessId (client end): the server's process id.
    [[nodiscard]] DWORD server_process_id() const;
    // Server end, after a message was read: who the client is, from its
    // token (ImpersonateNamedPipeClient at identification level, then
    // RevertToSelf; a failed revert terminates the process). Throws
    // std::system_error when the token cannot be read.
    [[nodiscard]] PipeClientIdentity client_identity() const;

private:
    SecurePipe(HANDLE pipe, std::size_t maximum_message_bytes);
    friend class SecurePipeServer;
    friend std::unique_ptr<SecurePipe> connect_secure_pipe(std::wstring, std::chrono::milliseconds, std::size_t);
    friend bool pipe_server_matches(const SecurePipe&, const PipeServerExpectation&) noexcept;

    HANDLE pipe_{INVALID_HANDLE_VALUE};
    HANDLE read_event_{};
    HANDLE write_event_{};
    std::size_t maximum_message_bytes_{};
    // UTC FILETIME of the connection, to detect a recycled server pid.
    std::uint64_t connected_at_{};
    std::mutex read_mutex_;
    std::mutex write_mutex_;
    std::atomic_bool failed_{};
};

class SecurePipeServer {
public:
    // `name` is \\.\pipe\<1..200 of [A-Za-z0-9._-]>. `allowed` holds 1..8
    // distinct valid SIDs, copied here; Everyone, Anonymous, Authenticated
    // Users, Network, Local (S-1-2-0) and BUILTIN\Users are refused with
    // std::invalid_argument. Creates the first instance now and throws
    // std::system_error when the name already exists or creation fails.
    SecurePipeServer(std::wstring name, std::vector<PSID> allowed,
                     std::size_t maximum_message_bytes = secure_pipe_default_message_bytes);
    ~SecurePipeServer();
    SecurePipeServer(const SecurePipeServer&) = delete;
    SecurePipeServer& operator=(const SecurePipeServer&) = delete;

    // The next connected client, or nullptr when none connected within
    // `timeout`. A fresh listening instance is created before the connected
    // one is handed over, so the name never lapses. Throws std::system_error
    // when no listening instance can be created.
    [[nodiscard]] std::unique_ptr<SecurePipe> accept(std::chrono::milliseconds timeout);

private:
    [[nodiscard]] HANDLE create_instance(bool first) const;

    std::wstring name_;
    std::size_t maximum_message_bytes_{};
    std::vector<std::byte> acl_;
    SECURITY_DESCRIPTOR descriptor_{};
    HANDLE listening_{INVALID_HANDLE_VALUE};
    HANDLE connect_event_{};
};

// \\.\pipe\LanPilot.Consent.<session_id>
[[nodiscard]] std::wstring consent_pipe_name(DWORD session_id);

// What the client requires of the process serving a pipe.
struct PipeServerExpectation {
    std::wstring image_name;            // file name, compared without case
    std::filesystem::path directory;    // compared by file identity (volume and file id)
    OwnedSid user;                      // the server process token's user
};

// R7.3: true only when the server end of `pipe` belongs to a live process,
// started before this connection (so not a recycled pid), whose image is
// `image_name` inside `directory` and whose token user is `user`. Every
// error, including access denied while querying the process or its token,
// gives false (declared above).

// The LanPilotHost service and its helper, as their clients accept them:
// rwn-desktop-agent.exe in the protected host_program_directory()
// (%ProgramFiles%\LanPilot\host, where --install-service copies the
// runtime), running as LocalSystem. The tray (consent pipe) and the helper
// (helper pipe) use it; a copy anywhere else is never trusted.
[[nodiscard]] PipeServerExpectation consent_server_expectation();

// R7.2, for the helper: the consent pipe's allowed SIDs are LocalSystem and
// the user logged on to `session_id`, taken from WTSQueryUserToken. Only a
// LocalSystem caller (SeTcbPrivilege) can use it; otherwise, or when no user
// is logged on to the session, it throws std::system_error.
[[nodiscard]] std::vector<OwnedSid> consent_pipe_allowed_sids(DWORD session_id);

// For the helper: lets `user` open this process with
// PROCESS_QUERY_LIMITED_INFORMATION and its primary token with TOKEN_QUERY,
// nothing more, so that user's tray can run pipe_server_matches() on it.
// A SYSTEM process does not grant a standard user either right by default.
// Throws std::system_error on failure.
void allow_process_verification(const OwnedSid& user);

}  // namespace rwn::platform::windows

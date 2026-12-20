#include "host_directory.hpp"

#include "rwn/core/enrollment_commit.hpp"
#include "rwn/core/enrollment_credentials.hpp"
#include "rwn/core/enrollment_journal.hpp"
#include "rwn/core/enrollment_pairing.hpp"
#include "rwn/host/json_file.hpp"
#include "rwn/host/trust_registry.hpp"
#include "rwn/platform/enrollment_tcp.hpp"
#include "rwn/platform/windows/enrollment_identity.hpp"
#include "rwn/platform/windows/enrollment_key.hpp"
#include "rwn/transport/pairing_selector.hpp"

#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>

#include <algorithm>
#include <charconv>
#include <iostream>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <utility>

namespace rwn::viewer {
namespace {

constexpr std::string_view file_subject = "paired hosts file";
constexpr std::uint64_t document_version = 1;
constexpr std::uint64_t maximum_version_value = 0xffff;
constexpr std::size_t pairing_id_characters = transport::PairingTag{}.size() * 2U;
constexpr std::size_t device_id_characters = 32;
constexpr std::size_t maximum_ipv4_characters = 15;
// paired_at: whole seconds since the Unix epoch, at most 9999-12-31.
constexpr std::int64_t maximum_paired_at_seconds = host::maximum_paired_at_seconds;

[[noreturn]] void invalid_file(const char* reason) {
    host::json_file::reject(file_subject, reason);
}

[[nodiscard]] bool lower_hex(const std::string_view text, const std::size_t size) noexcept {
    return text.size() == size &&
           std::ranges::all_of(text, [](const char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

[[nodiscard]] std::optional<std::array<std::byte, 4>> parse_ipv4(const std::string_view text) noexcept {
    if (text.empty() || text.size() > maximum_ipv4_characters) return std::nullopt;
    std::array<std::byte, 4> address{};
    std::size_t start = 0;
    for (std::size_t index = 0; index < address.size(); ++index) {
        const auto end = text.find('.', start);
        if ((index == 3) != (end == std::string_view::npos)) return std::nullopt;
        const auto part = text.substr(start, end == std::string_view::npos ? text.size() - start : end - start);
        if (part.empty() || part.size() > 3 || (part.size() > 1 && part.front() == '0') ||
            !std::ranges::all_of(part, [](const char c) { return c >= '0' && c <= '9'; }))
            return std::nullopt;
        unsigned value{};
        std::from_chars(part.data(), part.data() + part.size(), value);
        if (value > 255) return std::nullopt;
        address[index] = static_cast<std::byte>(value);
        start = end + 1;
    }
    return address;
}

[[nodiscard]] bool tailscale(const std::string_view address) noexcept {
    const auto parsed = parse_ipv4(address);
    if (!parsed) return false;
    const auto second = std::to_integer<unsigned>((*parsed)[1]);
    return std::to_integer<unsigned>((*parsed)[0]) == 100 && second >= 64 && second <= 127;
}

[[nodiscard]] bool valid_paired_at(const std::chrono::sys_seconds paired_at) noexcept {
    const auto seconds = paired_at.time_since_epoch().count();
    return seconds >= 0 && seconds <= maximum_paired_at_seconds;
}

// Why `host` is not a record this file may hold; nullptr when it is.
[[nodiscard]] const char* invalid_host(const PairedHost& host) noexcept {
    if (!lower_hex(host.pairing_id, pairing_id_characters)) return "invalid pairing id";
    if (!host::valid_device_name(host.name)) return "invalid name";
    if (!host.host_device_id.empty() && !lower_hex(host.host_device_id, device_id_characters))
        return "invalid host device id";
    if (!valid_route_ipv4(host.label_ipv4)) return "invalid label";
    if (host.addresses.empty() || host.addresses.size() > maximum_host_addresses) return "invalid address count";
    for (std::size_t index = 0; index < host.addresses.size(); ++index) {
        if (!valid_route_ipv4(host.addresses[index])) return "invalid address";
        if (std::find(host.addresses.begin(), host.addresses.begin() + static_cast<std::ptrdiff_t>(index),
                      host.addresses[index]) != host.addresses.begin() + static_cast<std::ptrdiff_t>(index))
            return "duplicate address";
    }
    if (!valid_paired_at(host.paired_at)) return "invalid pairing time";
    return nullptr;
}

constexpr std::array document_members{
    host::json_file::Member{"version", true},
    host::json_file::Member{"legacy_imported", true},
    host::json_file::Member{"legacy_pending", false},
    host::json_file::Member{"hosts", true},
};
constexpr std::array host_members{
    host::json_file::Member{"pairing_id", true}, host::json_file::Member{"name", true},
    host::json_file::Member{"host_device_id", true}, host::json_file::Member{"label_ipv4", true},
    host::json_file::Member{"addresses", true}, host::json_file::Member{"paired_at", true},
    host::json_file::Member{"selector", true},
};

[[nodiscard]] PairedHost read_host(host::json_file::Reader& reader) {
    PairedHost host;
    reader.object(host_members, [&](const std::string_view member) {
        if (member == "pairing_id") {
            host.pairing_id = reader.string(pairing_id_characters);
        } else if (member == "name") {
            host.name = reader.string(host::maximum_device_name_bytes);
        } else if (member == "host_device_id") {
            host.host_device_id = reader.string(device_id_characters);
        } else if (member == "label_ipv4") {
            host.label_ipv4 = reader.string(maximum_ipv4_characters);
        } else if (member == "addresses") {
            reader.array(maximum_host_addresses,
                         [&] { host.addresses.push_back(reader.string(maximum_ipv4_characters)); });
        } else if (member == "paired_at") {
            host.paired_at = std::chrono::sys_seconds{std::chrono::seconds{static_cast<std::int64_t>(
                reader.unsigned_integer(static_cast<std::uint64_t>(maximum_paired_at_seconds)))}};
        } else {  // selector
            host.selector = reader.boolean();
        }
    });
    if (const auto reason = invalid_host(host)) invalid_file(reason);
    return host;
}

void append_host(std::string& out, const PairedHost& host) {
    using host::json_file::append_string;
    out += R"({"pairing_id":)";
    append_string(out, host.pairing_id);
    out += R"(,"name":)";
    append_string(out, host.name);
    out += R"(,"host_device_id":)";
    append_string(out, host.host_device_id);
    out += R"(,"label_ipv4":)";
    append_string(out, host.label_ipv4);
    out += R"(,"addresses":[)";
    for (std::size_t index = 0; index < host.addresses.size(); ++index) {
        if (index != 0) out.push_back(',');
        append_string(out, host.addresses[index]);
    }
    out += R"(],"paired_at":)";
    out += std::to_string(host.paired_at.time_since_epoch().count());
    out += R"(,"selector":)";
    out += host.selector ? "true" : "false";
    out.push_back('}');
}

void append_hosts(std::string& out, const std::vector<PairedHost>& hosts) {
    out += R"("hosts":[)";
    for (std::size_t index = 0; index < hosts.size(); ++index) {
        if (index != 0) out.push_back(',');
        append_host(out, hosts[index]);
    }
    out += "]}";
}

}  // namespace

bool valid_route_ipv4(const std::string_view address) noexcept {
    const auto parsed = parse_ipv4(address);
    // Exactly the addresses parse_route_ipv4 accepts for the status and
    // desktop connects: any unicast IPv4 (VPN ranges such as Tailscale,
    // Radmin VPN, Hamachi or ZeroTier included) and loopback.
    return parsed && core::enrollment::is_enrollment_ipv4(*parsed);
}

std::string ipv4_text(const std::array<std::byte, 4>& address) {
    std::string text;
    for (const auto octet : address) {
        if (!text.empty()) text.push_back('.');
        text += std::to_string(std::to_integer<unsigned>(octet));
    }
    return text;
}

HostDirectory HostDirectory::load(const std::filesystem::path& path) {
    const auto text = host::json_file::read_bounded(path, maximum_hosts_file_bytes, file_subject);
    if (!text) return {};
    if (!host::json_file::valid_utf8(*text)) invalid_file("not valid UTF-8");
    host::json_file::Reader reader(*text, file_subject);
    HostDirectory directory;
    reader.object(document_members, [&](const std::string_view member) {
        if (member == "version") {
            if (reader.unsigned_integer(maximum_version_value) != document_version) invalid_file("unsupported version");
        } else if (member == "legacy_imported") {
            directory.legacy_imported_ = reader.boolean();
        } else if (member == "legacy_pending") {
            directory.legacy_pending_ = reader.string(pairing_id_characters);
        } else {  // hosts
            reader.array(maximum_paired_hosts, [&] {
                auto host = read_host(reader);
                if (directory.find(host.pairing_id)) invalid_file("duplicate pairing id");
                directory.hosts_.push_back(std::move(host));
            });
        }
    });
    reader.finish();
    if (directory.legacy_pending_) {
        const auto* pending = directory.find(*directory.legacy_pending_);
        if (!directory.legacy_imported_ || !pending || pending->selector) invalid_file("invalid pending import");
    }
    return directory;
}

void HostDirectory::save(const std::filesystem::path& path) const {
    // add and load already enforce these; re-check so a file this function
    // writes is always one load accepts.
    if (hosts_.size() > maximum_paired_hosts) throw std::runtime_error("paired hosts exceed the limit");
    for (const auto& host : hosts_)
        if (invalid_host(host)) throw std::runtime_error("paired host record is invalid");
    // Compact, with no trailing whitespace: any truncation no longer parses.
    std::string out = R"({"version":1,"legacy_imported":)";
    out += legacy_imported_ ? "true" : "false";
    if (legacy_pending_) {
        out += R"(,"legacy_pending":)";
        host::json_file::append_string(out, *legacy_pending_);
    }
    out.push_back(',');
    append_hosts(out, hosts_);
    if (out.size() > maximum_hosts_file_bytes) throw std::runtime_error("paired hosts file would exceed 64 KiB");
    host::json_file::replace(path, out, file_subject);
}

void HostDirectory::add(PairedHost host) {
    if (const auto reason = invalid_host(host)) throw std::invalid_argument(std::string("paired host: ") + reason);
    if (find(host.pairing_id)) throw std::invalid_argument("paired host: already listed");
    if (hosts_.size() >= maximum_paired_hosts) throw std::length_error("paired host limit reached");
    hosts_.push_back(std::move(host));
}

bool HostDirectory::remove(const std::string_view pairing_id) {
    const auto found = std::ranges::find(hosts_, pairing_id, &PairedHost::pairing_id);
    if (found == hosts_.end()) return false;
    if (legacy_pending_ == pairing_id) legacy_pending_.reset();
    hosts_.erase(found);
    return true;
}

const PairedHost* HostDirectory::find(const std::string_view pairing_id) const {
    const auto found = std::ranges::find(hosts_, pairing_id, &PairedHost::pairing_id);
    return found == hosts_.end() ? nullptr : &*found;
}

const std::vector<PairedHost>& HostDirectory::hosts() const { return hosts_; }

void HostDirectory::record_success(const std::string& pairing_id, std::string address) {
    const auto found = std::ranges::find(hosts_, pairing_id, &PairedHost::pairing_id);
    if (found == hosts_.end()) throw std::invalid_argument("unknown paired host");
    if (!valid_route_ipv4(address)) throw std::invalid_argument("address is not an admissible IPv4");
    auto& addresses = found->addresses;
    std::erase(addresses, address);
    addresses.insert(addresses.begin(), std::move(address));
    if (addresses.size() > maximum_host_addresses) addresses.resize(maximum_host_addresses);
}

bool HostDirectory::add_route(const std::string& pairing_id, std::string address) {
    const auto found = std::ranges::find(hosts_, pairing_id, &PairedHost::pairing_id);
    if (found == hosts_.end())
        throw std::invalid_argument("No paired Windows host has this pairing id. Run --list-hosts to see them.");
    if (!valid_route_ipv4(address))
        throw std::invalid_argument(
            "Not an address LanPilot connects to: use the host's unicast IPv4 address (LAN or VPN; not 0.x, "
            "multicast 224.x-239.x or 240.x and above).");
    auto& addresses = found->addresses;
    if (std::ranges::find(addresses, address) != addresses.end()) return false;
    if (addresses.size() >= maximum_host_addresses)
        throw std::invalid_argument("This paired Windows host already has 8 addresses.");
    addresses.push_back(std::move(address));
    return true;
}

std::vector<std::string> HostDirectory::candidates(const std::string& pairing_id,
                                                   const std::vector<DiscoveredHost>& discovered) const {
    const auto* host = find(pairing_id);
    if (!host) throw std::invalid_argument("unknown paired host");
    // Discovery is only a route hint, and anyone on the LAN can answer for
    // the host's device id: it adds at most ONE route, the first entry
    // matched by device id (by an address this pairing already connected
    // through while the id is unknown). Every stored route keeps its slot.
    std::optional<std::string> hinted;
    for (const auto& entry : discovered) {
        auto address = ipv4_text(entry.ipv4);
        if (!valid_route_ipv4(address)) continue;
        const bool same_device = !host->host_device_id.empty() ? entry.device_id == host->host_device_id
                                                               : std::ranges::find(host->addresses, address) !=
                                                                     host->addresses.end();
        if (same_device) {
            hinted = std::move(address);
            break;
        }
    }
    std::vector<std::string> result;
    // A new address goes first only while it displaces no stored route.
    if (hinted && (host->addresses.size() < maximum_connect_candidates ||
                   std::ranges::find(host->addresses, *hinted) != host->addresses.end()))
        result.push_back(*hinted);
    for (const bool shared : {false, true})
        for (const auto& address : host->addresses)
            if (tailscale(address) == shared && std::ranges::find(result, address) == result.end())
                result.push_back(address);
    return result;
}

void HostDirectory::set_legacy_pending(std::optional<std::string> pairing_id) {
    if (pairing_id) {
        const auto* host = find(*pairing_id);
        if (!host || host->selector) throw std::invalid_argument("pending import must name the imported record");
    }
    legacy_pending_ = std::move(pairing_id);
}

std::string HostDirectory::list_json() const {
    std::string out = R"({"version":1,)";
    append_hosts(out, hosts_);
    return out;
}

std::vector<std::string> paired_host_routes(const std::filesystem::path& hosts_file, const std::string& pairing_id,
                                            const std::vector<DiscoveredHost>& discovered) {
    return HostDirectory::load(hosts_file).candidates(pairing_id, discovered);
}

AddRouteResult add_host_route(const std::filesystem::path& hosts_file, const std::string& pairing_id,
                              const std::string& address) {
    // M4: the same lock as every other load-change-save, across processes.
    const HostsFileLock lock;
    auto directory = HostDirectory::load(hosts_file);
    if (!directory.add_route(pairing_id, address)) return AddRouteResult::already_present;
    directory.save(hosts_file);
    return AddRouteResult::added;
}

ForgetHostResult forget_paired_host(const std::filesystem::path& hosts_file,
                                    const std::filesystem::path& journal_directory, const std::string& pairing_id,
                                    const ForgetPairing& forget) {
    if (!forget) throw std::invalid_argument("forget");
    const HostsFileLock lock;
    auto directory = HostDirectory::load(hosts_file);
    if (!directory.find(pairing_id)) return ForgetHostResult::not_found;
    // Nothing inside the journal directory may lead elsewhere: remove_all
    // below must stay in it.
    std::error_code walk;
    if (std::filesystem::exists(journal_directory, walk)) {
        const auto top = GetFileAttributesW(journal_directory.c_str());
        if (top == INVALID_FILE_ATTRIBUTES || (top & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return ForgetHostResult::incomplete;
        for (std::filesystem::recursive_directory_iterator it(journal_directory, walk), end; !walk && it != end;
             it.increment(walk)) {
            const auto inner = GetFileAttributesW(it->path().c_str());
            if (inner == INVALID_FILE_ATTRIBUTES || (inner & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                return ForgetHostResult::incomplete;
        }
        if (walk) return ForgetHostResult::incomplete;
    }
    // The certificates and keys first; the record only once they are gone.
    bool forgotten = false;
    try {
        forgotten = forget(journal_directory);
    } catch (const std::exception&) {
        forgotten = false;
    }
    if (!forgotten) return ForgetHostResult::incomplete;
    directory.remove(pairing_id);
    directory.save(hosts_file);
    std::error_code removed;
    std::filesystem::remove_all(journal_directory, removed);  // a leftover holds no key any more
    return ForgetHostResult::removed;
}

// ---- the current user's directory ----

namespace {

namespace e = core::enrollment;
namespace win = platform::windows;

struct LocalFreeDeleter {
    void operator()(void* value) const noexcept { LocalFree(value); }
};

[[noreturn]] void directory_unavailable() {
    throw std::runtime_error("paired hosts directory unavailable");
}

std::filesystem::path local_app_data() {
    PWSTR raw{};
    if (SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &raw) != S_OK || !raw) {
        if (raw) CoTaskMemFree(raw);
        directory_unavailable();
    }
    std::filesystem::path path(raw);
    CoTaskMemFree(raw);
    return path;
}

std::filesystem::path legacy_directory() { return local_app_data() / L"LanPilot" / L"windows-lan-client"; }

// The current user's SID as SDDL text.
std::wstring current_user_sid() {
    HANDLE token{};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) directory_unavailable();
    std::array<std::byte, 512> buffer{};
    DWORD size{};
    const auto queried = GetTokenInformation(token, TokenUser, buffer.data(), static_cast<DWORD>(buffer.size()), &size);
    CloseHandle(token);
    if (!queried) directory_unavailable();
    LPWSTR text{};
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid, &text))
        directory_unavailable();
    std::unique_ptr<void, LocalFreeDeleter> owned(text);
    return text;
}

// A directory (not a reparse point), owned by the current user if `owned`.
void check_directory(const std::filesystem::path& path, const bool owned) {
    const auto handle = CreateFileW(path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) directory_unavailable();
    BY_HANDLE_FILE_INFORMATION info{};
    const bool directory = GetFileInformationByHandle(handle, &info) &&
                           (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                           (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    bool owner_ok = !owned;
    if (directory && owned) {
        PSID owner{};
        PSECURITY_DESCRIPTOR security{};
        if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr, nullptr,
                            &security) == ERROR_SUCCESS) {
            std::unique_ptr<void, LocalFreeDeleter> held(security);
            LPWSTR text{};
            if (owner && ConvertSidToStringSidW(owner, &text)) {
                std::unique_ptr<void, LocalFreeDeleter> owned_text(text);
                owner_ok = current_user_sid() == text;
            }
        }
    }
    CloseHandle(handle);
    if (!directory || !owner_ok) directory_unavailable();
}

bool present(const std::filesystem::path& path) {
    std::error_code error;
    const auto status = std::filesystem::symlink_status(path, error);
    if (status.type() == std::filesystem::file_type::not_found) return false;
    if (error) directory_unavailable();
    return true;
}

// A completed controller pairing in `file`: its pairing id and label.
std::optional<std::pair<std::string, std::string>> completed_pairing(e::FileEnrollmentJournal& file) {
    const auto verifier = win::enrollment_pairing_verifier();
    const auto record = e::DurablePairing::inspect(file, *verifier);
    if (!record || record->staged.role != e::PairRole::client || record->receipts[4].empty() ||
        !record->receipts[5].empty())
        return std::nullopt;
    return std::pair{transport::pairing_id(transport::pairing_tag(record->staged.bundle.root)),
                     ipv4_text(record->transcript.host.desktop_ipv4)};
}

// The old single windows_client slot, as the first record. The slot itself
// is only read here; it moves under hosts\ after a connect through the new
// record verified it (remember_host_route).
void import_legacy(HostDirectory& directory) {
    const auto legacy = legacy_directory();
    if (!present(legacy)) return;
    std::optional<std::pair<std::string, std::string>> pairing;
    {
        auto file = win::enrollment_journal_at(legacy, win::EnrollmentScope::user);
        pairing = completed_pairing(*file);
    }
    if (!pairing || !valid_route_ipv4(pairing->second) || directory.find(pairing->first) ||
        present(hosts_root() / pairing->first))
        return;
    directory.add(PairedHost{.pairing_id = pairing->first,
                             .name = pairing->second,
                             .host_device_id = {},
                             .label_ipv4 = pairing->second,
                             .addresses = {pairing->second},
                             .paired_at = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now()),
                             .selector = false});
    directory.set_legacy_pending(pairing->first);
}

// A pending import whose slot already moved (a crash after the move,
// before the save) is complete.
bool settle_legacy(HostDirectory& directory) {
    const auto& pending = directory.legacy_pending();
    if (!pending || present(legacy_directory()) || !present(hosts_root() / *pending)) return false;
    directory.set_legacy_pending(std::nullopt);
    return true;
}

}  // namespace

std::filesystem::path hosts_root() {
    const auto product = local_app_data() / L"LanPilot";
    if (!CreateDirectoryW(product.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
        directory_unavailable();
    check_directory(product, false);
    const auto root = product / L"hosts";
    // The current user and SYSTEM, inherited by hosts.json; each pairing's
    // journal directory sets its own protected DACL.
    const auto user = current_user_sid();
    const auto sddl = L"O:" + user + L"D:P(A;OICI;FA;;;" + user + L")(A;OICI;FA;;;SY)";
    PSECURITY_DESCRIPTOR descriptor{};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
        directory_unavailable();
    std::unique_ptr<void, LocalFreeDeleter> held(descriptor);
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
    if (!CreateDirectoryW(root.c_str(), &attributes) && GetLastError() != ERROR_ALREADY_EXISTS)
        directory_unavailable();
    check_directory(root, true);
    return root;
}

std::filesystem::path hosts_file() { return hosts_root() / L"hosts.json"; }

std::recursive_mutex& hosts_file_mutex() {
    static std::recursive_mutex mutex;
    return mutex;
}

HostsFileLock::HostsFileLock(const Mode mode)
    : local_(hosts_file_mutex(), std::defer_lock) {
    if (mode == Mode::try_only) {
        if (!local_.try_lock()) return;
    } else {
        local_.lock();
    }
    const HANDLE named = CreateMutexW(nullptr, FALSE, hosts_file_mutex_name);
    if (!named) {
        local_.unlock();
        if (mode == Mode::try_only) return;
        throw std::runtime_error("the paired hosts file is not available");
    }
    // Another process's load-change-save takes well under a second; a wait
    // past this is a stuck holder, and nothing is changed.
    const DWORD waited = WaitForSingleObject(named, mode == Mode::try_only ? 0 : 30000);
    if (waited != WAIT_OBJECT_0 && waited != WAIT_ABANDONED) {
        CloseHandle(named);
        local_.unlock();
        if (mode == Mode::try_only) return;
        throw std::runtime_error("the paired hosts file is busy");
    }
    named_ = named;
    owned_ = true;
}

HostsFileLock::~HostsFileLock() {
    if (named_) {
        ReleaseMutex(static_cast<HANDLE>(named_));
        CloseHandle(static_cast<HANDLE>(named_));
    }
}

HostDirectory open_host_directory() {
    const HostsFileLock lock;
    const auto path = hosts_file();
    auto directory = HostDirectory::load(path);
    bool changed = settle_legacy(directory);
    if (!directory.legacy_imported()) {
        try {
            import_legacy(directory);
            directory.set_legacy_imported();
            changed = true;
        } catch (const std::exception& error) {
            // Not imported yet (for example the old slot is in use): no
            // record is made, and the import is tried again next time.
            std::cerr << "LanPilot: the saved Windows pairing was not imported: " << error.what() << '\n';
            directory = HostDirectory::load(path);
            changed = settle_legacy(directory);
        }
    }
    if (changed) directory.save(path);
    return directory;
}

std::filesystem::path host_journal_directory(const HostDirectory& directory, const std::string& pairing_id) {
    if (!directory.find(pairing_id)) throw std::invalid_argument("unknown paired host");
    if (directory.legacy_pending() == pairing_id && present(legacy_directory())) return legacy_directory();
    return hosts_root() / pairing_id;
}

ForgetHostResult forget_paired_host(const std::string& pairing_id) {
    const HostsFileLock lock;  // the record and its journal directory stay put meanwhile
    std::filesystem::path journal;
    {
        const auto directory = open_host_directory();
        if (!directory.find(pairing_id)) return ForgetHostResult::not_found;
        journal = host_journal_directory(directory, pairing_id);
    }
    return forget_paired_host(hosts_file(), journal, pairing_id, [](const std::filesystem::path& at) {
        auto file = win::enrollment_journal_at(at, win::EnrollmentScope::user);
        const auto keys = win::enrollment_key_store(win::EnrollmentScope::user);
        const auto identities = win::enrollment_identity_store(win::EnrollmentScope::user);
        const auto verifier = win::enrollment_pairing_verifier();
        return e::CredentialInstaller::forget(*file, *keys, *identities, *verifier);
    });
}

void remember_host_route(const std::string& pairing_id, const std::string& address) {
    const HostsFileLock lock;
    const auto path = hosts_file();
    auto directory = HostDirectory::load(path);
    if (!directory.find(pairing_id)) return;
    directory.record_success(pairing_id, address);
    if (directory.legacy_pending() == pairing_id) {
        // The imported record has now verified: its journal moves under
        // hosts\, unless the old slot meanwhile holds another pairing.
        const auto legacy = legacy_directory();
        const auto target = hosts_root() / pairing_id;
        if (present(legacy) && !present(target)) {
            std::optional<std::pair<std::string, std::string>> pairing;
            {
                auto file = win::enrollment_journal_at(legacy, win::EnrollmentScope::user);
                pairing = completed_pairing(*file);
            }
            std::error_code moved;
            if (pairing && pairing->first == pairing_id) {
                std::filesystem::rename(legacy, target, moved);
                if (!moved) directory.set_legacy_pending(std::nullopt);
            }
        } else {
            static_cast<void>(settle_legacy(directory));
        }
    }
    directory.save(path);
}

std::optional<std::string> promote_paired_host(const std::filesystem::path& staging, const std::vector<DiscoveredHost>& discovered) {
    // Held until the record is saved and the pairing moved into place.
    const HostsFileLock lock;
    std::optional<std::pair<std::string, std::string>> pairing;
    {
        auto file = win::enrollment_journal_at(staging, win::EnrollmentScope::user);
        pairing = completed_pairing(*file);
    }
    if (!pairing) return std::nullopt;
    if (!valid_route_ipv4(pairing->second)) throw std::runtime_error("paired address is not admissible");
    const auto id = pairing->first;
    const auto label = pairing->second;
    const auto paired = parse_ipv4(label);
    // The host advertised at the paired address names the new record and
    // gives its device id, when exactly one device id answers there.
    std::optional<DiscoveredHost> here;
    bool ambiguous = false;
    for (const auto& entry : discovered) {
        if (entry.ipv4 != *paired) continue;
        if (here && here->device_id != entry.device_id) ambiguous = true;
        here = entry;
    }
    if (ambiguous) here.reset();
    auto directory = open_host_directory();
    if (!directory.find(id)) {
        directory.add(PairedHost{
            .pairing_id = id,
            .name = here && host::valid_device_name(here->instance) ? here->instance : label,
            .host_device_id = here ? here->device_id : std::string{},
            .label_ipv4 = label,
            .addresses = {label},
            .paired_at = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now()),
            .selector = true,
        });
        directory.save(hosts_file());
    }
    // Error codes, not filesystem_error: its text would name the path.
    std::error_code moved;
    std::filesystem::rename(staging, hosts_root() / id, moved);
    if (moved) throw std::runtime_error("pairing could not be moved into place");
    return id;
}

std::vector<DiscoveredHost> discover_hosts(const std::chrono::milliseconds duration) {
    try {
        platform::windows::DnsSdDiscovery discovery;
        discovery.start();
        std::this_thread::sleep_for(duration);
        auto hosts = discovery.hosts();
        discovery.stop();
        return hosts;
    } catch (const std::exception&) {
        return {};  // discovery only adds routes; without it the stored ones remain
    }
}

}  // namespace rwn::viewer

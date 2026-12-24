#pragma once
// The controller's paired Windows hosts: one record per pairing in
// %LOCALAPPDATA%\LanPilot\hosts\hosts.json, each pairing's journal in
// %LOCALAPPDATA%\LanPilot\hosts\<pairing-id>\ (user scope).
//
// A record's addresses, and every address discovery reports, are only
// routes: where to try to reach the host. Trust stays with the pairing's
// journal (its root, pinned server certificate and client identity) and the
// label it was paired with. Nothing discovered ever changes a record's
// pairing id, label, name or device id.
#include "rwn/platform/windows/dns_sd_discovery.hpp"
#include "rwn/platform/windows/enrollment_journal.hpp"
#include "rwn/transport/tls_byte_channel.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <exception>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace rwn::viewer {

using platform::windows::DiscoveredHost;

// Fixed caps for hosts.json; every value read from it is checked against
// them before it is used or stored.
inline constexpr std::size_t maximum_paired_hosts = 64;
inline constexpr std::size_t maximum_host_addresses = 8;
inline constexpr std::size_t maximum_hosts_file_bytes = 64U * 1024U;
// At most this many candidates are tried per connect.
inline constexpr std::size_t maximum_connect_candidates = 8;

struct PairedHost {
    std::string pairing_id;      // 24 lowercase hex = pairing_id(tag of the journal's root)
    std::string name;            // 1..64 bytes, rwn::host::valid_device_name
    std::string host_device_id;  // "" (unknown) or the host's DNS-SD id: 32 lowercase hex
    std::string label_ipv4;      // the address paired with: the certificate's verification label
    std::vector<std::string> addresses;  // admissible IPv4, most recent first, at most 8
    std::chrono::sys_seconds paired_at{};
    // False only for the record imported from the old windows_client slot:
    // that host is a v1 Windows LAN host, which does not read a pairing
    // selector, so none is sent to it.
    bool selector{true};

    friend bool operator==(const PairedHost&, const PairedHost&) = default;
};

// True for a route: any unicast IPv4 or loopback, whatever its prefix (not
// 0.x, 224.x-239.x or 240.x and above: is_enrollment_ipv4, what
// parse_route_ipv4 accepts) in strict dotted form
// ("192.168.0.15": no leading zeros, no spaces, four parts).
[[nodiscard]] bool valid_route_ipv4(std::string_view address) noexcept;
[[nodiscard]] std::string ipv4_text(const std::array<std::byte, 4>& address);

// hosts.json:
// {"version":1,"legacy_imported":true,["legacy_pending":"<id>",]"hosts":[
//  {"pairing_id":"<24 hex>","name":"...","host_device_id":"",
//   "label_ipv4":"192.168.0.15","addresses":["192.168.0.15"],
//   "paired_at":1766140800,"selector":true}]}
// Loading fails closed: anything but a missing file or a complete,
// schema-exact document throws, with the reader of trusted-devices.json.
class HostDirectory {
public:
    HostDirectory() = default;

    // Missing file -> empty directory. Anything else that is not a regular
    // file of at most 64 KiB holding a schema-exact document throws
    // std::runtime_error.
    [[nodiscard]] static HostDirectory load(const std::filesystem::path& path);
    // Temp file in the same directory, flushed, then atomically replaces
    // `path`. A crash leaves the old file or the new one.
    void save(const std::filesystem::path& path) const;

    // A new pairing. Throws std::invalid_argument for an invalid record and
    // when its pairing id is already listed, std::length_error past 64.
    void add(PairedHost host);
    // Final fix wave I3 (移除): drops `pairing_id`'s record (and a pending
    // import of it). False when it is not listed.
    bool remove(std::string_view pairing_id);
    [[nodiscard]] const PairedHost* find(std::string_view pairing_id) const;
    [[nodiscard]] const std::vector<PairedHost>& hosts() const;

    // A connect through `address` verified this pairing: it becomes the
    // most recent address (at most 8 kept). Only the address list changes.
    // Throws std::invalid_argument for an unknown pairing or an address
    // that is not a route (valid_route_ipv4).
    void record_success(const std::string& pairing_id, std::string address);

    // Final review C4 (--add-host-route): adds `address` as one more route
    // of `pairing_id`, after its stored routes (candidates() still tries
    // other addresses before 100.64/10). Only the address list changes: never
    // the label, name, device id or selector, and the pins live in the
    // journal. False (nothing changed) when the address is already listed.
    // Throws std::invalid_argument, with a message for the user, for an
    // unknown pairing, an address that is not a route (valid_route_ipv4),
    // or a record that already has 8 addresses (nothing is dropped).
    bool add_route(const std::string& pairing_id, std::string address);
    // Addresses to try, in order, at most 8: ONE discovered address of this
    // host's device id (by stored address when the id is unknown), then the
    // stored addresses with other addresses before 100.64/10 (each most recent
    // first). Every stored address keeps its slot: a new discovered one is
    // left out of a record with 8. Discovered non-routes are ignored.
    // Throws std::invalid_argument for an unknown pairing.
    [[nodiscard]] std::vector<std::string> candidates(const std::string& pairing_id,
                                                      const std::vector<DiscoveredHost>& discovered) const;

    // The one-time import of the old single windows_client slot.
    [[nodiscard]] bool legacy_imported() const noexcept { return legacy_imported_; }
    void set_legacy_imported() noexcept { legacy_imported_ = true; }
    // The imported record whose journal still lives in the old slot: it
    // moves under hosts\ only after a connect through it verified.
    [[nodiscard]] const std::optional<std::string>& legacy_pending() const noexcept { return legacy_pending_; }
    void set_legacy_pending(std::optional<std::string> pairing_id);

    // {"version":1,"hosts":[...]}: the records only, for --list-hosts.
    [[nodiscard]] std::string list_json() const;

private:
    std::vector<PairedHost> hosts_;
    bool legacy_imported_{};
    std::optional<std::string> legacy_pending_;
};

// Connects through the first of `routes` that reaches this pairing's host,
// trying at most maximum_connect_candidates of them in order.
// attempt(route, verified) connects through one route and sets `verified`
// once the host there has proven it holds this pairing (the TLS handshake
// with the pairing's pins succeeded). Only an error before that moves on to
// the next route. An error after it (the host refused, granted less, ended
// the session) is the host's answer and is final, as is any error once
// stopped() is true. Otherwise one of the routes' errors is rethrown: a host
// with another identity than the pairing's (transport::TlsPeerNotPinned)
// wins over the others (final review m7), and what a host answered over an
// address that was not reached (transport::TlsTransportInterrupted), which
// says nothing about the pairing and is the only one worth another try. Of
// those, a computer that took the connection and closed it (not_secured) wins
// over one that was never there. Neither counts when only a route from more()
// answered while the host was known to be elsewhere (`routes`): it may only be
// asleep, and another computer may have that address by now. Among equals the
// last.
// more() is asked, once, for further routes when none of `routes` reached the
// host: finding them takes a moment, which a dropped session whose host still
// has its address need not wait for. A route is never tried twice.
template <typename More, typename Stopped, typename Attempt>
auto connect_first_route(std::vector<std::string> routes, More&& more, Stopped&& stopped, Attempt&& attempt) {
    std::exception_ptr unreached;
    std::exception_ptr not_secured;
    std::exception_ptr answered;
    std::exception_ptr not_pinned;
    const auto known = routes.size();
    std::size_t index = 0;
    for (bool all_known = false;; all_known = true) {
        for (; index < std::min(routes.size(), maximum_connect_candidates); ++index) {
            bool verified = false;
            try {
                return attempt(routes[index], verified);
            } catch (const transport::TlsPeerNotPinned&) {
                if (verified || stopped()) throw;
                if (!not_pinned) not_pinned = std::current_exception();
            } catch (const transport::TlsTransportInterrupted& error) {
                if (verified || stopped()) throw;
                if (error.reason() != transport::TlsTransportInterrupted::Reason::not_secured)
                    unreached = std::current_exception();
                else if (known == 0 || index < known)
                    not_secured = std::current_exception();
            } catch (const std::exception&) {
                if (verified || stopped()) throw;
                if (known == 0 || index < known) answered = std::current_exception();
            }
        }
        if (all_known) break;
        for (auto& route : more())
            if (std::ranges::find(routes, route) == routes.end()) routes.push_back(std::move(route));
    }
    if (routes.empty()) throw std::runtime_error("No address is known for this Windows host.");
    std::rethrow_exception(not_pinned ? not_pinned : answered ? answered : not_secured ? not_secured : unreached);
}
template <typename Stopped, typename Attempt>
auto connect_first_route(const std::vector<std::string>& routes, Stopped&& stopped, Attempt&& attempt) {
    return connect_first_route(routes, [] { return std::vector<std::string>{}; }, std::forward<Stopped>(stopped),
                               std::forward<Attempt>(attempt));
}

// Final review m7: what the Viewer shows (UTF-8) when a paired Windows host
// answers with another identity.
[[nodiscard]] inline std::string host_identity_changed_text(const bool chinese) {
    return chinese ? "\u5c0d\u65b9\u8eab\u5206\u5df2\u6539\u8b8a\uff0c\u8acb\u91cd\u65b0\u914d\u5c0d"
                   : "The remote computer's identity changed. Pair again.";
}

// The candidates for `pairing_id` from hosts.json as it is now, read again
// on every call so a reconnect tries the routes remembered since.
[[nodiscard]] std::vector<std::string> paired_host_routes(const std::filesystem::path& hosts_file,
                                                          const std::string& pairing_id,
                                                          const std::vector<DiscoveredHost>& discovered);

// `rwn-viewer --add-host-route <pairing-id> <ipv4>`: HostDirectory::add_route
// on `hosts_file` as it is now, saved with the atomic replace (the same
// load, change, save as every other hosts.json write) only when it changed.
// Errors name the paired hosts file.
enum class AddRouteResult { added, already_present };
AddRouteResult add_host_route(const std::filesystem::path& hosts_file, const std::string& pairing_id,
                              const std::string& address);

// Final fix wave I3: 移除 on a Windows device row. Under HostsFileLock, the
// pairing's certificates and keys are forgotten first (`forget`, given the
// pairing's journal directory); only when that succeeds do the record leave
// `hosts_file` and `journal_directory` (no link inside) get deleted. A
// forget that fails or throws leaves everything for a later attempt.
enum class ForgetHostResult { removed, not_found, incomplete };
using ForgetPairing = std::function<bool(const std::filesystem::path& journal_directory)>;
ForgetHostResult forget_paired_host(const std::filesystem::path& hosts_file,
                                    const std::filesystem::path& journal_directory, const std::string& pairing_id,
                                    const ForgetPairing& forget);

// ---- the current user's directory (Windows) ----

// %LOCALAPPDATA%\LanPilot\hosts, created on first use as a protected
// directory of the current user and SYSTEM.
[[nodiscard]] std::filesystem::path hosts_root();
// hosts_root() / "hosts.json".
[[nodiscard]] std::filesystem::path hosts_file();
// Loads hosts.json and, once, imports the old windows_client slot as the
// first record (non-destructively: the old slot stays where it is).
[[nodiscard]] HostDirectory open_host_directory();
// Where `pairing_id`'s journal lives: hosts_root()/<id>, or the old slot
// while its import is pending.
[[nodiscard]] std::filesystem::path host_journal_directory(const HostDirectory&, const std::string& pairing_id);
// forget_paired_host for the current user's hosts.json and the pairing's
// journal (hosts_root()/<id>, or the old slot of a pending import), with the
// user-scope key and identity stores (CredentialInstaller::forget).
ForgetHostResult forget_paired_host(const std::string& pairing_id);
// After a verified connect: remembers `address` for `pairing_id` and, for a
// pending import, moves the old slot's journal under hosts\.
void remember_host_route(const std::string& pairing_id, const std::string& address);
// In-process serialization of hosts.json: promote_paired_host and
// remember_host_route hold it while they read, change and save the file;
// open_host_directory() holds it too (it may save the one-time import). A
// caller that must not wait (the app's periodic refresh) uses try_lock and
// skips its turn while a pairing is being promoted.
[[nodiscard]] std::recursive_mutex& hosts_file_mutex();
// Final fix wave M4: hosts.json is also changed by other processes (a
// connect's remember_host_route, --add-host-route, a second app build), so
// every load-change-save holds this named mutex too, after
// hosts_file_mutex(). Readers need neither: save() replaces the file
// atomically.
inline constexpr wchar_t hosts_file_mutex_name[] = L"Local\\LanPilot.Hosts";
// Both locks, in that order, until destroyed. `wait` waits (a bounded time,
// then throws std::runtime_error: nothing is changed); `try_only` takes them
// only when both are free at once (the app's refresh skips its turn
// otherwise). A named mutex that cannot be created fails closed (throws, or
// for try_only is not owned). An abandoned mutex is taken over: save() is
// atomic, so the file is a whole one.
class HostsFileLock {
public:
    enum class Mode { wait, try_only };
    explicit HostsFileLock(Mode mode = Mode::wait);
    ~HostsFileLock();
    HostsFileLock(const HostsFileLock&) = delete;
    HostsFileLock& operator=(const HostsFileLock&) = delete;
    [[nodiscard]] bool owns_lock() const noexcept { return owned_; }

private:
    std::unique_lock<std::recursive_mutex> local_;
    void* named_{};  // HANDLE
    bool owned_{};
};
// Moves a completed pairing from `staging` to hosts_root()/<id> and adds its
// record; returns the id, or nullopt when `staging` holds no completed
// pairing. Throws when a completed pairing cannot be moved into place.
// `discovered` may show the host at the paired address: that one entry's
// device id and instance name are stored with the new record.
std::optional<std::string> promote_paired_host(const std::filesystem::path& staging,
                                               const std::vector<DiscoveredHost>& discovered);
// Browses DNS-SD for `duration`; empty when discovery is unavailable.
[[nodiscard]] std::vector<DiscoveredHost> discover_hosts(std::chrono::milliseconds duration);

}  // namespace rwn::viewer

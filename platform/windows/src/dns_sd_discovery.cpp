#include "rwn/platform/windows/dns_sd_discovery.hpp"

#include "rwn/platform/enrollment_tcp.hpp"

#include <algorithm>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <utility>

namespace rwn::platform::windows {
namespace {

// A resolve that does not complete in this time is cancelled; one whose
// cancellation is not confirmed in the second time is left to its callback.
constexpr DWORD resolve_wait_milliseconds = 2000;
constexpr DWORD cancel_wait_milliseconds = 1000;
constexpr std::size_t maximum_name_characters = 255;
constexpr std::size_t maximum_txt_pairs = 16;
constexpr std::size_t maximum_txt_characters = 255;

std::string utf8(const std::wstring_view text) {
    if (text.empty() || text.size() > maximum_name_characters) return {};
    const auto size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
                                          nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string out(static_cast<std::size_t>(size), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), out.data(),
                            size, nullptr, nullptr) != size)
        return {};
    return out;
}

bool same_ascii_case_insensitive(const std::wstring_view left, const std::wstring_view right) {
    return left.size() == right.size() && std::equal(left.begin(), left.end(), right.begin(), [](wchar_t a, wchar_t b) {
               if (a >= L'A' && a <= L'Z') a = static_cast<wchar_t>(a - L'A' + L'a');
               if (b >= L'A' && b <= L'Z') b = static_cast<wchar_t>(b - L'A' + L'a');
               return a == b;
           });
}

// Bounded copy of a NUL-terminated string from the resolver; nullopt when
// absent or longer than `maximum`.
std::optional<std::wstring> bounded(const wchar_t* text, const std::size_t maximum) {
    if (!text) return std::nullopt;
    const auto length = wcsnlen(text, maximum + 1U);
    if (length > maximum) return std::nullopt;
    return std::wstring(text, length);
}

}  // namespace

struct DnsSdDiscovery::State {
    explicit State(std::wstring type) : service_type(std::move(type)) {}
    ~State() {
        if (browse_done) CloseHandle(browse_done);
        if (stop_event) CloseHandle(stop_event);
    }
    State(const State&) = delete;
    State& operator=(const State&) = delete;

    const std::wstring service_type;
    DNS_SERVICE_BROWSE_REQUEST request{};
    DNS_SERVICE_CANCEL cancellation{};
    // Set by a browse callback with a status other than success: the
    // browse is over (cancelled or failed) and no further callback comes.
    HANDLE browse_done{};
    HANDLE stop_event{};
    std::mutex mutex;
    std::condition_variable wake;
    std::vector<std::wstring> names;               // full names seen, at most 64
    std::map<std::wstring, DiscoveredHost> found;  // by full name, at most 64
    std::deque<std::wstring> queue;                // awaiting a resolve, at most 64
    bool running{};
    bool stopping{};
    std::thread worker;

    static void WINAPI browse_callback(const DWORD status, void* const context, DNS_RECORD* const records) {
        auto* state = static_cast<State*>(context);
        // The browse API is Unicode whatever this unit's character set.
        if (status == ERROR_SUCCESS && state && records) state->observe(reinterpret_cast<const DNS_RECORDW*>(records));
        if (records) DnsRecordListFree(records, DnsFreeRecordList);
        if (status != ERROR_SUCCESS && state) SetEvent(state->browse_done);
    }

    void observe(const DNS_RECORDW* records) {
        std::lock_guard lock(mutex);
        if (stopping) return;
        std::size_t count = 0;
        for (auto* record = records; record != nullptr && count < 256; record = record->pNext, ++count) {
            if (record->wType != DNS_TYPE_PTR) continue;
            const auto name = bounded(record->Data.PTR.pNameHost, maximum_name_characters);
            if (!name || name->empty()) continue;
            const auto known = std::ranges::find(names, *name);
            if (record->dwTtl == 0) {  // a goodbye: the instance left
                if (known != names.end()) names.erase(known);
                found.erase(*name);
                std::erase(queue, *name);
                continue;
            }
            if (known == names.end()) {
                if (names.size() >= maximum_discovered_hosts) continue;
                names.push_back(*name);
            }
            // Resolve again on every announcement: the address may change.
            if (std::ranges::find(queue, *name) == queue.end() && queue.size() < maximum_discovered_hosts)
                queue.push_back(*name);
        }
        wake.notify_one();
    }

    struct Resolve {
        HANDLE done{};
        DWORD status{ERROR_IO_PENDING};
        PDNS_SERVICE_INSTANCE instance{};
        std::wstring name;
        DNS_SERVICE_RESOLVE_REQUEST request{};
        DNS_SERVICE_CANCEL cancellation{};

        static void WINAPI completed(const DWORD status, void* const context, PDNS_SERVICE_INSTANCE instance) {
            auto* self = static_cast<Resolve*>(context);
            self->instance = instance;
            self->status = status;
            SetEvent(self->done);
        }
    };

    std::optional<DiscoveredHost> resolve(const std::wstring& name) {
        auto pending = std::make_unique<Resolve>();
        pending->done = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!pending->done) return std::nullopt;
        pending->name = name;
        pending->request.Version = DNS_QUERY_REQUEST_VERSION1;
        pending->request.InterfaceIndex = 0;
        pending->request.QueryName = pending->name.data();
        pending->request.pResolveCompletionCallback = &Resolve::completed;
        pending->request.pQueryContext = pending.get();
        if (DnsServiceResolve(&pending->request, &pending->cancellation) != DNS_REQUEST_PENDING) {
            CloseHandle(pending->done);
            return std::nullopt;
        }
        const HANDLE waits[] = {pending->done, stop_event};
        if (WaitForMultipleObjects(2, waits, FALSE, resolve_wait_milliseconds) != WAIT_OBJECT_0) {
            static_cast<void>(DnsServiceResolveCancel(&pending->cancellation));
            if (WaitForSingleObject(pending->done, cancel_wait_milliseconds) != WAIT_OBJECT_0) {
                // The callback may still run: keep its context alive.
                static_cast<void>(pending.release());
                return std::nullopt;
            }
        }
        std::optional<DiscoveredHost> result;
        if (pending->status == ERROR_SUCCESS && pending->instance) {
            const auto& instance = *pending->instance;
            const auto full = bounded(instance.pszInstanceName, maximum_name_characters);
            std::vector<std::pair<std::wstring, std::wstring>> txt;
            bool txt_ok = instance.dwPropertyCount <= maximum_txt_pairs &&
                          (instance.dwPropertyCount == 0 || (instance.keys && instance.values));
            for (DWORD index = 0; txt_ok && index < instance.dwPropertyCount; ++index) {
                const auto key = bounded(instance.keys[index], maximum_txt_characters);
                const auto value = bounded(instance.values[index], maximum_txt_characters);
                if (!key || !value) txt_ok = false;
                else txt.emplace_back(*key, *value);
            }
            if (full && txt_ok)
                result = detail::discovered_host(*full, service_type, instance.ip4Address, instance.wPort, txt);
        }
        if (pending->instance) DnsServiceFreeInstance(pending->instance);
        CloseHandle(pending->done);
        return result;
    }

    void run() {
        for (;;) {
            std::wstring name;
            {
                std::unique_lock lock(mutex);
                wake.wait(lock, [&] { return stopping || !queue.empty(); });
                if (stopping) return;
                name = std::move(queue.front());
                queue.pop_front();
            }
            auto host = resolve(name);
            std::lock_guard lock(mutex);
            if (stopping) return;
            // Only an instance still announced is kept.
            if (host && std::ranges::find(names, name) != names.end()) found[name] = std::move(*host);
            else found.erase(name);
        }
    }
};

DnsSdDiscovery::DnsSdDiscovery(std::wstring service_type)
    : service_type_(std::move(service_type)) {
    if (service_type_.empty() || service_type_.size() > maximum_name_characters) {
        throw std::invalid_argument("DNS-SD service type must not be empty");
    }
}

DnsSdDiscovery::~DnsSdDiscovery() {
    stop();
}

void DnsSdDiscovery::start() {
    if (state_ && running()) throw std::logic_error("DNS-SD browse is already running");
    auto state = std::make_shared<State>(service_type_);
    state->browse_done = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    state->stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!state->browse_done || !state->stop_event) throw std::runtime_error("Windows DNS-SD browse could not start");
    state->request.Version = DNS_QUERY_REQUEST_VERSION1;
    state->request.InterfaceIndex = 0;
    state->request.QueryName = state->service_type.c_str();
    state->request.pBrowseCallback = &State::browse_callback;
    state->request.pQueryContext = state.get();
    state->running = true;
    state->worker = std::thread([raw = state.get()] { raw->run(); });
    state_ = std::move(state);
    const auto status = DnsServiceBrowse(&state_->request, &state_->cancellation);
    if (status != ERROR_SUCCESS && status != DNS_REQUEST_PENDING) {
        // The browse never started: no callback can come.
        SetEvent(state_->browse_done);
        stop();
        throw std::runtime_error("Windows DNS-SD browse could not start");
    }
}

void DnsSdDiscovery::stop() noexcept {
    if (!state_) return;
    {
        std::lock_guard lock(state_->mutex);
        if (!state_->running) return;
        state_->running = false;
        state_->stopping = true;
    }
    SetEvent(state_->stop_event);
    state_->wake.notify_all();
    if (WaitForSingleObject(state_->browse_done, 0) != WAIT_OBJECT_0) {
        static_cast<void>(DnsServiceBrowseCancel(&state_->cancellation));
        if (WaitForSingleObject(state_->browse_done, cancel_wait_milliseconds) != WAIT_OBJECT_0) {
            // The browse callback may still run: keep its context alive.
            static_cast<void>(new std::shared_ptr<State>(state_));
        }
    }
    if (state_->worker.joinable()) state_->worker.join();
}

bool DnsSdDiscovery::running() const {
    if (!state_) return false;
    std::lock_guard lock(state_->mutex);
    return state_->running;
}

std::vector<std::string> DnsSdDiscovery::instance_names() const {
    std::vector<std::string> names;
    if (!state_) return names;
    std::lock_guard lock(state_->mutex);
    for (const auto& name : state_->names)
        if (auto text = utf8(name); !text.empty()) names.push_back(std::move(text));
    return names;
}

std::vector<DiscoveredHost> DnsSdDiscovery::hosts() const {
    std::vector<DiscoveredHost> hosts;
    if (!state_) return hosts;
    std::lock_guard lock(state_->mutex);
    for (const auto& [name, host] : state_->found) hosts.push_back(host);
    return hosts;
}

}  // namespace rwn::platform::windows

namespace rwn::platform::windows::detail {

std::optional<DiscoveredHost> discovered_host(const std::wstring_view full_name, const std::wstring_view service_type,
                                              const IP4_ADDRESS* const ipv4, const std::uint16_t port,
                                              const std::vector<std::pair<std::wstring, std::wstring>>& txt) {
    // "<label>.<service type>", the label as the host builds it
    // (detail::dns_sd_instance_name): 1..63 characters, no dot, no control.
    if (service_type.empty() || full_name.size() <= service_type.size() + 1U ||
        full_name.size() > maximum_name_characters)
        return std::nullopt;
    const auto label = full_name.substr(0, full_name.size() - service_type.size() - 1U);
    if (full_name[label.size()] != L'.' ||
        !same_ascii_case_insensitive(full_name.substr(label.size() + 1U), service_type))
        return std::nullopt;
    if (label.empty() || label.size() > 63 || label.find(L'.') != std::wstring_view::npos ||
        std::ranges::any_of(label, [](const wchar_t c) { return c < 0x20 || (c >= 0x7f && c <= 0x9f); }))
        return std::nullopt;
    DiscoveredHost host;
    host.instance = utf8(label);
    if (host.instance.empty()) return std::nullopt;
    // IP4_ADDRESS holds the address in network byte order.
    if (!ipv4 || port == 0) return std::nullopt;
    std::memcpy(host.ipv4.data(), ipv4, host.ipv4.size());
    if (!enrollment::admissible_source_ipv4(host.ipv4)) return std::nullopt;
    host.port = port;
    // Exactly the TXT of host_dns_sd_txt: v=2, id=<32 lowercase hex>,
    // os=windows, each once and nothing else.
    if (txt.size() != 3) return std::nullopt;
    bool version{}, system{}, id{};
    for (const auto& [key, value] : txt) {
        if (key == L"v" && !version && value == L"2") {
            version = true;
        } else if (key == L"os" && !system && value == L"windows") {
            system = true;
        } else if (key == L"id" && !id && value.size() == 32 &&
                   std::ranges::all_of(value, [](const wchar_t c) {
                       return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f');
                   })) {
            id = true;
            host.device_id.assign(value.begin(), value.end());
        } else {
            return std::nullopt;
        }
    }
    if (!version || !system || !id) return std::nullopt;
    return host;
}

}  // namespace rwn::platform::windows::detail

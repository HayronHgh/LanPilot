// The LanPilotHost service: helper supervision, the two pipes, SendSAS,
// installation and the firewall rules. See host_service.hpp.
#include "rwn/platform/windows/host_service.hpp"

#include "rwn/core/enrollment_credentials.hpp"
#include "rwn/platform/windows/debug_log.hpp"
#include "rwn/platform/windows/enrollment_identity.hpp"
#include "rwn/platform/windows/enrollment_key.hpp"
#include "rwn/platform/windows/host_install.hpp"
#include "rwn/platform/windows/host_paths.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netfw.h>
#include <oleauto.h>
#include <wtsapi32.h>
#include <wrl/client.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string_view>
#include <utility>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

namespace rwn::platform::windows {
namespace {

using Microsoft::WRL::ComPtr;
using Clock = std::chrono::steady_clock;

// CLSID_NetFwPolicy2 and CLSID_NetFwRule, spelled out so no uuid library is needed.
constexpr CLSID firewall_policy_clsid{0xe2b3c97f, 0x6ae1, 0x41ac, {0x81, 0x7a, 0xf6, 0xf9, 0x21, 0x66, 0xd7, 0xdd}};
constexpr CLSID firewall_rule_clsid{0x2c5bc43e, 0x3369, 0x4c33, {0xab, 0x0c, 0xbe, 0x94, 0x69, 0x67, 0x7a, 0xf4}};
constexpr wchar_t sas_policy_key[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
constexpr wchar_t sas_policy_value[] = L"SoftwareSASGeneration";
constexpr wchar_t previous_sas_value[] = L"PreviousSoftwareSASGeneration";
constexpr DWORD sas_value_absent = 0xFFFFFFFFU;
constexpr wchar_t firewall_group[] = L"LanPilot";
constexpr auto helper_reply_timeout = std::chrono::seconds{5};
constexpr auto management_read_timeout = std::chrono::seconds{2};
// A helper that ran this long had started fine: its next restart is quick.
constexpr auto helper_healthy_after = std::chrono::seconds{60};
constexpr auto interface_poll = std::chrono::seconds{30};

[[noreturn]] void fail(const char* what, const DWORD error = GetLastError()) {
    throw std::system_error(static_cast<int>(error), std::system_category(), what);
}

struct Handle {
    HANDLE value{};
    Handle() = default;
    explicit Handle(const HANDLE handle) : value(handle) {}
    ~Handle() { reset(); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : value(std::exchange(other.value, nullptr)) {}
    Handle& operator=(Handle&& other) noexcept {
        if (this != &other) {
            reset();
            value = std::exchange(other.value, nullptr);
        }
        return *this;
    }
    void reset() noexcept {
        if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value);
        value = nullptr;
    }
};

struct ServiceHandle {
    SC_HANDLE value{};
    explicit ServiceHandle(const SC_HANDLE handle) : value(handle) {}
    ~ServiceHandle() {
        if (value) CloseServiceHandle(value);
    }
    ServiceHandle(const ServiceHandle&) = delete;
    ServiceHandle& operator=(const ServiceHandle&) = delete;
};

struct RegistryKey {
    HKEY value{};
    RegistryKey() = default;
    ~RegistryKey() {
        if (value) RegCloseKey(value);
    }
    RegistryKey(const RegistryKey&) = delete;
    RegistryKey& operator=(const RegistryKey&) = delete;
};

class ComScope {
public:
    ComScope() : result_(CoInitializeEx(nullptr, COINIT_MULTITHREADED)) {
        if (FAILED(result_) && result_ != RPC_E_CHANGED_MODE) throw std::runtime_error("COM unavailable");
    }
    ~ComScope() {
        if (SUCCEEDED(result_)) CoUninitialize();
    }
    ComScope(const ComScope&) = delete;
    ComScope& operator=(const ComScope&) = delete;

private:
    HRESULT result_;
};

class Bstr {
public:
    explicit Bstr(const std::wstring_view text)
        : value_(SysAllocStringLen(text.data(), static_cast<UINT>(text.size()))) {
        if (!value_) throw std::bad_alloc();
    }
    ~Bstr() { SysFreeString(value_); }
    Bstr(const Bstr&) = delete;
    Bstr& operator=(const Bstr&) = delete;
    [[nodiscard]] BSTR get() const noexcept { return value_; }

private:
    BSTR value_;
};

void require(const HRESULT result, const char* what) {
    if (FAILED(result)) fail(what, static_cast<DWORD>(result));
}

std::wstring widen(const std::string_view text) {
    if (text.empty()) return {};
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
                                         nullptr, 0);
    if (size <= 0) return L"?";
    std::wstring wide(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), wide.data(), size);
    return wide;
}

std::filesystem::path own_executable() {
    std::wstring path(MAX_PATH, L'\0');
    for (int attempt = 0; attempt < 4; ++attempt) {
        const auto length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
        if (length == 0) fail("executable path unavailable");
        if (length < path.size()) {
            path.resize(length);
            return path;
        }
        path.resize(path.size() * 2U);
    }
    throw std::runtime_error("executable path too long");
}

// ---- SendSAS ------------------------------------------------------------------

void send_secure_attention_sequence() {
    // sas.dll from System32 only; loaded per call, so a host that never
    // sends Ctrl+Alt+Del never loads it.
    const HMODULE sas = LoadLibraryExW(L"sas.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!sas) fail("sas.dll unavailable");
    using SendSas = VOID(WINAPI*)(BOOL);
    const auto send = reinterpret_cast<SendSas>(reinterpret_cast<void*>(GetProcAddress(sas, "SendSAS")));
    if (!send) {
        const auto error = GetLastError();
        FreeLibrary(sas);
        fail("SendSAS unavailable", error);
    }
    send(FALSE);  // FALSE: the caller is a service
    FreeLibrary(sas);
}

// ---- Firewall -----------------------------------------------------------------

// ---- Firewall rule snapshots ------------------------------------------------------
// A failed install puts the rules it changed back exactly as they were. A
// rule is read and rebuilt through its automation interface, by property
// name, so every property the system has (INetFwRule, INetFwRule2 and
// INetFwRule3: edge traversal options, package and user lists, ...) is kept
// whatever the SDK headers call it.

class Variant {
public:
    Variant() noexcept { VariantInit(&value_); }
    ~Variant() { VariantClear(&value_); }
    Variant(const Variant& other) : Variant() {
        require(VariantCopy(&value_, const_cast<VARIANT*>(&other.value_)), "firewall rule copy");
    }
    Variant& operator=(const Variant& other) {
        if (this != &other) {
            VariantClear(&value_);
            require(VariantCopy(&value_, const_cast<VARIANT*>(&other.value_)), "firewall rule copy");
        }
        return *this;
    }
    [[nodiscard]] VARIANT* get() noexcept { return &value_; }
    [[nodiscard]] const VARIANT& value() const noexcept { return value_; }

private:
    VARIANT value_;
};

[[nodiscard]] bool same_variant(const VARIANT& a, const VARIANT& b);

[[nodiscard]] bool same_array(SAFEARRAY* const a, SAFEARRAY* const b) {
    if (!a || !b) return a == b;
    if (SafeArrayGetDim(a) != 1 || SafeArrayGetDim(b) != 1) return false;
    LONG a_low{}, a_high{}, b_low{}, b_high{};
    require(SafeArrayGetLBound(a, 1, &a_low), "firewall rule array");
    require(SafeArrayGetUBound(a, 1, &a_high), "firewall rule array");
    require(SafeArrayGetLBound(b, 1, &b_low), "firewall rule array");
    require(SafeArrayGetUBound(b, 1, &b_high), "firewall rule array");
    if (a_high - a_low != b_high - b_low) return false;
    for (LONG at = 0; at <= a_high - a_low; ++at) {
        Variant left, right;
        LONG left_index = a_low + at, right_index = b_low + at;
        require(SafeArrayGetElement(a, &left_index, left.get()), "firewall rule array element");
        require(SafeArrayGetElement(b, &right_index, right.get()), "firewall rule array element");
        if (!same_variant(left.value(), right.value())) return false;
    }
    return true;
}

bool same_variant(const VARIANT& a, const VARIANT& b) {
    if (a.vt != b.vt) return false;
    switch (a.vt) {
    case VT_EMPTY:
    case VT_NULL:
        return true;
    case VT_BSTR: {
        const auto size = SysStringLen(a.bstrVal);
        return size == SysStringLen(b.bstrVal) &&
               (size == 0 || std::wstring_view(a.bstrVal, size) == std::wstring_view(b.bstrVal, size));
    }
    case VT_BOOL:
        return a.boolVal == b.boolVal;
    case VT_I4:
        return a.lVal == b.lVal;
    case VT_ARRAY | VT_VARIANT:
        return same_array(a.parray, b.parray);
    default:
        return VarCmp(const_cast<VARIANT*>(&a), const_cast<VARIANT*>(&b), LOCALE_USER_DEFAULT, 0) == VARCMP_EQ;
    }
}

// In the order a new rule takes them: the protocol before its ports and
// ICMP types, Enabled last.
constexpr std::array<const wchar_t*, 25> firewall_rule_properties{
    L"Name", L"Description", L"ApplicationName", L"ServiceName", L"Protocol", L"LocalPorts", L"RemotePorts",
    L"IcmpTypesAndCodes", L"LocalAddresses", L"RemoteAddresses", L"Direction", L"Interfaces", L"InterfaceTypes",
    L"Grouping", L"Profiles", L"Action", L"EdgeTraversal", L"EdgeTraversalOptions", L"LocalAppPackageId",
    L"LocalUserOwner", L"LocalUserAuthorizedList", L"RemoteUserAuthorizedList", L"RemoteMachineAuthorizedList",
    L"SecureFlags", L"Enabled"};

// The ports as a rule takes them. The firewall reads the IP-HTTPS keyword
// back as "IPHTTPS," but takes it only as IPHTTPSIn (local ports) or
// IPHTTPSOut (remote ports); every other list is written as it was read.
[[nodiscard]] std::wstring writable_ports(const std::wstring_view read, const bool local) {
    std::wstring out;
    std::size_t begin = 0;
    while (begin <= read.size()) {
        const auto end = std::min(read.find(L',', begin), read.size());
        auto token = std::wstring(read.substr(begin, end - begin));
        if (token == L"IPHTTPS") token = local ? L"IPHTTPSIn" : L"IPHTTPSOut";
        if (!token.empty()) out += (out.empty() ? L"" : L",") + token;
        begin = end + 1;
    }
    return out;
}

[[nodiscard]] ComPtr<IDispatch> automation(INetFwRule* const rule) {
    ComPtr<IDispatch> dispatch;
    require(rule->QueryInterface(__uuidof(IDispatch), reinterpret_cast<void**>(dispatch.GetAddressOf())),
            "firewall rule automation");
    return dispatch;
}

[[nodiscard]] std::optional<DISPID> property_id(IDispatch* const dispatch, const wchar_t* const name) {
    DISPID id{};
    auto* text = const_cast<LPOLESTR>(name);
    if (FAILED(dispatch->GetIDsOfNames(IID_NULL, &text, 1, LOCALE_USER_DEFAULT, &id))) return std::nullopt;
    return id;
}

// Every property the rule has, read by name; one this system lacks is absent.
class SavedFirewallRule {
public:
    explicit SavedFirewallRule(INetFwRule* const rule) {
        const auto dispatch = automation(rule);
        for (std::size_t at = 0; at < firewall_rule_properties.size(); ++at)
            values_[at] = read(dispatch.Get(), firewall_rule_properties[at]);
    }

    // A new rule object with the same properties, not yet added. A property
    // that already has the saved value (a default) is not written. One the
    // rule refuses at its turn (a keyword port such as IPHTTPSIn needs a later
    // property first) is written again after all the others.
    [[nodiscard]] ComPtr<INetFwRule> build() const {
        ComPtr<INetFwRule> rule;
        require(CoCreateInstance(firewall_rule_clsid, nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwRule),
                                 reinterpret_cast<void**>(rule.GetAddressOf())),
                "firewall rule unavailable");
        const auto dispatch = automation(rule.Get());
        std::vector<std::size_t> pending;
        for (std::size_t at = 0; at < firewall_rule_properties.size(); ++at)
            if (values_[at] && put(dispatch.Get(), at) != S_OK) pending.push_back(at);
        for (const auto at : pending)
            if (const auto status = put(dispatch.Get(), at); status != S_OK)
                throw std::runtime_error("firewall rule " + narrow(firewall_rule_properties[at]) + " not restored (" +
                                         std::to_string(status) + ")");
        return rule;
    }

    // The first property that differs ("" when none).
    [[nodiscard]] std::string difference(const SavedFirewallRule& other) const {
        for (std::size_t at = 0; at < firewall_rule_properties.size(); ++at) {
            const auto& mine = values_[at];
            const auto& theirs = other.values_[at];
            if (mine.has_value() != theirs.has_value() ||
                (mine && !same_variant(mine->value(), theirs->value())))
                return narrow(firewall_rule_properties[at]);
        }
        return {};
    }

private:
    // Writes property `at` unless it already has the saved value; the result
    // of the write (S_OK when nothing was needed).
    [[nodiscard]] HRESULT put(IDispatch* const dispatch, const std::size_t at) const {
        const auto current = read(dispatch, firewall_rule_properties[at]);
        if (current && same_variant(current->value(), values_[at]->value())) return S_OK;
        const auto id = property_id(dispatch, firewall_rule_properties[at]);
        if (!id) return DISP_E_UNKNOWNNAME;
        Variant value(*values_[at]);
        const std::wstring_view property = firewall_rule_properties[at];
        if ((property == L"LocalPorts" || property == L"RemotePorts") && value.value().vt == VT_BSTR &&
            value.value().bstrVal) {
            const auto ports = writable_ports(
                std::wstring_view(value.value().bstrVal, SysStringLen(value.value().bstrVal)), property == L"LocalPorts");
            BSTR replaced = SysAllocStringLen(ports.data(), static_cast<UINT>(ports.size()));
            if (!replaced) throw std::bad_alloc();
            SysFreeString(value.get()->bstrVal);
            value.get()->bstrVal = replaced;
        }
        DISPID named = DISPID_PROPERTYPUT;
        DISPPARAMS parameters{value.get(), &named, 1, 1};
        EXCEPINFO exception{};
        const auto status = dispatch->Invoke(*id, IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYPUT, &parameters,
                                             nullptr, &exception, nullptr);
        SysFreeString(exception.bstrSource);
        SysFreeString(exception.bstrDescription);
        SysFreeString(exception.bstrHelpFile);
        if (status == DISP_E_EXCEPTION && FAILED(exception.scode)) return exception.scode;
        return FAILED(status) ? status : S_OK;
    }

    [[nodiscard]] static std::optional<Variant> read(IDispatch* const dispatch, const wchar_t* const name) {
        const auto id = property_id(dispatch, name);
        if (!id) return std::nullopt;
        Variant value;
        DISPPARAMS none{};
        if (FAILED(dispatch->Invoke(*id, IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &none, value.get(),
                                    nullptr, nullptr)))
            return std::nullopt;
        return value;
    }

    [[nodiscard]] static std::string narrow(const std::wstring_view text) {
        std::string out;
        for (const auto c : text) out += c < 0x80 ? static_cast<char>(c) : '?';
        return out;
    }

    std::array<std::optional<Variant>, firewall_rule_properties.size()> values_;
};

// Every rule of the firewall, in its order (it may hold several of one name).
template <class Visit>
void for_each_firewall_rule(INetFwRules* const rules, Visit&& visit) {
    ComPtr<IUnknown> unknown;
    require(rules->get__NewEnum(&unknown), "firewall rule enumeration");
    ComPtr<IEnumVARIANT> enumerator;
    require(unknown.As(&enumerator), "firewall rule enumeration");
    for (;;) {
        Variant item;
        ULONG fetched{};
        const auto status = enumerator->Next(1, item.get(), &fetched);
        require(status, "firewall rule enumeration");
        if (status != S_OK || fetched == 0) return;
        if (item.value().vt != VT_DISPATCH || !item.value().pdispVal) continue;
        ComPtr<INetFwRule> rule;
        if (FAILED(item.value().pdispVal->QueryInterface(__uuidof(INetFwRule),
                                                         reinterpret_cast<void**>(rule.GetAddressOf()))))
            continue;
        if (!visit(rule.Get())) return;
    }
}

class Firewall {
public:
    Firewall() {
        require(CoCreateInstance(firewall_policy_clsid, nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwPolicy2),
                                 reinterpret_cast<void**>(policy_.GetAddressOf())),
                "firewall unavailable");
        require(policy_->get_Rules(&rules_), "firewall rules unavailable");
    }

    [[nodiscard]] bool exists(const std::wstring& name) const {
        const Bstr bname(name);
        ComPtr<INetFwRule> rule;
        return SUCCEEDED(rules_->Item(bname.get(), &rule)) && rule;
    }

    void remove(const std::wstring& name) const {
        const Bstr bname(name);
        // Rules->Remove deletes one rule of that name per call.
        for (int count = 0; count < 16 && exists(name); ++count) require(rules_->Remove(bname.get()), "firewall rule removal");
        if (exists(name)) throw std::runtime_error("firewall rule could not be removed");
    }

    // TCP 45443 and 45444 inbound, allowed on every profile and interface:
    // a VPN adapter (Tailscale, Radmin VPN, Hamachi, ZeroTier) is often on
    // the Public profile. Who may connect is decided by the host itself: a
    // pairing needs the signed-in user's consent with the 16-group code
    // comparison, and a desktop session mTLS with the pinned certificates.
    void add(const std::wstring& name) const {
        remove(name);
        ComPtr<INetFwRule> rule;
        require(CoCreateInstance(firewall_rule_clsid, nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwRule),
                                 reinterpret_cast<void**>(rule.GetAddressOf())),
                "firewall rule unavailable");
        const Bstr bname(name);
        const Bstr description(L"LanPilot remote control on every network (TCP 45443, 45444)");
        const Bstr group(firewall_group);
        const Bstr ports(detail::firewall_local_ports);
        require(rule->put_Name(bname.get()), "firewall rule name");
        require(rule->put_Description(description.get()), "firewall rule description");
        require(rule->put_Grouping(group.get()), "firewall rule group");
        require(rule->put_Protocol(NET_FW_IP_PROTOCOL_TCP), "firewall rule protocol");
        require(rule->put_LocalPorts(ports.get()), "firewall rule ports");
        require(rule->put_Direction(NET_FW_RULE_DIR_IN), "firewall rule direction");
        require(rule->put_Action(NET_FW_ACTION_ALLOW), "firewall rule action");
        require(rule->put_Profiles(NET_FW_PROFILE2_ALL), "firewall rule profile");
        require(rule->put_Enabled(VARIANT_TRUE), "firewall rule enable");
        require(rules_->Add(rule.Get()), "firewall rule add");
    }

    // Every rule named `name`, as it is now (none when there is none).
    [[nodiscard]] std::vector<SavedFirewallRule> saved(const std::wstring& name) const {
        std::vector<SavedFirewallRule> found;
        if (!exists(name)) return found;
        for_each_firewall_rule(rules_.Get(), [&](INetFwRule* const rule) {
            BSTR raw{};
            require(rule->get_Name(&raw), "firewall rule name");
            const bool match = raw && std::wstring_view(raw, SysStringLen(raw)) == name;
            SysFreeString(raw);
            if (match) found.emplace_back(rule);
            return true;
        });
        return found;
    }

    // Puts the rules named `name` back to `before` (removed when it is
    // empty), building every rule object before anything is removed
    // (detail::restore_firewall_rule). With `standard_fallback` (the main
    // rule) a failed Add leaves the standard rule rather than none.
    void restore(const std::wstring& name, const std::vector<SavedFirewallRule>& before,
                 const bool standard_fallback) const {
        detail::restore_firewall_rule(
            [&] {
                std::vector<std::function<void()>> adds;
                for (const auto& rule : before)
                    adds.push_back([this, built = rule.build()] {
                        require(rules_->Add(built.Get()), "firewall rule restore");
                    });
                return adds;
            },
            [&] { remove(name); },
            standard_fallback ? std::function<void()>([&] { add(name); }) : std::function<void()>{});
    }

    [[nodiscard]] INetFwRules* rules() const noexcept { return rules_.Get(); }

private:
    ComPtr<INetFwPolicy2> policy_;
    ComPtr<INetFwRules> rules_;
};

// ---- Registry -----------------------------------------------------------------

std::wstring service_key(const detail::HostServiceNames& names) {
    return L"SYSTEM\\CurrentControlSet\\Services\\" + names.service;
}

std::wstring event_source_key(const detail::HostServiceNames& names) {
    return L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\" + names.event_source;
}

std::optional<DWORD> read_dword(const HKEY root, const std::wstring& path, const wchar_t* value) {
    DWORD data{};
    DWORD size = sizeof(data);
    const auto status = RegGetValueW(root, path.c_str(), value, RRF_RT_REG_DWORD, nullptr, &data, &size);
    if (status == ERROR_FILE_NOT_FOUND) return std::nullopt;
    if (status != ERROR_SUCCESS) fail("registry value unavailable", static_cast<DWORD>(status));
    return data;
}

void write_dword(const HKEY root, const std::wstring& path, const wchar_t* value, const DWORD data) {
    const auto status = RegSetKeyValueW(root, path.c_str(), value, REG_DWORD, &data, sizeof(data));
    if (status != ERROR_SUCCESS) fail("registry value not written", static_cast<DWORD>(status));
}

void delete_value(const HKEY root, const std::wstring& path, const wchar_t* value) {
    const auto status = RegDeleteKeyValueW(root, path.c_str(), value);
    if (status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND)
        fail("registry value not deleted", static_cast<DWORD>(status));
}

// `created` registers the undo, called as soon as the key is newly created.
void register_event_source(const detail::HostServiceNames& names, const std::function<void()>& created) {
    detail::register_event_source_key(HKEY_LOCAL_MACHINE, event_source_key(names), created);
}

}  // namespace

namespace detail {

void restore_firewall_rule(const std::function<std::vector<std::function<void()>>()>& build,
                           const std::function<void()>& remove, const std::function<void()>& standard) {
    const auto adds = build();  // nothing is changed until every rule is built
    remove();
    try {
        for (const auto& add : adds) add();
    } catch (const std::exception&) {
        if (standard) {
            try {
                remove();
                standard();
            } catch (const std::exception&) {
                // The Add failure below is what is reported.
            }
        }
        throw;
    }
}

std::pair<std::size_t, std::string> firewall_rule_round_trip(const std::size_t limit) {
    const ComScope com;
    const Firewall firewall;
    std::size_t checked = 0;
    std::string failure;
    for_each_firewall_rule(firewall.rules(), [&](INetFwRule* const rule) {
        std::string property;
        try {
            const SavedFirewallRule before(rule);
            property = before.difference(SavedFirewallRule(before.build().Get()));
        } catch (const std::exception& error) {
            property = error.what();
        }
        ++checked;
        if (property.empty()) return checked < limit;
        BSTR raw{};
        const std::wstring name = SUCCEEDED(rule->get_Name(&raw)) && raw ? std::wstring(raw, SysStringLen(raw)) : L"?";
        SysFreeString(raw);
        for (const auto c : name) failure += c < 0x80 ? static_cast<char>(c) : '?';
        failure += ": " + property;
        return false;
    });
    return {checked, failure};
}

void register_event_source_key(const HKEY root, const std::wstring& path, const std::function<void()>& created) {
    RegistryKey key;
    DWORD disposition{};
    auto status =
        RegCreateKeyExW(root, path.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key.value, &disposition);
    if (status != ERROR_SUCCESS) fail("event source not registered", static_cast<DWORD>(status));
    // M2: the undo of a new key is in place before anything else can fail.
    if (disposition == REG_CREATED_NEW_KEY && created) {
        try {
            created();
        } catch (const std::exception&) {
            // No undo could be registered: remove the key here, then fail.
            RegCloseKey(std::exchange(key.value, nullptr));
            static_cast<void>(RegDeleteKeyW(root, path.c_str()));
            throw;
        }
    }
    // The .NET message file renders every id as its inserted string.
    wchar_t windows[MAX_PATH]{};
    const auto length = GetSystemWindowsDirectoryW(windows, MAX_PATH);
    if (length > 0 && length < MAX_PATH) {
        const std::filesystem::path messages =
            std::filesystem::path(windows) / L"Microsoft.NET\\Framework64\\v4.0.30319\\EventLogMessages.dll";
        std::error_code error;
        if (std::filesystem::is_regular_file(messages, error)) {
            const std::wstring value = messages.wstring();
            status = RegSetValueExW(key.value, L"EventMessageFile", 0, REG_EXPAND_SZ,
                                    reinterpret_cast<const BYTE*>(value.c_str()),
                                    static_cast<DWORD>((value.size() + 1U) * sizeof(wchar_t)));
            if (status != ERROR_SUCCESS) fail("event source not registered", static_cast<DWORD>(status));
        }
    }
    const DWORD types = EVENTLOG_ERROR_TYPE | EVENTLOG_WARNING_TYPE | EVENTLOG_INFORMATION_TYPE;
    status = RegSetValueExW(key.value, L"TypesSupported", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&types),
                            sizeof(types));
    if (status != ERROR_SUCCESS) fail("event source not registered", static_cast<DWORD>(status));
}

}  // namespace detail

namespace {

void unregister_event_source(const detail::HostServiceNames& names) {
    const auto status = RegDeleteTreeW(HKEY_LOCAL_MACHINE, event_source_key(names).c_str());
    if (status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND) {
        static_cast<void>(RegDeleteKeyW(HKEY_LOCAL_MACHINE, event_source_key(names).c_str()));
        return;
    }
    fail("event source not removed", static_cast<DWORD>(status));
}

// SoftwareSASGeneration: 1 services, 2 Ease of Access, 3 both. Services are
// added; the value before the first install is kept under the service's
// Parameters key for uninstall. Returns true when it changed the value.
bool enable_software_sas(const detail::HostServiceNames& names) {
    const auto parameters = service_key(names) + L"\\Parameters";
    const auto current = read_dword(HKEY_LOCAL_MACHINE, sas_policy_key, sas_policy_value);
    if (!read_dword(HKEY_LOCAL_MACHINE, parameters, previous_sas_value))
        write_dword(HKEY_LOCAL_MACHINE, parameters, previous_sas_value, current.value_or(sas_value_absent));
    const DWORD wanted = current ? (*current | 1U) & 3U : 1U;
    if (current == wanted) return false;
    write_dword(HKEY_LOCAL_MACHINE, sas_policy_key, sas_policy_value, wanted);
    return true;
}

void restore_software_sas(const detail::HostServiceNames& names) {
    const auto parameters = service_key(names) + L"\\Parameters";
    const auto previous = read_dword(HKEY_LOCAL_MACHINE, parameters, previous_sas_value);
    if (!previous) return;  // nothing recorded: not ours to change
    if (*previous == sas_value_absent) delete_value(HKEY_LOCAL_MACHINE, sas_policy_key, sas_policy_value);
    else write_dword(HKEY_LOCAL_MACHINE, sas_policy_key, sas_policy_value, *previous);
    delete_value(HKEY_LOCAL_MACHINE, parameters, previous_sas_value);
}

// ---- Service configuration ----------------------------------------------------

void configure_service(const SC_HANDLE service) {
    std::wstring description = L"Lets your trusted LanPilot devices see and control this computer, "
                               L"including the lock screen.";
    SERVICE_DESCRIPTIONW text{description.data()};
    if (!ChangeServiceConfig2W(service, SERVICE_CONFIG_DESCRIPTION, &text)) fail("service description");
    SERVICE_DELAYED_AUTO_START_INFO delayed{TRUE};
    if (!ChangeServiceConfig2W(service, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &delayed))
        fail("service delayed start");
    std::array<SC_ACTION, 3> actions{{{SC_ACTION_RESTART, 5000}, {SC_ACTION_RESTART, 30000}, {SC_ACTION_RESTART, 60000}}};
    SERVICE_FAILURE_ACTIONSW failure{};
    failure.dwResetPeriod = 24U * 60U * 60U;
    failure.cActions = static_cast<DWORD>(actions.size());
    failure.lpsaActions = actions.data();
    if (!ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS, &failure)) fail("service failure actions");
    // A stop with an error exit code counts as a failure too.
    SERVICE_FAILURE_ACTIONS_FLAG flag{TRUE};
    if (!ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag)) fail("service failure flag");
}

void delete_service(const detail::HostServiceNames& names) {
    const ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!manager.value) fail("service control manager");
    const ServiceHandle service(OpenServiceW(manager.value, names.service.c_str(), DELETE));
    if (!service.value) fail("service lookup");
    if (!DeleteService(service.value) && GetLastError() != ERROR_SERVICE_MARKED_FOR_DELETE) fail("service deletion");
}

bool wait_for_state(const SC_HANDLE service, const DWORD state, const std::chrono::milliseconds timeout) {
    const auto deadline = Clock::now() + timeout;
    for (;;) {
        SERVICE_STATUS_PROCESS status{};
        DWORD needed{};
        if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&status), sizeof(status),
                                  &needed))
            fail("service status unavailable");
        if (status.dwCurrentState == state) return true;
        if (Clock::now() >= deadline) return false;
        Sleep(100);
    }
}

// Stops the installation's service if it exists and runs (within 30 s).
void stop_service(const SC_HANDLE manager, const detail::HostServiceNames& names) {
    const ServiceHandle service(OpenServiceW(manager, names.service.c_str(), SERVICE_STOP | SERVICE_QUERY_STATUS));
    if (!service.value) {
        if (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) return;
        fail("service lookup");
    }
    SERVICE_STATUS status{};
    if (!ControlService(service.value, SERVICE_CONTROL_STOP, &status)) {
        const auto stop_error = GetLastError();
        if (stop_error != ERROR_SERVICE_NOT_ACTIVE && stop_error != ERROR_SERVICE_CANNOT_ACCEPT_CTRL)
            fail("service stop", stop_error);
    }
    if (!wait_for_state(service.value, SERVICE_STOPPED, std::chrono::seconds{30}))
        throw std::runtime_error("the service did not stop within 30 s");
}

// Whether the installation's service exists and runs (or is starting).
bool service_running(const SC_HANDLE manager, const detail::HostServiceNames& names) {
    const ServiceHandle service(OpenServiceW(manager, names.service.c_str(), SERVICE_QUERY_STATUS));
    if (!service.value) return false;
    SERVICE_STATUS_PROCESS status{};
    DWORD needed{};
    if (!QueryServiceStatusEx(service.value, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&status), sizeof(status),
                              &needed))
        return false;
    return status.dwCurrentState == SERVICE_RUNNING || status.dwCurrentState == SERVICE_START_PENDING;
}

// Starts the installation's existing service again and waits (30 s) for it
// to run. False when it does not exist, refuses to start or does not run.
bool start_existing_service(const SC_HANDLE manager, const detail::HostServiceNames& names) noexcept {
    try {
        const ServiceHandle service(OpenServiceW(manager, names.service.c_str(), SERVICE_START | SERVICE_QUERY_STATUS));
        if (!service.value) return false;
        if (!StartServiceW(service.value, 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) return false;
        return wait_for_state(service.value, SERVICE_RUNNING, std::chrono::seconds{30});
    } catch (const std::exception&) {
        return false;
    }
}

// Undoes, newest first, what an install created, unless it completed.
class Rollback {
public:
    Rollback() = default;
    Rollback(const Rollback&) = delete;
    Rollback& operator=(const Rollback&) = delete;
    ~Rollback() {
        if (committed_) return;
        for (auto step = steps_.rbegin(); step != steps_.rend(); ++step) {
            try {
                (*step)();
            } catch (const std::exception&) {
                // The install already failed and reports that failure; one
                // undo step failing must not stop the others.
            }
        }
    }
    void add(std::function<void()> step) { steps_.push_back(std::move(step)); }
    void commit() noexcept { committed_ = true; }

private:
    std::vector<std::function<void()>> steps_;
    bool committed_{};
};

// ---- The running service --------------------------------------------------------

class HostService {
public:
    using SessionEvents = host::SessionEventQueue::Drained;
    HostService(detail::HostServiceNames names, const HANDLE stop, const HANDLE wake,
                std::function<SessionEvents()> take_session_events)
        : names_(std::move(names)),
          take_session_events_(std::move(take_session_events)),
          stop_event_(stop),
          wake_event_(wake),
          kill_event_(CreateEventW(nullptr, FALSE, FALSE, nullptr)),
          data_root_(detail::service_data_root(names_)),
          device_id_(detail::host_device_id_in_root(names_, data_root_)),
          core_(data_root_ / L"trusted-devices.json",
                host::HostServiceHooks{
                    .events =
                        [](const HostEvent event, const std::string_view device, const std::string_view detail) {
                            report_host_event(event, widen(device), widen(detail));
                        },
                    .send_secure_attention = &send_secure_attention_sequence,
                    // M9: a removed device's pairing goes too.
                    .forget_pairing =
                        [root = data_root_](const transport::PairingTag& tag) {
                            const auto id = transport::pairing_id(tag);
                            const auto directory = root / L"pairings" / std::wstring(id.begin(), id.end());
                            std::error_code error;
                            if (!std::filesystem::exists(directory, error)) return !error;
                            return detail::forget_host_pairing(
                                enrollment_journal_at(directory, EnrollmentScope::machine), directory,
                                EnrollmentScope::machine);
                        },
                    // `code`: the app's 這台電腦 tab shows its first 8 digits.
                    .device_id = [id = device_id_] { return id; },
                    .log_part =
                        [file = detail::host_log_file(data_root_)](const std::uint64_t end) {
                            auto part = read_log_part(file, end, host::maximum_log_reply_bytes);
                            return host::HostLogPart{part.start, std::move(part.text)};
                        },
                }) {
        if (!kill_event_.value) fail("service event unavailable");
        detail::start_host_log(data_root_);
        debug_log("service started");
    }

    void run() {
        forget_unlisted_pairings();
        std::jthread helper_pipe([this] { serve_helper_pipe(); });
        std::jthread management_pipe([this] { serve_management_pipe(); });
        // Runs first on every exit, so the pipe threads above can end.
        struct Finish {
            HostService& service;
            ~Finish() {
                service.stopping_ = true;
                service.stop_helper();
            }
        } finish{*this};
        if (names_.run_helper) remove_legacy_firewall_rule();
        supervise();
    }

private:
    struct Helper {
        Handle process;
        Handle job;
        DWORD pid{};
        DWORD session{};
        Clock::time_point started;
    };

    // m4: before any helper runs, a pairing directory whose device is not in
    // the registry (its removal could not delete it, or a helper stopped
    // between moving it into place and listing it) goes, with its
    // certificate and keys. Best effort: a failure leaves it for next time.
    void forget_unlisted_pairings() noexcept {
        try {
            std::vector<std::string> names;
            std::error_code error;
            for (std::filesystem::directory_iterator entry(data_root_ / L"pairings", error), end;
                 !error && entry != end; entry.increment(error)) {
                std::error_code kind;
                // Directories only, never a link or junction (reparse point).
                const auto attributes = GetFileAttributesW(entry->path().c_str());
                if (!entry->is_directory(kind) || attributes == INVALID_FILE_ATTRIBUTES ||
                    (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                    continue;
                const auto name = entry->path().filename().wstring();
                // Pairing ids are ASCII; anything else is not one.
                if (name.size() > 64 || std::ranges::any_of(name, [](const wchar_t c) { return c > 0x7f; }))
                    continue;
                names.emplace_back(name.begin(), name.end());
            }
            static_cast<void>(core_.forget_unlisted_pairings(names));
        } catch (const std::exception&) {
            // Out of memory: the next start tries again.
        }
    }

    // The rule of older versions that opened only the Tailscale interface:
    // the main rule now covers every profile and interface, so it goes.
    void remove_legacy_firewall_rule() noexcept {
        try {
            ComScope com;
            Firewall().remove(names_.firewall_legacy_tailscale_rule);
        } catch (const std::exception&) {
            // Nothing more can be done without the firewall service.
        }
    }

    // M6: a pipe that cannot be created (another process holds the name) is
    // retried with backoff and reported once; the service keeps running.
    void serve_pipe(const wchar_t* which, const std::function<void()>& serve) noexcept {
        try {
            detail::serve_pipe_with_retry(
                serve,
                [this](const std::chrono::milliseconds delay) {
                    // In slices, so a stop without the event (Finish) ends it too.
                    for (auto left = delay; left > std::chrono::milliseconds::zero() && !stopping_;
                         left -= std::chrono::milliseconds{500}) {
                        const auto slice = std::min(left, std::chrono::milliseconds{500});
                        if (WaitForSingleObject(stop_event_, static_cast<DWORD>(slice.count())) == WAIT_OBJECT_0)
                            return true;
                    }
                    return stopping_.load();
                },
                [which] {
                    report_host_event(HostEvent::service_warning, L"",
                                      std::wstring(L"the ") + which +
                                          L" pipe is unavailable (another process may hold its name); retrying");
                });
        } catch (const std::exception&) {
            // Out of memory or the like: stop, and let the SCM restart it.
            failed_ = true;
            SetEvent(stop_event_);
        }
    }

    void serve_helper_pipe() noexcept {
        serve_pipe(L"helper", [this] {
            const auto system = OwnedSid::well_known(WinLocalSystemSid);
            SecurePipeServer server(names_.helper_pipe, {system.get()}, host::maximum_helper_frame_bytes);
            while (!stopping_) {
                const auto pipe = server.accept(std::chrono::milliseconds{500});
                if (!pipe) continue;
                const auto pid = helper_pid_.load();
                // R9.1: only the helper this service started.
                if (pid == 0 || pipe->client_process_id() != pid) continue;
                static_cast<void>(detail::serve_helper_client(*pipe, core_, stopping_));
                // The helper's link to the service is gone: the helper cannot
                // decide anything without it, so it is restarted.
                if (!stopping_ && helper_pid_.load() == pid) SetEvent(kill_event_.value);
            }
        });
    }

    void serve_management_pipe() noexcept {
        serve_pipe(L"management", [this] {
            const auto sids = detail::management_pipe_sids();
            std::vector<PSID> allowed;
            for (const auto& sid : sids) allowed.push_back(sid.get());
            // The 這台電腦 tab verifies this server (image, folder, LocalSystem
            // token) before it sends anything, but a SYSTEM process grants a
            // standard user neither query right by default: let the same
            // interactive users this pipe admits run that check, nothing more.
            // Best effort: administrators verify without it, so a failure
            // here must not keep the pipe down for them.
            try {
                allow_process_verification(OwnedSid::well_known(WinInteractiveSid));
            } catch (const std::exception&) {
            }
            SecurePipeServer server(names_.management_pipe, allowed, host_management_message_bytes);
            while (!stopping_) {
                const auto pipe = server.accept(std::chrono::milliseconds{500});
                if (!pipe) continue;
                try {
                    const auto console = WTSGetActiveConsoleSessionId();
                    detail::serve_management_client(*pipe, core_, console, detail::console_user_sid(console));
                } catch (const std::exception&) {
                    // That client went away or could not be identified: it
                    // got no answer and nothing changed.
                }
                SetEvent(wake_event_);  // hosting may have changed
            }
        });
    }

    void launch_helper(const DWORD session) {
        HANDLE raw{};
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &raw)) fail("service token");
        const Handle self(raw);
        // R9.1: a primary duplicate of this service's own SYSTEM token, moved
        // to the console session.
        if (!DuplicateTokenEx(self.value,
                              TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT |
                                  TOKEN_ADJUST_SESSIONID,
                              nullptr, SecurityAnonymous, TokenPrimary, &raw))
            fail("helper token");
        const Handle token(raw);
        DWORD target = session;
        if (!SetTokenInformation(token.value, TokenSessionId, &target, sizeof(target))) fail("helper session");
        const auto executable = own_executable();
        auto command = detail::helper_command_line(executable);
        std::wstring desktop = L"winsta0\\default";
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        startup.lpDesktop = desktop.data();
        PROCESS_INFORMATION process{};
        const auto directory = executable.parent_path().wstring();
        if (!CreateProcessAsUserW(token.value, executable.c_str(), command.data(), nullptr, nullptr, FALSE,
                                  CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, nullptr,
                                  directory.c_str(), &startup, &process))
            fail("helper start");
        Handle process_handle(process.hProcess);
        const Handle thread(process.hThread);
        Handle job(CreateJobObjectW(nullptr, nullptr));
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!job.value ||
            !SetInformationJobObject(job.value, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) ||
            !AssignProcessToJobObject(job.value, process_handle.value)) {
            const auto error = GetLastError();
            TerminateProcess(process_handle.value, 1);
            fail("helper job", error);
        }
        // Known before it runs: the helper pipe accepts this pid alone.
        helper_pid_ = process.dwProcessId;
        if (ResumeThread(thread.value) == static_cast<DWORD>(-1)) {
            const auto error = GetLastError();
            helper_pid_ = 0;
            TerminateJobObject(job.value, 1);
            fail("helper resume", error);
        }
        helper_.emplace(Helper{std::move(process_handle), std::move(job), process.dwProcessId, session, Clock::now()});
    }

    void stop_helper() noexcept {
        if (!helper_) return;
        helper_pid_ = 0;
        TerminateJobObject(helper_->job.value, 0);
        WaitForSingleObject(helper_->process.value, 5000);
        helper_.reset();
        core_.on_helper_lost(Clock::now());
    }

    void update_advertiser(const bool hosting) noexcept {
        if (!hosting || !names_.run_helper) {
            advertiser_.reset();
            return;
        }
        if (advertiser_ && Clock::now() < next_interface_check_) return;
        next_interface_check_ = Clock::now() + interface_poll;
        try {
            ComScope com;
            const auto interfaces = private_interface_indices();
            if (advertiser_ && advertised_on_ == interfaces) return;
            advertiser_.reset();
            wchar_t name[MAX_COMPUTERNAME_LENGTH + 1]{};
            DWORD size = static_cast<DWORD>(std::size(name));
            if (!GetComputerNameW(name, &size)) return;
            advertiser_ = std::make_unique<DnsSdAdvertiser>(std::wstring(name, size), host_desktop_port,
                                                            detail::host_dns_sd_txt(device_id_), interfaces);
            advertised_on_ = interfaces;
        } catch (const std::exception&) {
            // Discovery is a convenience: hosting goes on without it; the
            // next check tries again.
            advertiser_.reset();
        }
    }

    void supervise() {
        host::HelperBackoff backoff;
        auto next_launch = Clock::now();
        // m6: a helper that cannot start or stops at once (a port in use)
        // is reported once per failure run, never with a path or an error.
        host::HelperFailureReport failures;
        using Outcome = host::HelperFailureReport::Outcome;
        const auto record = [&](const Outcome outcome, const std::optional<std::uint32_t> exit_code) noexcept {
            if (!failures.record(outcome)) return;
            try {
                report_host_event(HostEvent::service_warning, L"",
                                  widen(host::helper_failure_detail(outcome, exit_code)));
            } catch (const std::exception&) {
                // The event log is a convenience; the retry goes on.
            }
        };
        // The helper's exit, with how long it ran: a short run is a failure.
        const auto helper_ended = [&](const bool exited) {
            const auto ran = Clock::now() - helper_->started;
            std::optional<std::uint32_t> exit_code;
            DWORD code{};
            if (exited && GetExitCodeProcess(helper_->process.value, &code)) exit_code = code;
            debug_log("host helper pid " + std::to_string(helper_->pid) + " ended after " +
                      std::to_string(std::chrono::duration_cast<std::chrono::seconds>(ran).count()) + " s" +
                      (exit_code ? ", exit code " + std::to_string(*exit_code) : ", its pipe broke"));
            stop_helper();
            if (ran >= helper_healthy_after) {
                backoff.reset();
                record(Outcome::ran_long_enough, std::nullopt);
            } else {
                record(Outcome::exited_early, exit_code);
            }
            next_launch = Clock::now() + backoff.next();
        };
        while (!stopping_) {
            const bool hosting = core_.hosting();
            const auto console = WTSGetActiveConsoleSessionId();
            const bool wanted = names_.run_helper && hosting && console != 0xFFFFFFFFU;
            // A logon, logoff or console connect in the console session: the
            // helper starts again for the user now signed in (I1). So does
            // an overflowed queue, which may have lost one (N4).
            const auto helper_session =
                helper_ ? std::optional<std::uint32_t>(helper_->session) : std::optional<std::uint32_t>{};
            const bool restart = host::should_restart_helper(take_session_events_(), console, helper_session);
            if (helper_ && (restart || !wanted || helper_->session != console)) {
                // Hosting off, the console moved to another session, or its
                // user changed: the helper follows the console at once.
                debug_log(!wanted ? "host helper stopped: hosting is off or nobody is at the console"
                                  : "host helper restarts: the console session or its user changed");
                stop_helper();
                backoff.reset();
                record(Outcome::stopped, std::nullopt);
                next_launch = Clock::now();
            }
            if (wanted && !helper_ && Clock::now() >= next_launch) {
                try {
                    launch_helper(console);
                } catch (const std::exception& error) {
                    debug_log(std::string("host helper did not start: ") + error.what());
                    record(Outcome::launch_failed, std::nullopt);
                    next_launch = Clock::now() + backoff.next();
                }
            }
            update_advertiser(hosting);

            std::array<HANDLE, 4> waits{stop_event_, wake_event_, kill_event_.value, nullptr};
            DWORD count = 3;
            if (helper_) waits[count++] = helper_->process.value;
            auto wait = std::chrono::milliseconds{2000};
            if (wanted && !helper_)
                wait = std::clamp(std::chrono::duration_cast<std::chrono::milliseconds>(next_launch - Clock::now()),
                                  std::chrono::milliseconds{0}, wait);
            const auto signalled = WaitForMultipleObjects(count, waits.data(), FALSE, static_cast<DWORD>(wait.count()));
            if (signalled == WAIT_OBJECT_0) break;
            if (signalled == WAIT_OBJECT_0 + 2 && helper_) {
                // Its pipe broke: restart it with the backoff.
                helper_ended(false);
            } else if (signalled == WAIT_OBJECT_0 + 3 && helper_) {
                helper_ended(true);
            } else if (signalled == WAIT_FAILED) {
                fail("service wait");
            }
        }
    }

    detail::HostServiceNames names_;
    std::function<SessionEvents()> take_session_events_;
    HANDLE stop_event_;
    HANDLE wake_event_;
    Handle kill_event_;
    std::filesystem::path data_root_;
    std::string device_id_;
    host::HostServiceCore core_;
    std::atomic_bool stopping_{};
    std::atomic<DWORD> helper_pid_{};
    std::optional<Helper> helper_;
    std::unique_ptr<DnsSdAdvertiser> advertiser_;
    std::vector<std::uint32_t> advertised_on_;
    Clock::time_point next_interface_check_{};

public:
    std::atomic_bool failed_{};
};

struct ServiceState {
    detail::HostServiceNames names;
    SERVICE_STATUS_HANDLE status_handle{};
    SERVICE_STATUS status{};
    std::mutex mutex;
    Handle stop{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    Handle wake{CreateEventW(nullptr, FALSE, FALSE, nullptr)};
    int exit_code{};
    // SERVICE_CONTROL_SESSIONCHANGE (event type, session id), taken by the
    // supervisor.
    host::SessionEventQueue session_events;
};

ServiceState* running_service{};

void report_status(ServiceState& state, const DWORD current, const DWORD exit_code = NO_ERROR) {
    std::lock_guard lock(state.mutex);
    state.status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    state.status.dwCurrentState = current;
    state.status.dwControlsAccepted =
        current == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE : 0;
    state.status.dwWin32ExitCode = exit_code == NO_ERROR ? NO_ERROR : ERROR_SERVICE_SPECIFIC_ERROR;
    state.status.dwServiceSpecificExitCode = exit_code;
    state.status.dwWaitHint = current == SERVICE_RUNNING || current == SERVICE_STOPPED ? 0 : 10000;
    state.status.dwCheckPoint = current == SERVICE_RUNNING || current == SERVICE_STOPPED ? 0 : state.status.dwCheckPoint + 1;
    SetServiceStatus(state.status_handle, &state.status);
}

DWORD WINAPI control_handler(const DWORD control, const DWORD event_type, const LPVOID event_data,
                             const LPVOID context) {
    auto& state = *static_cast<ServiceState*>(context);
    switch (control) {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN:
            report_status(state, SERVICE_STOP_PENDING);
            SetEvent(state.stop.value);
            return NO_ERROR;
        case SERVICE_CONTROL_SESSIONCHANGE:
            if (event_data) {
                const auto* notification = static_cast<const WTSSESSION_NOTIFICATION*>(event_data);
                // Bounded; an overflow forces a helper restart (N4). The
                // supervisor drains it at least every 2 s.
                state.session_events.push(event_type, notification->dwSessionId);
            }
            SetEvent(state.wake.value);
            return NO_ERROR;
        case SERVICE_CONTROL_INTERROGATE:
            return NO_ERROR;
        default:
            return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

void WINAPI service_main(DWORD, LPWSTR*) {
    auto& state = *running_service;
    state.status_handle = RegisterServiceCtrlHandlerExW(state.names.service.c_str(), &control_handler, &state);
    if (!state.status_handle) {
        state.exit_code = 1;
        return;
    }
    report_status(state, SERVICE_START_PENDING);
    DWORD exit_code = NO_ERROR;
    try {
        detail::set_host_event_source(state.names.event_source);
        // I2: LocalSystem never runs an image that someone else could have
        // replaced, nor its DLLs, nor one under a replaceable folder.
        if (const auto refused = detail::own_image_failure(); !refused.empty()) {
            report_host_event(HostEvent::refused, L"",
                              L"the service's program folder is not protected (" + widen(refused) +
                                  L"); reinstall with --install-service");
            state.exit_code = 4;
            report_status(state, SERVICE_STOPPED, 4);
            return;
        }
        HostService service(state.names, state.stop.value, state.wake.value,
                            [&state] { return state.session_events.take(); });
        report_status(state, SERVICE_RUNNING);
        service.run();
        if (service.failed_) exit_code = 2;
        debug_log("service stopped");
    } catch (const std::exception& error) {
        debug_log(std::string("service ended: ") + error.what());
        exit_code = 3;
    }
    state.exit_code = static_cast<int>(exit_code);
    report_status(state, SERVICE_STOPPED, exit_code);
}

}  // namespace

// ---- detail ---------------------------------------------------------------------

namespace detail {

HostServiceNames production_service_names() {
    return {.service = std::wstring(host_service_name),
            .display = L"LanPilot Host",
            .firewall_rule = L"LanPilot Host 45443/45444",
            .firewall_legacy_tailscale_rule = L"LanPilot Host 45443/45444 (Tailscale)",
            .event_source = std::wstring(host_event_source),
            .service_argument = {},
            .management_pipe = std::wstring(host_management_pipe_name),
            .helper_pipe = std::wstring(host_helper_pipe_name),
            .data_directory = L"host",
            .program_directory = L"host",
            .run_helper = true};
}

HostServiceNames test_service_names() {
    return {.service = L"LanPilotHostTest",
            .display = L"LanPilot Host (test)",
            .firewall_rule = L"LanPilot Host Test 45443/45444",
            .firewall_legacy_tailscale_rule = L"LanPilot Host Test 45443/45444 (Tailscale)",
            .event_source = L"LanPilotTest",
            .service_argument = L"test",
            .management_pipe = L"\\\\.\\pipe\\LanPilot.HostTest",
            .helper_pipe = L"\\\\.\\pipe\\LanPilot.HelperTest",
            .data_directory = L"host-test",
            .program_directory = L"host-test",
            .run_helper = false};
}

std::optional<HostServiceNames> service_names_for_argument(const std::wstring_view argument) {
    if (argument.empty()) return production_service_names();
    if (argument == L"test") return test_service_names();
    return std::nullopt;
}

bool forget_host_pairing(std::unique_ptr<core::enrollment::FileEnrollmentJournal> journal,
                         const std::filesystem::path& directory, const EnrollmentScope scope) {
    if (!journal) throw std::invalid_argument("pairing journal");
    bool all = false;
    {
        const auto keys = enrollment_key_store(scope);
        const auto identities = enrollment_identity_store(scope);
        const auto verifier = enrollment_pairing_verifier();
        all = core::enrollment::CredentialInstaller::forget(*journal, *keys, *identities, *verifier);
        journal.reset();  // its lease ends before its directory goes
    }
    std::error_code error;
    std::filesystem::remove_all(directory, error);
    return all && !error;
}

void serve_pipe_with_retry(const std::function<void()>& serve,
                           const std::function<bool(std::chrono::milliseconds)>& stopped_within,
                           const std::function<void()>& report) {
    host::HelperBackoff backoff;
    bool reported = false;
    for (;;) {
        const auto started = Clock::now();
        try {
            serve();
            return;
        } catch (const std::exception&) {
            // Retried below: a held or broken pipe never stops the service.
        }
        if (Clock::now() - started >= helper_healthy_after) {
            backoff.reset();
            reported = false;
        }
        if (!reported) {
            reported = true;
            report();
        }
        if (stopped_within(backoff.next())) return;
    }
}

std::wstring helper_command_line(const std::filesystem::path& agent_exe) {
    const auto path = agent_exe.wstring();
    if (!agent_exe.is_absolute() || path.find(L'"') != std::wstring::npos)
        throw std::invalid_argument("agent path");
    return L"\"" + path + L"\" --host-session";
}

std::wstring service_command_line(const std::filesystem::path& agent_exe, const HostServiceNames& names) {
    const auto path = agent_exe.wstring();
    if (!agent_exe.is_absolute() || path.find(L'"') != std::wstring::npos)
        throw std::invalid_argument("agent path");
    auto command = L"\"" + path + L"\" --service";
    if (!names.service_argument.empty()) command += L" " + names.service_argument;
    return command;
}

std::filesystem::path service_data_root(const HostServiceNames& names) {
    const auto production = host_data_root();
    if (names.data_directory == L"host") return production;
    const auto root = production.parent_path() / names.data_directory;
    ensure_protected_directory(root);
    return root;
}

std::filesystem::path host_log_file(const std::filesystem::path& data_root) { return data_root / L"logs" / L"host.log"; }

void start_host_log(const std::filesystem::path& data_root) noexcept {
    try {
        const auto directory = host_log_file(data_root).parent_path();
        ensure_protected_directory(directory);
        // The picture's own transitions, several for each still picture, only
        // when one names a reason: they would push everything else out.
        static_cast<void>(start_debug_log(directory, L"host", [](const std::string_view line) {
            return !line.starts_with("RWN_SNAPSHOT ") || !line.ends_with(" reason=0");
        }));
    } catch (const std::exception&) {
        // Without a log.
    }
}

std::string host_device_id_in_root(const HostServiceNames& names, const std::filesystem::path& root) {
    return names.data_directory == L"host" ? host_device_id() : host_device_id_in(root);
}

std::vector<OwnedSid> management_pipe_sids() {
    std::vector<OwnedSid> sids;
    sids.push_back(OwnedSid::well_known(WinLocalSystemSid));
    sids.push_back(OwnedSid::well_known(WinBuiltinAdministratorsSid));
    sids.push_back(OwnedSid::well_known(WinInteractiveSid));
    return sids;
}

std::optional<OwnedSid> console_user_sid(const DWORD session) noexcept {
    if (session == 0xFFFFFFFFU) return std::nullopt;
    try {
        // SYSTEM and the signed-in user, in that order (R7.2).
        auto sids = consent_pipe_allowed_sids(session);
        if (sids.size() != 2U) return std::nullopt;
        return std::move(sids[1]);
    } catch (const std::exception&) {
        // Nobody signed in (the logon screen) or not SYSTEM: no console user,
        // so every caller is refused.
        return std::nullopt;
    }
}

void serve_management_client(SecurePipe& pipe, host::HostServiceCore& core, const DWORD console_session,
                             const std::optional<OwnedSid>& console_user) {
    const auto message = pipe.read(management_read_timeout);
    if (!message) return;
    std::string reply;
    if (message->size() > host::maximum_management_command_bytes) {
        reply = "error: command too long";
    } else {
        // Identified only now that its message was read.
        const auto identity = pipe.client_identity();
        // M8: the console's own user, not only someone in its session.
        const bool is_console_user = console_user && identity.user && *identity.user == *console_user;
        const host::ManagementCaller caller{pipe.client_session_id(), identity.interactive, identity.service_account,
                                            is_console_user};
        if (!host::management_caller_allowed(caller, console_session)) {
            reply = std::string(host::management_console_refusal);
        } else {
            reply = core.manage(std::string_view(reinterpret_cast<const char*>(message->data()), message->size()));
        }
    }
    pipe.write(std::as_bytes(std::span(reply)), helper_reply_timeout);
}

bool serve_helper_client(SecurePipe& pipe, host::HostServiceCore& core, const std::atomic_bool& stop) {
    while (!stop) {
        std::optional<std::vector<std::byte>> message;
        try {
            message = pipe.read(std::chrono::milliseconds{250});
        } catch (const std::exception&) {
            return false;  // gone, or a frame over the cap
        }
        if (!message) continue;
        host::HelperRequest request;
        try {
            request = host::decode_helper_request(*message);
        } catch (const std::invalid_argument&) {
            return false;  // never answer a malformed frame
        }
        const auto reply = core.handle(request, Clock::now());
        try {
            pipe.write(host::encode_helper_reply(reply), helper_reply_timeout);
        } catch (const std::exception&) {
            return false;
        }
    }
    return true;
}

std::string send_management_command(const std::string_view command, const std::wstring& pipe_name,
                                     const PipeServerExpectation& expected) {
    if (command.empty() || command.size() > host::maximum_management_command_bytes)
        throw std::invalid_argument("management command length");
    const auto pipe = connect_secure_pipe(pipe_name, std::chrono::seconds{5}, host_management_message_bytes);
    if (!pipe) throw std::runtime_error("the LanPilot host service is not running");
    if (!pipe_server_matches(*pipe, expected))
        throw std::runtime_error("the management pipe is not served by the LanPilot host service");
    pipe->write(std::as_bytes(std::span(command)), std::chrono::seconds{5});
    const auto reply = pipe->read(std::chrono::seconds{10});
    if (!reply) throw std::runtime_error("the LanPilot host service did not answer");
    return {reinterpret_cast<const char*>(reply->data()), reply->size()};
}

void install_host_service(const std::filesystem::path& agent_exe, const HostServiceNames& names,
                          const std::function<void(std::string_view step)>& after_step, HANDLE agent_image) {
    const auto step = [&](const std::string_view name) {
        if (after_step) after_step(name);
    };
    std::error_code error;
    if (!agent_exe.is_absolute() || !std::filesystem::is_regular_file(agent_exe, error))
        throw std::invalid_argument("agent executable");
    // The pipes' clients expect this image name.
    if (_wcsicmp(agent_exe.filename().c_str(), L"rwn-desktop-agent.exe") != 0)
        throw std::invalid_argument("agent executable must be rwn-desktop-agent.exe");
    // Task 6 fix M5: the bytes copied into Program Files are the image pinned
    // (share-read only) before anything else, never re-read by path later.
    Handle own_image;
    if (!agent_image || agent_image == INVALID_HANDLE_VALUE) {
        own_image.value = open_pinned_image(agent_exe);
        agent_image = own_image.value;
    }
    const ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE));
    if (!manager.value) fail("service control manager (run as administrator)");

    // Plan 2 Task 6: a reinstall over a running service (an upgrade or a
    // repair) stops it first. If the install then fails, the rollback runs
    // and the previous service is started again; a failure to restart it is
    // named in the error, so the service is never left stopped silently.
    const bool was_running = service_running(manager.value, names);
    try {
        Rollback rollback;

        // Data: kept on uninstall and never rolled back.
        const auto root = service_data_root(names);
        static_cast<void>(host_device_id_in_root(names, root));

        // I2: LocalSystem runs only a protected copy, in
        // %ProgramFiles%\LanPilot\<program_directory>, never the installer's
        // own folder (user-writable for a per-user install). A running copy is
        // stopped first so that its files can be replaced.
        stop_service(manager.value, names);
        step("stopped");
        const auto program = host_program_directory(names.program_directory);
        if (install_program_files(agent_exe, program, agent_image)) rollback.add([program] { remove_program_files(program); });
        step("program_files");

        register_event_source(names, [&] { rollback.add([names] { unregister_event_source(names); }); });
        step("event_source");

        const auto command = service_command_line(program / agent_exe.filename(), names);
        ServiceHandle service(OpenServiceW(manager.value, names.service.c_str(), SERVICE_ALL_ACCESS));
        if (service.value) {
            if (!ChangeServiceConfigW(service.value, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                                      SERVICE_ERROR_NORMAL, command.c_str(), nullptr, nullptr, nullptr, L"LocalSystem",
                                      nullptr, names.display.c_str()))
                fail("service update");
        } else {
            if (GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST) fail("service lookup");
            service.value = CreateServiceW(manager.value, names.service.c_str(), names.display.c_str(),
                                           SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                                           SERVICE_ERROR_NORMAL, command.c_str(), nullptr, nullptr, nullptr, nullptr,
                                           nullptr);
            if (!service.value) fail("service creation");
            rollback.add([names] { delete_service(names); });
        }
        configure_service(service.value);
        step("service");

        if (enable_software_sas(names)) rollback.add([names] { restore_software_sas(names); });
        step("sas");

        {
            ComScope com;
            const Firewall firewall;
            // A failed install puts both rules back exactly as they were (an
            // upgrade's previous rule keeps its profiles, interfaces and the
            // rest; a rule that was not there is removed).
            struct Before {
                std::vector<SavedFirewallRule> rule, legacy;
            };
            const auto before = std::make_shared<const Before>(
                Before{firewall.saved(names.firewall_rule), firewall.saved(names.firewall_legacy_tailscale_rule)});
            // Two steps: one failing never stops the other.
            rollback.add([names, before] {
                ComScope undo_com;
                Firewall().restore(names.firewall_rule, before->rule, true);
            });
            rollback.add([names, before] {
                ComScope undo_com;
                Firewall().restore(names.firewall_legacy_tailscale_rule, before->legacy, false);
            });
            firewall.add(names.firewall_rule);
            // The Tailscale-only rule of older versions is redundant now.
            firewall.remove(names.firewall_legacy_tailscale_rule);
        }
        step("firewall");

        if (!StartServiceW(service.value, 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
            fail("service start");
        rollback.commit();
    } catch (const std::exception& failure) {
        // The rollback above has run (its scope ended).
        if (was_running && !start_existing_service(manager.value, names))
            throw std::runtime_error(std::string(failure.what()) +
                                     "; the previous LanPilotHost service could not be started again: start it "
                                     "in Services or install again");
        throw;
    }
}

void uninstall_host_service(const HostServiceNames& names) {
    const ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!manager.value) fail("service control manager (run as administrator)");
    stop_service(manager.value, names);
    const ServiceHandle service(OpenServiceW(manager.value, names.service.c_str(), DELETE));
    if (service.value) {
        restore_software_sas(names);
        if (!DeleteService(service.value) && GetLastError() != ERROR_SERVICE_MARKED_FOR_DELETE) fail("service deletion");
    } else if (GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST) {
        fail("service lookup");
    }
    {
        ComScope com;
        const Firewall firewall;
        firewall.remove(names.firewall_rule);
        firewall.remove(names.firewall_legacy_tailscale_rule);
    }
    unregister_event_source(names);
    // The protected runtime copy (in use: deleted at the next restart, and
    // install refuses until then: N3).
    remove_program_files(host_program_directory(names.program_directory));
}

int run_host_service(const HostServiceNames& names) {
    ServiceState state;
    state.names = names;
    if (!state.stop.value || !state.wake.value) fail("service events");
    running_service = &state;
    std::wstring name = names.service;
    SERVICE_TABLE_ENTRYW table[] = {{name.data(), &service_main}, {nullptr, nullptr}};
    if (!StartServiceCtrlDispatcherW(table)) {
        running_service = nullptr;
        fail("not started by the service control manager");
    }
    running_service = nullptr;
    return state.exit_code;
}

}  // namespace detail

int run_host_service() { return detail::run_host_service(detail::production_service_names()); }

void install_host_service(const std::filesystem::path& agent_exe) {
    detail::install_host_service(agent_exe, detail::production_service_names());
}

void uninstall_host_service() { detail::uninstall_host_service(detail::production_service_names()); }

std::string send_host_admin_command(const std::string_view command) {
    return send_host_admin_command(command, false);
}

std::string send_host_admin_command(const std::string_view command, const bool test_instance) {
    const auto names = test_instance ? detail::test_service_names() : detail::production_service_names();
    // The service runs from its protected program folder, wherever this
    // executable is.
    return detail::send_management_command(
        command, names.management_pipe,
        {L"rwn-desktop-agent.exe", host_program_directory(names.program_directory),
         OwnedSid::well_known(WinLocalSystemSid)});
}

}  // namespace rwn::platform::windows

#pragma once
#include <array>
#include <atomic>
#include <cstddef>
#include <functional>
#include <memory>
#include <string_view>
namespace rwn::core { class PairingConsent; }
// windows_host: this computer as a v1 Windows LAN host. unattended_host: a
// Windows computer running LanPilotHost, paired into a new per-host record
// (viewer/host_directory.hpp).
enum class PairingTarget { mac, windows_client, windows_host, unattended_host };
int run_pairing_client_ui(std::wstring_view address,bool check_layout=false,
                          PairingTarget target=PairingTarget::mac);

// What the enrollment shows while it runs. show_comparison must only
// schedule the local UI (pin the model, return at once); the local decision
// comes from that UI alone (PairingConsent::local_decision).
struct PairingEvents {
    std::function<void(std::string_view)> progress;
    std::function<void(std::shared_ptr<rwn::core::PairingConsent>)> show_comparison;
};
// One pairing with `address`, on a worker thread: the enrollment the pairing
// window runs, unchanged. 0 when paired; throws or returns 1 otherwise.
// `cancelled` stops it before anything is saved.
int run_pairing_enrollment(std::array<std::byte,4> address,PairingTarget target,const PairingEvents& events,
                           const std::atomic_bool& cancelled);

enum class WindowsLanChoice { closed, view, control };
WindowsLanChoice run_windows_lan_ui();
int check_windows_lan_layout(bool probe_local_adapters = false);

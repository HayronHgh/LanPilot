#pragma once
#include <string_view>
// windows_host: this computer as a v1 Windows LAN host. unattended_host: a
// Windows computer running LanPilotHost, paired into a new per-host record
// (viewer/host_directory.hpp).
enum class PairingTarget { mac, windows_client, windows_host, unattended_host };
int run_pairing_client_ui(std::wstring_view address,bool check_layout=false,
                          PairingTarget target=PairingTarget::mac);

enum class WindowsLanChoice { closed, view, control };
WindowsLanChoice run_windows_lan_ui();
int check_windows_lan_layout(bool probe_local_adapters = false);

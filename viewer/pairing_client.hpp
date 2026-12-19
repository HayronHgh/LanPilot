#pragma once
#include <string_view>
enum class PairingTarget { mac, windows_client, windows_host };
int run_pairing_client_ui(std::wstring_view address,bool check_layout=false,
                          PairingTarget target=PairingTarget::mac);

enum class WindowsLanChoice { closed, view, control };
WindowsLanChoice run_windows_lan_ui();
int check_windows_lan_layout(bool probe_local_adapters = false);

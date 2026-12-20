// Task 6 fix I2(b): linked into rwn-desktop-agent.exe (which runs elevated:
// --install-service, --uninstall-service, the service) and rwn-viewer.exe
// (which starts that elevation). Their DLL imports are loaded from System32
// only, never from the folder they run from, which for a per-user install is
// writable by its user. The PE load configuration directory's
// DependentLoadFlags carries LOAD_LIBRARY_SEARCH_SYSTEM32; GNU ld (no
// --dependent-load-flag) emits that directory from this symbol.
// tests/dependent_load_flags.ps1 reads it back from the built images.
#include <windows.h>

namespace {

constexpr IMAGE_LOAD_CONFIG_DIRECTORY64 system32_only() {
    IMAGE_LOAD_CONFIG_DIRECTORY64 config{};
    config.Size = sizeof(config);
    config.DependentLoadFlags = LOAD_LIBRARY_SEARCH_SYSTEM32;
    return config;
}

}  // namespace

extern "C" {
extern const IMAGE_LOAD_CONFIG_DIRECTORY64 _load_config_used;
const IMAGE_LOAD_CONFIG_DIRECTORY64 _load_config_used = system32_only();
}

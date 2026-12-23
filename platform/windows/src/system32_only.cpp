// Added to a program by lanpilot_system32_only() (../System32Only.cmake says
// why): rwn-desktop-agent.exe, which runs elevated (--install-service,
// --uninstall-service, the service), and rwn-viewer.exe and
// LanPilot-Setup.exe, which start that elevation. There is nothing to call.
#include <windows.h>

namespace {

// From here on, whatever the program loads comes from System32 and never from
// the folder it runs from, and so does what those DLLs load in turn.
bool take_dlls_from_system32_only() noexcept {
    // Only wrong flags make this fail; going on without it would not be safe.
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)) ExitProcess(GetLastError());
    return true;
}

}  // namespace

// Before every other initializer, not only before the program's first line:
// MinGW's runtime loads cryptbase.dll in one of its own.
#ifdef __MINGW32__
[[gnu::constructor(101)]] static void before_everything_else() noexcept {
    static_cast<void>(take_dlls_from_system32_only());
}

// What the program imports itself comes from System32: DependentLoadFlags of
// the PE load configuration directory. GNU ld has no option for it (MSVC:
// /DEPENDENTLOADFLAG) and makes that directory from this symbol.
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
#else
#pragma warning(disable : 4073)  // meant: ahead of the program's own initializers
#pragma init_seg(lib)
static const bool before_everything_else = take_dlls_from_system32_only();
#endif

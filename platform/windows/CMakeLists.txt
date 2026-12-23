add_library(rwn_platform_windows
  ../common/enrollment_tcp.cpp
  src/audio_runtime.cpp
  src/command_executor.cpp
  src/debug_log.cpp
  src/desktop_runtime.cpp
  src/dns_sd_advertise.cpp
  src/dns_sd_discovery.cpp
  src/durable_filesystem.cpp
  src/directory_watcher.cpp
  src/enrollment_key.cpp
  src/enrollment_identity.cpp
  src/enrollment_journal.cpp
  src/enrollment_status.cpp
  src/event_log.cpp
  src/host_install.cpp
  src/host_paths.cpp
  src/host_service.cpp
  src/pairing_code.cpp
  src/schannel_fallback.cpp
  src/schannel_transport.cpp
  src/secure_pipe.cpp
  src/update_signature.cpp
  src/video_encoder.cpp
)

target_include_directories(rwn_platform_windows PUBLIC include ../common/include)
# Public platform headers expose Windows SDK types to Viewer/probe consumers.
# They must use the same macro contract as this library under MSVC.
target_compile_definitions(rwn_platform_windows PUBLIC NOMINMAX)
target_link_libraries(rwn_platform_windows PUBLIC
  rwn::audio rwn::core rwn::desktop rwn::host rwn::transport)
target_link_libraries(rwn_platform_windows PRIVATE
  advapi32 bcrypt crypt32 d3d11 dnsapi dxgi gdi32 iphlpapi mfplat mfuuid ncrypt ole32 oleaut32 secur32
  shell32 strmiids tbs user32 wmcodecdspuuid ws2_32 wtsapi32
  rwn_project_options
)
# The version every log starts with.
set_source_files_properties(src/debug_log.cpp PROPERTIES
  COMPILE_DEFINITIONS LANPILOT_LOG_VERSION="${PROJECT_VERSION}")
add_library(rwn::platform_windows ALIAS rwn_platform_windows)

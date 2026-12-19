if(WIN32 OR APPLE)
  add_executable(rwn-enrollment-setup-probe enrollment_setup_probe.cpp)
  target_link_libraries(rwn-enrollment-setup-probe PRIVATE rwn_project_options)
  if(WIN32)
    target_link_libraries(rwn-enrollment-setup-probe PRIVATE rwn::platform_windows rwn::host)
    # The host session loopback runs the helper on a fixture data root
    # (LANPILOT_HOST_DATA_ROOT) with current-user stores; only fixture builds
    # contain that switch, and rwn-desktop-agent.exe is never one.
    target_compile_definitions(rwn-enrollment-setup-probe PRIVATE LANPILOT_TEST_FIXTURES=1)
  else()
    target_link_libraries(rwn-enrollment-setup-probe PRIVATE rwn::platform_macos)
  endif()
  add_executable(rwn-enrollment-journal-probe enrollment_journal_probe.cpp)
  target_link_libraries(rwn-enrollment-journal-probe PRIVATE rwn_project_options)
  if(WIN32)
    target_link_libraries(rwn-enrollment-journal-probe PRIVATE rwn::platform_windows)
  else()
    target_link_libraries(rwn-enrollment-journal-probe PRIVATE rwn::platform_macos)
  endif()
  add_executable(rwn-enrollment-pairing-probe enrollment_pairing_probe.cpp)
  target_link_libraries(rwn-enrollment-pairing-probe PRIVATE rwn_project_options)
  if(WIN32)
    target_link_libraries(rwn-enrollment-pairing-probe PRIVATE rwn::platform_windows)
  else()
    target_link_libraries(rwn-enrollment-pairing-probe PRIVATE rwn::platform_macos "-framework Security")
  endif()
  add_executable(rwn-enrollment-key-probe enrollment_key_probe.cpp)
  if(WIN32)
    target_link_libraries(rwn-enrollment-key-probe PRIVATE rwn::platform_windows ncrypt)
    target_compile_definitions(rwn-enrollment-key-probe PRIVATE
      LANPILOT_CONFIGURATION_READER="${PROJECT_SOURCE_DIR}/tests/enrollment_configuration_reader.ps1")
  else()
    target_link_libraries(rwn-enrollment-key-probe PRIVATE rwn::platform_macos "-framework Security")
  endif()
  target_link_libraries(rwn-enrollment-key-probe PRIVATE rwn_project_options)
  add_executable(rwn-enrollment-certificate-probe enrollment_certificate_probe.cpp)
  target_link_libraries(rwn-enrollment-certificate-probe PRIVATE rwn::core rwn_project_options)
  if(WIN32)
    target_link_libraries(rwn-enrollment-certificate-probe PRIVATE bcrypt crypt32)
  else()
    target_link_libraries(rwn-enrollment-certificate-probe PRIVATE "-framework Security" "-framework CoreFoundation")
  endif()
  add_executable(rwn-dedicated-tls-probe dedicated_tls_probe.cpp)
  if(WIN32)
    add_executable(rwn-desktop-control-security-probe desktop_control_security_probe.cpp)
    target_link_libraries(rwn-desktop-control-security-probe PRIVATE
      rwn::desktop rwn::platform_windows rwn_project_options)
    target_link_libraries(rwn-dedicated-tls-probe PRIVATE rwn::platform_windows rwn_project_options)
  else()
    target_link_libraries(rwn-dedicated-tls-probe PRIVATE rwn::platform_macos rwn_project_options)
  endif()
  add_executable(rwn-diagnostics diagnostics_main.cpp)
  target_link_libraries(rwn-diagnostics PRIVATE rwn::core rwn_project_options)
  target_compile_definitions(rwn-diagnostics PRIVATE
    RWN_PROJECT_VERSION="${PROJECT_VERSION}")
  if(WIN32)
    target_link_libraries(rwn-diagnostics PRIVATE rwn::platform_windows)
    target_compile_definitions(rwn-diagnostics PRIVATE RWN_DIAGNOSTICS_WINDOWS=1)
    add_executable(rwn-schannel-fallback-probe schannel_fallback_probe.cpp)
    target_link_libraries(rwn-schannel-fallback-probe
      PRIVATE rwn::platform_windows rwn_project_options)
    add_executable(rwn-schannel-fallback-loopback-probe
      schannel_fallback_loopback_probe.cpp)
    target_link_libraries(rwn-schannel-fallback-loopback-probe
      PRIVATE rwn::platform_windows rwn::host rwn_project_options)
    # Consent pipe and tray prompt probe. It is the only target that compiles
    # the tray with LANPILOT_TEST_FIXTURES, so the fixture tray (which trusts
    # a pipe server running as the current user) exists only in this probe;
    # rwn-viewer.exe never contains it. The tray draws with the UI kit
    # (viewer/ui), so the kit travels with it.
    add_executable(rwn-secure-pipe-probe secure_pipe_probe.cpp ../viewer/host_tray.cpp
      ../viewer/ui/ui_kit.cpp ../viewer/ui/theme.cpp)
    target_compile_definitions(rwn-secure-pipe-probe PRIVATE LANPILOT_TEST_FIXTURES=1)
    target_link_libraries(rwn-secure-pipe-probe
      PRIVATE rwn::platform_windows rwn::host advapi32 gdi32 ole32 oleacc imm32 oleaut32 shell32 user32 uuid
      rwn_project_options)
    # Task 9: the LanPilotHost service's pipes, helper policy, desktop
    # following and (elevated only) the LanPilotHostTest install.
    add_executable(rwn-host-service-probe host_service_probe.cpp)
    target_link_libraries(rwn-host-service-probe
      PRIVATE rwn::platform_windows rwn::host advapi32 ole32 oleaut32 user32 rwn_project_options)
  else()
    target_link_libraries(rwn-diagnostics PRIVATE rwn::platform_macos)
    target_compile_definitions(rwn-diagnostics PRIVATE RWN_DIAGNOSTICS_MACOS=1)
  endif()
endif()

add_executable(rwn-visual-evidence visual_evidence_main.cpp)
target_link_libraries(rwn-visual-evidence
  PRIVATE rwn::desktop rwn_project_options)

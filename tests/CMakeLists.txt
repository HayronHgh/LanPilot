if(RWN_BUILD_PACKAGING AND (WIN32 OR APPLE))
  add_test(NAME lanpilot-desktop-package-workflow
    COMMAND "${CMAKE_COMMAND}" "-DBUILD_ROOT=${PROJECT_BINARY_DIR}"
      "-DCONFIG=$<CONFIG>" "-DHOST_SYSTEM=${CMAKE_SYSTEM_NAME}"
      -P "${CMAKE_CURRENT_SOURCE_DIR}/desktop_package_workflow.cmake")
  set_tests_properties(lanpilot-desktop-package-workflow PROPERTIES
    LABELS "workflow;packaging" TIMEOUT 240)
endif()

add_executable(rwn_process_fixture process_fixture.cpp)
add_executable(lanpilot_enrollment_identity_workflow enrollment_identity_workflow.cpp)
target_link_libraries(lanpilot_enrollment_identity_workflow PRIVATE rwn::core rwn_project_options)
add_test(NAME lanpilot-enrollment-identity-workflow COMMAND lanpilot_enrollment_identity_workflow)
set_tests_properties(lanpilot-enrollment-identity-workflow PROPERTIES LABELS "workflow;security")
add_executable(lanpilot_enrollment_pairing_workflow enrollment_pairing_workflow.cpp)
target_link_libraries(lanpilot_enrollment_pairing_workflow PRIVATE rwn::core rwn_project_options)
add_test(NAME lanpilot-enrollment-pairing-workflow COMMAND lanpilot_enrollment_pairing_workflow)
set_tests_properties(lanpilot-enrollment-pairing-workflow PROPERTIES LABELS "workflow;security")
add_executable(lanpilot_enrollment_certificate_workflow enrollment_certificate_workflow.cpp)
target_link_libraries(lanpilot_enrollment_certificate_workflow PRIVATE rwn::core rwn_project_options)
add_test(NAME lanpilot-enrollment-certificate-workflow COMMAND lanpilot_enrollment_certificate_workflow)
set_tests_properties(lanpilot-enrollment-certificate-workflow PROPERTIES LABELS "workflow;security")
if(TARGET rwn-enrollment-certificate-probe)
  add_test(NAME lanpilot-native-enrollment-certificate COMMAND rwn-enrollment-certificate-probe)
  set_tests_properties(lanpilot-native-enrollment-certificate PROPERTIES LABELS "workflow;security" TIMEOUT 20)
endif()
if(TARGET rwn-enrollment-journal-probe)
  add_test(NAME lanpilot-enrollment-socket-workflow COMMAND rwn-enrollment-setup-probe)
  set_tests_properties(lanpilot-enrollment-socket-workflow PROPERTIES LABELS "workflow;security" TIMEOUT 60)
  if(WIN32)
    add_test(NAME lanpilot-windows-lan-pairing COMMAND rwn-enrollment-setup-probe --windows-lan)
    set_tests_properties(lanpilot-windows-lan-pairing PROPERTIES LABELS "workflow;security" TIMEOUT 120)
    # Headless part only; `--host-session-loopback --capture` adds the
    # sessions that capture the real desktop and is run by hand.
    add_test(NAME lanpilot-host-session-loopback COMMAND rwn-enrollment-setup-probe --host-session-loopback)
    set_tests_properties(lanpilot-host-session-loopback PROPERTIES
      LABELS "workflow;security" TIMEOUT 300 PASS_REGULAR_EXPRESSION "host_session_loopback=PASS.* pairing_port_gated=1")
  endif()
  add_test(NAME lanpilot-native-enrollment-journal COMMAND rwn-enrollment-journal-probe)
  set_tests_properties(lanpilot-native-enrollment-journal PROPERTIES LABELS "workflow;security" TIMEOUT 120)
endif()
if(TARGET rwn-enrollment-key-probe)
  add_test(NAME lanpilot-native-enrollment-key COMMAND rwn-enrollment-key-probe)
  # Usually 8 s; 27 s on a hosted Mac. It starts PowerShell three times, which
  # may take up to a minute each on a fresh computer.
  set_tests_properties(lanpilot-native-enrollment-key PROPERTIES LABELS "workflow;security" TIMEOUT 240)
endif()
if(TARGET rwn-enrollment-pairing-probe)
  add_test(NAME lanpilot-native-enrollment-pairing COMMAND rwn-enrollment-pairing-probe)
  set_tests_properties(lanpilot-native-enrollment-pairing PROPERTIES LABELS "workflow;security" TIMEOUT 60)
endif()
target_link_libraries(rwn_process_fixture PRIVATE rwn_project_options)
if(MINGW)
  target_link_options(rwn_process_fixture PRIVATE -static)
endif()

add_executable(lanpilot_mac_configuration_workflow mac_product_configuration_workflow.cpp)
add_executable(lanpilot_agent_shutdown_workflow agent_shutdown_workflow.cpp ../desktop-agent/shutdown.cpp ../desktop-agent/run_audit.cpp)
target_link_libraries(lanpilot_agent_shutdown_workflow PRIVATE rwn::desktop rwn_project_options)
add_test(NAME lanpilot-agent-shutdown-workflow COMMAND lanpilot_agent_shutdown_workflow)
set_tests_properties(lanpilot-agent-shutdown-workflow PROPERTIES LABELS "workflow;security" TIMEOUT 20)

target_link_libraries(lanpilot_mac_configuration_workflow PRIVATE rwn::core rwn_project_options)
add_test(NAME lanpilot-macos-configuration-workflow COMMAND lanpilot_mac_configuration_workflow)
set_tests_properties(lanpilot-macos-configuration-workflow PROPERTIES LABELS "workflow;packaging;security")

add_executable(lanpilot_mac_login_workflow mac_login_service_workflow.cpp)
target_link_libraries(lanpilot_mac_login_workflow PRIVATE rwn_project_options)
add_test(NAME lanpilot-macos-login-workflow COMMAND lanpilot_mac_login_workflow)
set_tests_properties(lanpilot-macos-login-workflow PROPERTIES LABELS "workflow;packaging;security")

add_executable(lanpilot_mac_program_workflow mac_program_install_workflow.cpp)
target_link_libraries(lanpilot_mac_program_workflow PRIVATE rwn::core rwn_project_options)
add_test(NAME lanpilot-macos-program-workflow COMMAND lanpilot_mac_program_workflow)
set_tests_properties(lanpilot-macos-program-workflow PROPERTIES LABELS "workflow;packaging;security")

add_executable(rwn_flow_unit_tests flow_unit_tests.cpp)
target_compile_definitions(rwn_flow_unit_tests PRIVATE
  RWN_SOURCE_DIR="${PROJECT_SOURCE_DIR}"
  RWN_PROCESS_FIXTURE="$<TARGET_FILE:rwn_process_fixture>"
)
target_link_libraries(rwn_flow_unit_tests PRIVATE rwn::audio rwn::client_service rwn::core rwn::desktop rwn::host rwn::node_service rwn::protocol rwn_project_options)
add_dependencies(rwn_flow_unit_tests rwn_process_fixture)
add_test(NAME workflow-unit COMMAND rwn_flow_unit_tests)
set_tests_properties(workflow-unit PROPERTIES LABELS "unit;workflow")

# Our LZ4 block codec against the reference library, where the build has it.
find_library(RWN_REFERENCE_LZ4 lz4)
find_path(RWN_REFERENCE_LZ4_INCLUDE lz4.h)
if(RWN_REFERENCE_LZ4 AND RWN_REFERENCE_LZ4_INCLUDE)
  # It must link for every architecture built: a universal macOS build can
  # find a library that holds only one of them.
  include(CheckCXXSourceCompiles)
  set(CMAKE_REQUIRED_INCLUDES "${RWN_REFERENCE_LZ4_INCLUDE}")
  set(CMAKE_REQUIRED_LIBRARIES "${RWN_REFERENCE_LZ4}")
  check_cxx_source_compiles("#include <lz4.h>
int main() { return LZ4_versionNumber() > 0 ? 0 : 1; }" RWN_REFERENCE_LZ4_LINKS)
  unset(CMAKE_REQUIRED_INCLUDES)
  unset(CMAKE_REQUIRED_LIBRARIES)
endif()
if(RWN_REFERENCE_LZ4_LINKS)
  add_executable(rwn_lz4_reference_tests lz4_reference_tests.cpp)
  target_include_directories(rwn_lz4_reference_tests PRIVATE "${RWN_REFERENCE_LZ4_INCLUDE}")
  target_link_libraries(rwn_lz4_reference_tests PRIVATE rwn::desktop "${RWN_REFERENCE_LZ4}" rwn_project_options)
  add_test(NAME lz4-reference COMMAND rwn_lz4_reference_tests)
  set_tests_properties(lz4-reference PROPERTIES LABELS "unit" PASS_REGULAR_EXPRESSION "lz4_reference=PASS")
endif()

add_executable(rwn_security_tests security_tests.cpp)
target_compile_definitions(rwn_security_tests PRIVATE
  RWN_SOURCE_DIR="${PROJECT_SOURCE_DIR}"
  RWN_PROCESS_FIXTURE="$<TARGET_FILE:rwn_process_fixture>"
)
target_link_libraries(rwn_security_tests PRIVATE rwn::audio rwn::client_service rwn::core rwn::desktop rwn::node_service rwn::protocol rwn_project_options)
add_dependencies(rwn_security_tests rwn_process_fixture)
if(MSVC)
  # One source file each, with more sections than the usual object file counts.
  target_compile_options(rwn_flow_unit_tests PRIVATE /bigobj)
  target_compile_options(rwn_security_tests PRIVATE /bigobj)
endif()
if(WIN32)
  find_program(RWN_GIT_EXECUTABLE git REQUIRED)
  target_compile_definitions(rwn_flow_unit_tests PRIVATE
    RWN_GIT_EXECUTABLE="${RWN_GIT_EXECUTABLE}"
  )
  target_compile_definitions(rwn_security_tests PRIVATE
    RWN_GIT_EXECUTABLE="${RWN_GIT_EXECUTABLE}"
  )
  # The controller's paired-hosts directory (viewer/host_directory.cpp) has
  # headless unit tests here; the Viewer itself is Windows-only.
  # The connect tab's model (viewer/device_list_model.cpp) is tested with it.
  # The 這台電腦 tab's management client (viewer/host_admin_client.cpp) too,
  # the connect tab's reachability probe (viewer/host_reachability.cpp) and
  # its cache of this computer's addresses (viewer/local_addresses.cpp).
  target_sources(rwn_flow_unit_tests PRIVATE ../viewer/host_directory.cpp ../viewer/device_list_model.cpp
    ../viewer/host_admin_client.cpp ../viewer/host_reachability.cpp ../viewer/local_addresses.cpp)
  target_link_libraries(rwn_flow_unit_tests PRIVATE rwn::platform_windows iphlpapi ncrypt ws2_32)
  target_compile_definitions(rwn_flow_unit_tests PRIVATE RWN_TEST_WINDOWS_PLATFORM=1)
  # Machine-scope CNG keys and the SYSTEM/Administrators DACL need an
  # administrator; an unelevated run exits 77 and is reported as skipped.
  add_test(NAME lanpilot-machine-scope-stores COMMAND rwn_flow_unit_tests --machine-scope)
  set_tests_properties(lanpilot-machine-scope-stores PROPERTIES
    LABELS "workflow;security" TIMEOUT 60 SKIP_RETURN_CODE 77)
  target_link_libraries(rwn_security_tests PRIVATE rwn::platform_windows)
  target_compile_definitions(rwn_security_tests PRIVATE RWN_TEST_WINDOWS_PLATFORM=1)
endif()
if(TARGET rwn_transport_msquic)
  target_link_libraries(rwn_flow_unit_tests PRIVATE rwn::transport_msquic)
  target_compile_definitions(rwn_flow_unit_tests PRIVATE
    RWN_TEST_MSQUIC_PROVIDER=1
    RWN_TEST_MSQUIC_DLL="${RWN_MSQUIC_RUNTIME}"
  )
  target_link_libraries(rwn_security_tests PRIVATE rwn::transport_msquic)
  target_compile_definitions(rwn_security_tests PRIVATE
    RWN_TEST_MSQUIC_PROVIDER=1
    RWN_TEST_MSQUIC_DLL="${RWN_MSQUIC_RUNTIME}"
  )
endif()
add_test(NAME security COMMAND rwn_security_tests)
set_tests_properties(security PROPERTIES LABELS "security")

if(APPLE AND TARGET LanPilotMac)
  if(RWN_BUILD_PACKAGING)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    add_test(NAME lanpilot-macos-installer-workflow
      COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/mac_installer_workflow.py"
        --app "$<TARGET_BUNDLE_DIR:LanPilotMac>"
        --builder "${PROJECT_SOURCE_DIR}/packaging/macos/build-native-installer.py")
    set_tests_properties(lanpilot-macos-installer-workflow PROPERTIES
      LABELS "workflow;packaging;security" TIMEOUT 120)
    add_test(NAME lanpilot-personal-installer-workflow
      COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/personal_installer_workflow.py"
        "${PROJECT_SOURCE_DIR}/packaging/macos/build-personal-installer.py" "${PROJECT_SOURCE_DIR}/LICENSE")
    set_tests_properties(lanpilot-personal-installer-workflow PROPERTIES
      LABELS "workflow;packaging;security" TIMEOUT 120)
  endif()
  add_test(NAME lanpilot-macos-release-verifier
    COMMAND "$<TARGET_FILE:LanPilotMac>" --check-release-verifier)
  set_tests_properties(lanpilot-macos-release-verifier PROPERTIES LABELS "workflow;security"
    PASS_REGULAR_EXPRESSION "release_verifier=PASS")
  add_test(NAME lanpilot-macos-tls-command-graph
    COMMAND "${CMAKE_COMMAND}" "-DPROGRAM=$<TARGET_FILE:rwn-desktop-agent>"
      -P "${CMAKE_CURRENT_SOURCE_DIR}/mac_tls_command_guard.cmake")
  set_tests_properties(lanpilot-macos-tls-command-graph PROPERTIES LABELS "workflow;security")
  add_test(NAME lanpilot-macos-agent-entry-boundary
    COMMAND "${CMAKE_COMMAND}" "-DPROGRAM=$<TARGET_FILE:LanPilotMac>"
      -P "${CMAKE_CURRENT_SOURCE_DIR}/mac_agent_entry_guard.cmake")
  set_tests_properties(lanpilot-macos-agent-entry-boundary PROPERTIES LABELS "workflow;security")
  add_test(NAME lanpilot-macos-program-store-workflow
    COMMAND "$<TARGET_FILE:LanPilotMac>" --check-program-store)
  set_tests_properties(lanpilot-macos-program-store-workflow PROPERTIES
    LABELS "workflow;packaging;security"
    PASS_REGULAR_EXPRESSION "program_store=PASS")
  add_test(NAME lanpilot-macos-login-bundle-workflow
    COMMAND "$<TARGET_FILE:LanPilotMac>" --check-service-bundle)
  set_tests_properties(lanpilot-macos-login-bundle-workflow PROPERTIES
    LABELS "workflow;packaging;security"
    PASS_REGULAR_EXPRESSION "service_bundle=PASS")
  add_test(NAME lanpilot-macos-configuration-store-workflow
    COMMAND "$<TARGET_FILE:LanPilotMac>" --check-configuration-store)
  set_tests_properties(lanpilot-macos-configuration-store-workflow PROPERTIES
    LABELS "workflow;packaging;security"
    PASS_REGULAR_EXPRESSION "configuration_store=PASS")
  add_test(NAME lanpilot-macos-application-workflow
    COMMAND "$<TARGET_FILE:LanPilotMac>" --check-application)
  set_tests_properties(lanpilot-macos-application-workflow PROPERTIES
    LABELS "workflow;packaging;security"
    PASS_REGULAR_EXPRESSION "\"canonical_bundle\":true")
  add_test(NAME lanpilot-macos-layout-workflow
    COMMAND "$<TARGET_FILE:LanPilotMac>" --check-layout)
  set_tests_properties(lanpilot-macos-layout-workflow PROPERTIES
    LABELS "workflow;packaging" SKIP_RETURN_CODE 77
    PASS_REGULAR_EXPRESSION "application_layout=PASS")
  add_test(NAME lanpilot-macos-shared-agent-workflow
    COMMAND "$<TARGET_FILE:LanPilotMac>" --desktop-agent)
  set_tests_properties(lanpilot-macos-shared-agent-workflow PROPERTIES
    LABELS "workflow;packaging;security"
    PASS_REGULAR_EXPRESSION "desktop agent ready; capabilities=")
endif()

if(WIN32)
  find_program(RWN_WINDOWS_POWERSHELL powershell REQUIRED)
  if(RWN_BUILD_PACKAGING)
    add_test(NAME lanpilot-setup-workflow
      COMMAND "${RWN_WINDOWS_POWERSHELL}" -NoProfile -NonInteractive -ExecutionPolicy Bypass
        -File "${CMAKE_CURRENT_SOURCE_DIR}/setup_workflow.ps1"
        -Setup "$<TARGET_FILE:LanPilot-Setup>"
        -PackagingDirectory "${PROJECT_SOURCE_DIR}/packaging/windows")
    set_tests_properties(lanpilot-setup-workflow PROPERTIES LABELS "workflow;packaging;security" TIMEOUT 180)
  endif()
  # The update reminder's policy (tag grammar, response scan, due time,
  # settings file); never touches the network.
  add_executable(lanpilot_update_check_tests update_check_tests.cpp ../viewer/update_check.cpp)
  target_link_libraries(lanpilot_update_check_tests PRIVATE rwn::host winhttp rwn_project_options)
  add_test(NAME lanpilot-update-check COMMAND lanpilot_update_check_tests)
  set_tests_properties(lanpilot-update-check PROPERTIES
    LABELS "workflow;security" TIMEOUT 30 PASS_REGULAR_EXPRESSION "update_check=PASS")
  # The release workflow's tag gate and shape (GitHub alone runs the workflow).
  add_test(NAME lanpilot-release-workflow
    COMMAND "${RWN_WINDOWS_POWERSHELL}" -NoProfile -NonInteractive -ExecutionPolicy Bypass
      -File "${CMAKE_CURRENT_SOURCE_DIR}/release_workflow.ps1"
      -Script "${PROJECT_SOURCE_DIR}/packaging/Assert-ReleaseTag.ps1"
      -Workflow "${PROJECT_SOURCE_DIR}/.github/workflows/release.yml"
      -CMakeCache "${CMAKE_BINARY_DIR}/CMakeCache.txt" -Version "${PROJECT_VERSION}")
  set_tests_properties(lanpilot-release-workflow PROPERTIES
    LABELS "workflow;packaging;security" TIMEOUT 120 PASS_REGULAR_EXPRESSION "release_workflow=PASS")
  add_test(NAME lanpilot-viewer-reconnect-workflow COMMAND "$<TARGET_FILE:rwn-input-queue-probe>" --check-reconnect)
  set_tests_properties(lanpilot-viewer-reconnect-workflow PROPERTIES
    LABELS "workflow;security" TIMEOUT 10 PASS_REGULAR_EXPRESSION "viewer_reconnect=PASS")
  add_test(NAME lanpilot-viewer-queue-workflow COMMAND "$<TARGET_FILE:rwn-input-queue-probe>" --check-queues)
  set_tests_properties(lanpilot-viewer-queue-workflow PROPERTIES
    LABELS "workflow" TIMEOUT 10 PASS_REGULAR_EXPRESSION "viewer_queues=PASS")
  add_test(NAME lanpilot-viewer-startup-workflow COMMAND "$<TARGET_FILE:rwn-input-queue-probe>" --check-startup)
  set_tests_properties(lanpilot-viewer-startup-workflow PROPERTIES
    LABELS "workflow;security" TIMEOUT 10 PASS_REGULAR_EXPRESSION "viewer_startup=PASS")
  add_test(NAME lanpilot-viewer-pointer-routing-workflow COMMAND "$<TARGET_FILE:rwn-input-queue-probe>" --check-pointer-routing)
  set_tests_properties(lanpilot-viewer-pointer-routing-workflow PROPERTIES LABELS "workflow;security" TIMEOUT 10)
  # A full snapshot over a slow link (a Tailscale relay) commits, and the
  # rest of one that stalled is dropped without ending the session.
  add_test(NAME lanpilot-viewer-slow-snapshot COMMAND "$<TARGET_FILE:rwn-snapshot-receiver-probe>" slow)
  set_tests_properties(lanpilot-viewer-slow-snapshot PROPERTIES
    LABELS "workflow" TIMEOUT 60 SKIP_RETURN_CODE 77 PASS_REGULAR_EXPRESSION "receiver_link=PASS case=slow")
  add_test(NAME lanpilot-viewer-stalled-snapshot COMMAND "$<TARGET_FILE:rwn-snapshot-receiver-probe>" resume)
  set_tests_properties(lanpilot-viewer-stalled-snapshot PROPERTIES
    LABELS "workflow" TIMEOUT 60 SKIP_RETURN_CODE 77 PASS_REGULAR_EXPRESSION "receiver_link=PASS case=resume")
  # A new Windows host streams H.264 while the screen moves and restores
  # exact pixels when it stops; the Viewer acknowledges every exact frame.
  add_test(NAME lanpilot-viewer-windows-h264 COMMAND "$<TARGET_FILE:rwn-snapshot-receiver-probe>" windows-h264)
  set_tests_properties(lanpilot-viewer-windows-h264 PROPERTIES
    LABELS "workflow" TIMEOUT 120 SKIP_RETURN_CODE 77 PASS_REGULAR_EXPRESSION "receiver_h264=PASS")
  # The same with H.265: the hardware H.265 encoder to the Viewer's GPU decoder
  # (skips without one, as on CI).
  add_test(NAME lanpilot-viewer-windows-h265 COMMAND "$<TARGET_FILE:rwn-snapshot-receiver-probe>" windows-h265)
  set_tests_properties(lanpilot-viewer-windows-h265 PROPERTIES
    LABELS "workflow" TIMEOUT 120 SKIP_RETURN_CODE 77 PASS_REGULAR_EXPRESSION "receiver_h265=PASS")
  add_test(NAME lanpilot-viewer-windows-old-host COMMAND "$<TARGET_FILE:rwn-snapshot-receiver-probe>" windows-old-host)
  set_tests_properties(lanpilot-viewer-windows-old-host PROPERTIES
    LABELS "workflow" TIMEOUT 120 SKIP_RETURN_CODE 77 PASS_REGULAR_EXPRESSION "receiver_old_host=PASS")
  # Progressive patches: exact pixels as LZ4 blocks and restores against the
  # Viewer's retained exact picture, acknowledged by its digest.
  add_test(NAME lanpilot-viewer-windows-progressive
    COMMAND "$<TARGET_FILE:rwn-snapshot-receiver-probe>" windows-progressive)
  set_tests_properties(lanpilot-viewer-windows-progressive PROPERTIES
    LABELS "workflow" TIMEOUT 120 SKIP_RETURN_CODE 77 PASS_REGULAR_EXPRESSION "receiver_progressive=PASS")
  add_test(NAME lanpilot-viewer-windows-progressive-keeps-picture
    COMMAND "$<TARGET_FILE:rwn-snapshot-receiver-probe>" windows-progressive-keeps-picture)
  set_tests_properties(lanpilot-viewer-windows-progressive-keeps-picture PROPERTIES
    LABELS "workflow" TIMEOUT 60 SKIP_RETURN_CODE 77 PASS_REGULAR_EXPRESSION "receiver_progressive_keeps_picture=PASS")
  add_test(NAME lanpilot-viewer-windows-current
    COMMAND "$<TARGET_FILE:rwn-snapshot-receiver-probe>" windows-current)
  set_tests_properties(lanpilot-viewer-windows-current PROPERTIES
    LABELS "workflow" TIMEOUT 60 SKIP_RETURN_CODE 77 PASS_REGULAR_EXPRESSION "receiver_current=PASS")
  # A patched picture is shown once it is whole, not as its parts arrive.
  add_test(NAME lanpilot-viewer-windows-whole-pictures
    COMMAND "$<TARGET_FILE:rwn-snapshot-receiver-probe>" windows-whole-pictures)
  set_tests_properties(lanpilot-viewer-windows-whole-pictures PROPERTIES
    LABELS "workflow" TIMEOUT 60 SKIP_RETURN_CODE 77 PASS_REGULAR_EXPRESSION "receiver_whole_pictures=PASS")
  add_test(NAME lanpilot-viewer-windows-receipt-order
    COMMAND "$<TARGET_FILE:rwn-snapshot-receiver-probe>" windows-receipt-order)
  set_tests_properties(lanpilot-viewer-windows-receipt-order PROPERTIES
    LABELS "workflow" TIMEOUT 30 PASS_REGULAR_EXPRESSION "receiver_receipt_order=PASS")
  # Video that changes the surface size drops the exact frame the Viewer
  # kept; a restore against it is refused with a recovery request.
  add_test(NAME lanpilot-viewer-windows-restore-resize
    COMMAND "$<TARGET_FILE:rwn-snapshot-receiver-probe>" windows-restore-resize)
  set_tests_properties(lanpilot-viewer-windows-restore-resize PROPERTIES
    LABELS "workflow" TIMEOUT 60 SKIP_RETURN_CODE 77 PASS_REGULAR_EXPRESSION "receiver_restore_resize=PASS")
  # The window grows while an exact picture is on its way: the commit is
  # presented at the new size, not refused.
  add_test(NAME lanpilot-viewer-commit-after-resize
    COMMAND "$<TARGET_FILE:rwn-snapshot-receiver-probe>" commit-after-resize)
  set_tests_properties(lanpilot-viewer-commit-after-resize PROPERTIES
    LABELS "workflow" TIMEOUT 30 SKIP_RETURN_CODE 77 PASS_REGULAR_EXPRESSION "receiver_commit_after_resize=PASS")
  add_test(NAME lanpilot-schannel-label-address
    COMMAND "$<TARGET_FILE:rwn-schannel-fallback-loopback-probe>" --label-mismatch)
  set_tests_properties(lanpilot-schannel-label-address PROPERTIES
    LABELS "workflow;security" TIMEOUT 60 PASS_REGULAR_EXPRESSION "schannel_label_address=PASS")
  add_test(NAME lanpilot-schannel-pairing-selector
    COMMAND "$<TARGET_FILE:rwn-schannel-fallback-loopback-probe>" --selector)
  set_tests_properties(lanpilot-schannel-pairing-selector PROPERTIES
    LABELS "workflow;security" TIMEOUT 90 PASS_REGULAR_EXPRESSION "schannel_pairing_selector=PASS")
  # A window that comes back by itself says so, unless its host is too old.
  add_test(NAME lanpilot-schannel-returning-window
    COMMAND "$<TARGET_FILE:rwn-schannel-fallback-loopback-probe>" --returning-window)
  set_tests_properties(lanpilot-schannel-returning-window PROPERTIES
    LABELS "workflow;security" TIMEOUT 60 PASS_REGULAR_EXPRESSION "returning_window=PASS")
  # What the Viewer makes of a connection that ended between its channels.
  add_test(NAME lanpilot-schannel-half-attempt
    COMMAND "$<TARGET_FILE:rwn-schannel-fallback-loopback-probe>" --half-attempt)
  set_tests_properties(lanpilot-schannel-half-attempt PROPERTIES
    LABELS "workflow;security" TIMEOUT 60 PASS_REGULAR_EXPRESSION "half_attempt=PASS")
  # A host's key that Windows will not use, and what those who connect learn.
  add_test(NAME lanpilot-schannel-server-key
    COMMAND "$<TARGET_FILE:rwn-schannel-fallback-loopback-probe>" --server-key)
  set_tests_properties(lanpilot-schannel-server-key PROPERTIES
    LABELS "workflow;security" TIMEOUT 60 PASS_REGULAR_EXPRESSION "schannel_server_key=PASS")
  # Neither end looks for LanPilot's own certificates on the network, where a
  # silent one would hold up the connection.
  add_test(NAME lanpilot-schannel-offline
    COMMAND "$<TARGET_FILE:rwn-schannel-fallback-loopback-probe>" --offline)
  set_tests_properties(lanpilot-schannel-offline PROPERTIES
    LABELS "workflow;security" TIMEOUT 120 PASS_REGULAR_EXPRESSION "schannel_offline=PASS")
  add_test(NAME lanpilot-secure-pipe COMMAND "$<TARGET_FILE:rwn-secure-pipe-probe>")
  set_tests_properties(lanpilot-secure-pipe PROPERTIES
    LABELS "workflow;security" TIMEOUT 60 PASS_REGULAR_EXPRESSION "secure_pipe=PASS")
  add_test(NAME lanpilot-consent-tray COMMAND "$<TARGET_FILE:rwn-secure-pipe-probe>" --tray-prompt)
  set_tests_properties(lanpilot-consent-tray PROPERTIES
    LABELS "workflow;security" TIMEOUT 120 PASS_REGULAR_EXPRESSION "consent_tray=PASS.* menu_route_focus=decline quit_ends_session=1")
  add_test(NAME lanpilot-host-service COMMAND "$<TARGET_FILE:rwn-host-service-probe>")
  set_tests_properties(lanpilot-host-service PROPERTIES
    LABELS "workflow;security" TIMEOUT 120 PASS_REGULAR_EXPRESSION "host_service_probe=PASS")
  # Elevated only: installs, runs and removes LanPilotHostTest (exit 77 =
  # skipped when unelevated or when the production service is installed).
  add_test(NAME lanpilot-host-service-elevated
    COMMAND "$<TARGET_FILE:rwn-host-service-probe>" --elevated "$<TARGET_FILE:rwn-desktop-agent>")
  set_tests_properties(lanpilot-host-service-elevated PROPERTIES
    LABELS "workflow;security" TIMEOUT 300 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
  add_test(NAME lanpilot-pairing-layout-workflow
    COMMAND "$<TARGET_FILE:rwn-viewer>" --check-pairing-layout)
  set_tests_properties(lanpilot-pairing-layout-workflow PROPERTIES
    LABELS "workflow;security" TIMEOUT 10 PASS_REGULAR_EXPRESSION "pairing_layout=PASS")
  foreach(role IN ITEMS windows-host windows-client)
    add_test(NAME lanpilot-pairing-layout-${role}
      COMMAND "$<TARGET_FILE:rwn-viewer>" --check-pairing-layout ${role})
    set_tests_properties(lanpilot-pairing-layout-${role} PROPERTIES
      LABELS "workflow;security" TIMEOUT 10 PASS_REGULAR_EXPRESSION "pairing_layout=PASS")
  endforeach()
  add_test(NAME lanpilot-windows-lan-layout
    COMMAND "$<TARGET_FILE:rwn-viewer>" --check-windows-lan-layout)
  set_tests_properties(lanpilot-windows-lan-layout PROPERTIES
    LABELS "workflow;security" TIMEOUT 10 PASS_REGULAR_EXPRESSION "windows_lan_layout=PASS")
  # With the process probes, the layout probe also runs its cmd.exe exits.
  if(RWN_VIEWER_PROCESS_PROBES)
    set(_app_layout_viewer "$<TARGET_FILE:rwn-viewer-probes>")
  else()
    set(_app_layout_viewer "$<TARGET_FILE:rwn-viewer>")
  endif()
  add_test(NAME lanpilot-app-layout
    COMMAND "${_app_layout_viewer}" --check-app-layout)
  set_tests_properties(lanpilot-app-layout PROPERTIES
    LABELS "workflow;security" TIMEOUT 60 PASS_REGULAR_EXPRESSION "app_layout=PASS")
  # Task 7 (R7.1): the documentation screenshots still draw (the files in
  # doc/assets/app-2026-12 come from this flag), into a fresh build folder.
  file(TO_NATIVE_PATH "${CMAKE_CURRENT_BINARY_DIR}/render-screens" _render_screens_dir)
  add_test(NAME lanpilot-render-screens-folder
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/render-screens")
  set_tests_properties(lanpilot-render-screens-folder PROPERTIES FIXTURES_SETUP lanpilot_render_screens)
  add_test(NAME lanpilot-render-screens
    COMMAND "$<TARGET_FILE:rwn-viewer>" --render-screens "${_render_screens_dir}")
  set_tests_properties(lanpilot-render-screens PROPERTIES
    LABELS "workflow" TIMEOUT 60 FIXTURES_REQUIRED lanpilot_render_screens
    PASS_REGULAR_EXPRESSION "render_screens=PASS files=160")
  if(RWN_BUILD_PACKAGING)
    add_test(NAME lanpilot-setup-render-screens
      COMMAND "$<TARGET_FILE:LanPilot-Setup>" --render-screens "${_render_screens_dir}")
    set_tests_properties(lanpilot-setup-render-screens PROPERTIES
      LABELS "workflow" TIMEOUT 60 FIXTURES_REQUIRED lanpilot_render_screens
      PASS_REGULAR_EXPRESSION "render_screens=PASS files=45")
  endif()
  # Final fix wave follow-up (M5): the shipped rwn-viewer.exe never answers
  # the process-starting probes, in any configuration.
  add_test(NAME lanpilot-viewer-without-probes
    COMMAND "${CMAKE_COMMAND}" "-DVIEWER=$<TARGET_FILE:rwn-viewer>"
      -P "${CMAKE_CURRENT_SOURCE_DIR}/viewer_without_probes.cmake")
  set_tests_properties(lanpilot-viewer-without-probes PROPERTIES
    LABELS "packaging;security" TIMEOUT 90 PASS_REGULAR_EXPRESSION "viewer_without_probes=PASS")
  # Final fix wave M5: probes that start other programs exist only in a
  # build with RWN_VIEWER_PROCESS_PROBES, in the test-only rwn-viewer-probes.
  if(RWN_VIEWER_PROCESS_PROBES)
  # Task 6: the verified elevation of the installed runtime's agent, the
  # runtime lease, the quit request an update sends to the running app and
  # the preview windows_host slot cleanup (fixtures in temporary folders).
  add_test(NAME lanpilot-installed-runtime
    COMMAND "$<TARGET_FILE:rwn-viewer-probes>" --check-installed-runtime)
  set_tests_properties(lanpilot-installed-runtime PROPERTIES
    LABELS "workflow;security" TIMEOUT 60 PASS_REGULAR_EXPRESSION "installed_runtime=PASS")
  endif()
  # Task 6 fix I2(b): the elevated agent and the viewer that starts it take
  # their DLLs from System32 only. Task 7: so does LanPilot-Setup.exe, which
  # also starts the elevated agent and runs from a downloads folder, beside
  # whatever else was downloaded there. No installed program needs a DLL that
  # Windows does not bring.
  set(_dependent_load_images "$<TARGET_FILE:rwn-desktop-agent>|$<TARGET_FILE:rwn-viewer>")
  set(_dependent_load_count 2)
  if(RWN_BUILD_PACKAGING)
    string(APPEND _dependent_load_images "|$<TARGET_FILE:LanPilot-Setup>")
    set(_dependent_load_count 3)
  endif()
  add_test(NAME lanpilot-dependent-load-flags
    COMMAND "${RWN_WINDOWS_POWERSHELL}" -NoProfile -NonInteractive -ExecutionPolicy Bypass
      -File "${CMAKE_CURRENT_SOURCE_DIR}/dependent_load_flags.ps1"
      -Images "${_dependent_load_images}"
      -Others "$<TARGET_FILE:LanPilot>|$<TARGET_FILE:rwn-maintenance-launcher>")
  set_tests_properties(lanpilot-dependent-load-flags PROPERTIES
    LABELS "packaging;security" TIMEOUT 90
    PASS_REGULAR_EXPRESSION "dependent_load_flags=PASS images=${_dependent_load_count} others=2 planted_dll_ignored=${_dependent_load_count}")
  add_test(NAME lanpilot-ui-kit-layout
    COMMAND "$<TARGET_FILE:rwn-viewer>" --check-ui-kit)
  set_tests_properties(lanpilot-ui-kit-layout PROPERTIES
    LABELS "workflow" TIMEOUT 20 PASS_REGULAR_EXPRESSION "ui_kit=PASS")
  # Windows lays out text for one program at a time. These do little else:
  # side by side each takes many times as long (eight at once: 14 s for what
  # takes 0.9 s alone, on an idle processor), so they go one after another.
  set(_text_tests lanpilot-app-layout lanpilot-ui-kit-layout lanpilot-render-screens lanpilot-windows-lan-layout
    lanpilot-pairing-layout-workflow lanpilot-pairing-layout-windows-host lanpilot-pairing-layout-windows-client)
  if(RWN_BUILD_PACKAGING)
    list(APPEND _text_tests lanpilot-setup-render-screens)
  endif()
  set_tests_properties(${_text_tests} PROPERTIES RESOURCE_LOCK text)
  add_test(NAME lanpilot-source-export-workflow
    COMMAND "${RWN_WINDOWS_POWERSHELL}" -NoProfile -ExecutionPolicy Bypass
      -File "${CMAKE_CURRENT_SOURCE_DIR}/source_export_workflow.ps1"
      -PackagingDirectory "${PROJECT_SOURCE_DIR}/packaging")
  set_tests_properties(lanpilot-source-export-workflow PROPERTIES LABELS "workflow;packaging;security")
  add_test(NAME lanpilot-product-install-workflow
    COMMAND "${RWN_WINDOWS_POWERSHELL}" -NoProfile -ExecutionPolicy Bypass
      -File "${CMAKE_CURRENT_SOURCE_DIR}/product_install_workflow.ps1"
      -Launcher "$<TARGET_FILE:LanPilot>"
      -Viewer "$<TARGET_FILE:rwn-viewer>"
      -AppFixture "$<TARGET_FILE:lanpilot_launcher_viewer_fixture>"
      -PackagingDirectory "${PROJECT_SOURCE_DIR}/packaging/windows")
  set_tests_properties(lanpilot-product-install-workflow PROPERTIES LABELS "workflow;packaging;security" TIMEOUT 600)
  add_executable(lanpilot_launcher_viewer_fixture WIN32 launcher_viewer_fixture.cpp)
  target_link_libraries(lanpilot_launcher_viewer_fixture PRIVATE shell32 rwn_project_options)
  if(MINGW)
    target_link_options(lanpilot_launcher_viewer_fixture PRIVATE -municode)
  endif()
  add_dependencies(rwn_flow_unit_tests lanpilot_launcher_viewer_fixture)
  add_test(NAME lanpilot-launcher-app-route
    COMMAND "${RWN_WINDOWS_POWERSHELL}" -NoProfile -ExecutionPolicy Bypass
      -File "${CMAKE_CURRENT_SOURCE_DIR}/launcher_app_route_workflow.ps1"
      -Launcher "$<TARGET_FILE:LanPilot>"
      -ViewerFixture "$<TARGET_FILE:lanpilot_launcher_viewer_fixture>"
      -PackagingDirectory "${PROJECT_SOURCE_DIR}/packaging/windows")
  set_tests_properties(lanpilot-launcher-app-route PROPERTIES
    LABELS "workflow;packaging;security" TIMEOUT 180 PASS_REGULAR_EXPRESSION "launcher_app_route=PASS")
  if(RWN_VIEWER_PROCESS_PROBES)  # M5
  # The app's Mac row through the real launcher and bootstrap (Plan 2 Task 3).
  add_test(NAME lanpilot-app-mac-connect
    COMMAND "${RWN_WINDOWS_POWERSHELL}" -NoProfile -ExecutionPolicy Bypass
      -File "${CMAKE_CURRENT_SOURCE_DIR}/app_mac_connect_workflow.ps1"
      -Launcher "$<TARGET_FILE:LanPilot>"
      -Viewer "$<TARGET_FILE:rwn-viewer-probes>"
      -PackagingDirectory "${PROJECT_SOURCE_DIR}/packaging/windows")
  set_tests_properties(lanpilot-app-mac-connect PROPERTIES
    LABELS "workflow;packaging;security" TIMEOUT 300 PASS_REGULAR_EXPRESSION "app_mac_connect=PASS")
  endif()
  add_dependencies(rwn_flow_unit_tests rwn-maintenance-launcher LanPilot)
  add_test(NAME lanpilot-maintenance-launcher-workflow
    COMMAND "${RWN_WINDOWS_POWERSHELL}" -NoProfile -ExecutionPolicy Bypass
      -File "${CMAKE_CURRENT_SOURCE_DIR}/maintenance_launcher_workflow.ps1"
      -Launcher "$<TARGET_FILE:rwn-maintenance-launcher>"
      -PackagingDirectory "${PROJECT_SOURCE_DIR}/packaging/windows")
  set_tests_properties(lanpilot-maintenance-launcher-workflow PROPERTIES
    LABELS "workflow;packaging;security")
  add_test(NAME lanpilot-product-layout-workflow
    COMMAND "${RWN_WINDOWS_POWERSHELL}" -NoProfile -ExecutionPolicy Bypass
      -File "${CMAKE_CURRENT_SOURCE_DIR}/lanpilot_product_layout_workflow.ps1"
      -ViewerFixture "$<TARGET_FILE:lanpilot_launcher_viewer_fixture>"
      -PackagingDirectory "${PROJECT_SOURCE_DIR}/packaging/windows")
  set_tests_properties(lanpilot-product-layout-workflow PROPERTIES
    LABELS "workflow;packaging")
  add_test(NAME lanpilot-trust-renewal-workflow
    COMMAND "${RWN_WINDOWS_POWERSHELL}" -NoProfile -ExecutionPolicy Bypass
      -File "${CMAKE_CURRENT_SOURCE_DIR}/trust_renewal_workflow.ps1"
      -PackagingDirectory "${PROJECT_SOURCE_DIR}/packaging/windows")
  # Alone: a renewal waits for every rwn-viewer.exe that is not the app itself,
  # and other tests start that program too.
  set_tests_properties(lanpilot-trust-renewal-workflow PROPERTIES
    LABELS "workflow;packaging;security" RUN_SERIAL TRUE SKIP_RETURN_CODE 77)
  add_test(NAME lanpilot-background-trust-workflow
    COMMAND "${RWN_WINDOWS_POWERSHELL}" -NoProfile -ExecutionPolicy Bypass
      -File "${CMAKE_CURRENT_SOURCE_DIR}/background_trust_workflow.ps1"
      -PackagingDirectory "${PROJECT_SOURCE_DIR}/packaging/windows")
  set_tests_properties(lanpilot-background-trust-workflow PROPERTIES
    LABELS "workflow;packaging;security")
endif()

if(WIN32)
  # H.264 on Windows: the Media Foundation encoder against the Viewer's
  # decoder. The software encoder must work everywhere; the hardware part
  # skips itself where no hardware encoder can be configured.
  add_executable(rwn_windows_h264_tests windows_h264_tests.cpp)
  target_link_libraries(rwn_windows_h264_tests PRIVATE rwn::platform_windows rwn::desktop rwn_project_options)
  if(MSVC)
    target_compile_options(rwn_windows_h264_tests PRIVATE /bigobj)
  endif()
  # Local two-end benchmark (not a CTest): the host stream with real encoders
  # over a simulated link to a model Viewer with real decoders.
  add_executable(rwn_visual_bench visual_bench.cpp)
  target_link_libraries(rwn_visual_bench PRIVATE rwn::platform_windows rwn::desktop gdi32 rwn_project_options)
  add_test(NAME windows-h264 COMMAND rwn_windows_h264_tests)
  # The real Windows clipboard, in a window station of the test's own: the
  # user's clipboard is neither read nor written.
  add_executable(rwn_windows_clipboard_tests windows_clipboard_tests.cpp)
  target_link_libraries(rwn_windows_clipboard_tests PRIVATE rwn::platform_windows rwn::desktop rwn_project_options)
  add_test(NAME windows-clipboard COMMAND rwn_windows_clipboard_tests)
  # 77: Windows lets no program open a clipboard while the screen is locked.
  set_tests_properties(windows-clipboard PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77
    PASS_REGULAR_EXPRESSION "windows_clipboard=PASS")
  add_executable(rwn_windows_debug_log_tests windows_debug_log_tests.cpp)
  target_link_libraries(rwn_windows_debug_log_tests PRIVATE rwn::platform_windows rwn_project_options)
  if(MINGW)
    target_link_options(rwn_windows_debug_log_tests PRIVATE -municode)
  endif()
  add_test(NAME windows-debug-log COMMAND rwn_windows_debug_log_tests)
  set_tests_properties(windows-debug-log PROPERTIES TIMEOUT 60 PASS_REGULAR_EXPRESSION "windows_debug_log=PASS")
  # Loads mfplat.dll late, like the programs, and takes it away.
  add_executable(rwn_windows_without_media_tests windows_without_media_tests.cpp)
  target_link_libraries(rwn_windows_without_media_tests PRIVATE rwn::platform_windows rwn::desktop rwn_project_options)
  lanpilot_system32_only(rwn_windows_without_media_tests)
  add_test(NAME windows-without-media COMMAND rwn_windows_without_media_tests)
  set_tests_properties(windows-without-media PROPERTIES TIMEOUT 60
    PASS_REGULAR_EXPRESSION "windows_without_media=PASS")
  # 77: no Media Foundation H.264 here (some Windows Server images); the
  # encoder tests were skipped, so CTest reports a skip, not a pass.
  set_tests_properties(windows-h264 PROPERTIES LABELS "unit" TIMEOUT 120 SKIP_RETURN_CODE 77)
endif()

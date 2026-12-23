if(WIN32)
  # windows_lan_ui.cpp hosts through desktop-agent/windows_lan_host.hpp, which
  # names the host session policy; every target below that compiles it links it.
  # host_tray.cpp (the --tray entry) is built here without
  # LANPILOT_TEST_FIXTURES: these tray copies trust only the SYSTEM helper.
  # The fixture tray exists only in tools/rwn-secure-pipe-probe.
  # pairing_client.cpp pairs LanPilotHost hosts into host_directory.cpp.
  # app_window.cpp is the one LanPilot window (--app / --tray); the probes
  # below compile main.cpp, so it travels with the other entry sources.
  # app_connect_tab.cpp, device_list_model.cpp and host_reachability.cpp are
  # its connect tab;
  # app_host_tab.cpp and host_admin_client.cpp its 這台電腦 tab, which shares
  # local_addresses.cpp with windows_lan_ui.cpp. ui/render.cpp draws them
  # off screen for --render-screens (Task 7, WIC: windowscodecs).
  # update_check.cpp is the update reminder (its one request: WinHTTP).
  # session_notice.cpp is the message over the remote picture.
  set(_viewer_entry_sources app_window.cpp app_connect_tab.cpp app_host_tab.cpp device_list_model.cpp
    installed_runtime.cpp installed_runtime_check.cpp preview_host_cleanup.cpp
    host_admin_client.cpp host_directory.cpp host_reachability.cpp host_tray.cpp local_addresses.cpp pairing_client.cpp
    session_notice.cpp windows_lan_ui.cpp ui/ui_kit.cpp ui/theme.cpp ui/render.cpp update_check.cpp)
  # Final fix wave I3: the window's 版本 line shows the product version.
  set_source_files_properties(app_window.cpp PROPERTIES COMPILE_DEFINITIONS LANPILOT_APP_VERSION=L"${PROJECT_VERSION}")
  add_executable(LanPilot WIN32 product_launcher.cpp)
  target_link_libraries(LanPilot PRIVATE shell32 ole32 user32 uuid rwn_project_options)
  if(MINGW)
    target_link_options(LanPilot PRIVATE -municode)
  endif()
  add_executable(rwn-maintenance-launcher WIN32 maintenance_launcher.cpp)
  target_link_libraries(rwn-maintenance-launcher PRIVATE shell32 rwn_project_options)
  if(MINGW)
    target_link_options(rwn-maintenance-launcher PRIVATE -municode)
  endif()
  add_executable(rwn-input-queue-probe input_queue_probe.cpp d3d11_renderer.cpp ${_viewer_entry_sources})
  target_link_libraries(rwn-input-queue-probe PRIVATE
    rwn::desktop rwn::host rwn::platform_windows
    d3d11 dxgi gdi32 iphlpapi shell32 user32 advapi32 bcrypt windowscodecs winhttp rwn_project_options)
  add_executable(rwn-color-gpu-probe color_gpu_probe.cpp d3d11_renderer.cpp)
  target_link_libraries(rwn-color-gpu-probe PRIVATE
    rwn::desktop rwn::platform_windows
    d3d11 dxgi gdi32 shell32 user32 rwn_project_options)
  add_executable(rwn-decoder-epoch-probe decoder_epoch_probe.cpp d3d11_renderer.cpp ${_viewer_entry_sources})
  target_link_libraries(rwn-decoder-epoch-probe PRIVATE
    rwn::desktop rwn::host rwn::platform_windows
    d3d11 dxgi gdi32 iphlpapi shell32 user32 advapi32 bcrypt windowscodecs winhttp rwn_project_options)
  add_executable(rwn-snapshot-receiver-probe snapshot_receiver_probe.cpp d3d11_renderer.cpp ${_viewer_entry_sources})
  target_link_libraries(rwn-snapshot-receiver-probe PRIVATE
    rwn::desktop rwn::host rwn::platform_windows
    d3d11 dxgi gdi32 iphlpapi shell32 user32 advapi32 bcrypt windowscodecs winhttp rwn_project_options)
  add_executable(rwn-snapshot-gpu-probe snapshot_gpu_probe.cpp d3d11_renderer.cpp)
  target_link_libraries(rwn-snapshot-gpu-probe PRIVATE
    rwn::desktop rwn::platform_windows
    d3d11 dxgi gdi32 shell32 user32 rwn_project_options)
  add_executable(rwn-viewer WIN32 main.cpp d3d11_renderer.cpp ${_viewer_entry_sources})
  # Task 6 fix I2(b): DLL imports from System32 only (it starts the elevated agent).
  if(MINGW)
    target_sources(rwn-viewer PRIVATE "${PROJECT_SOURCE_DIR}/platform/windows/src/system32_dependent_loads.cpp")
  elseif(MSVC)
    target_link_options(rwn-viewer PRIVATE /DEPENDENTLOADFLAG:0x800)
  endif()
  target_link_libraries(rwn-viewer PRIVATE
    rwn::desktop rwn::host rwn::platform_windows
    d3d11 dxgi gdi32 iphlpapi shell32 user32 advapi32 bcrypt windowscodecs winhttp rwn_project_options)
  if(MINGW)
    target_link_options(rwn-viewer PRIVATE -municode)
  endif()
  # Final fix wave M5: --check-app-mac-connect, --check-installed-runtime and
  # the app layout probe's cmd.exe exits start other programs. They are built
  # only into rwn-viewer-probes.exe, a test-only copy of the viewer that no
  # install rule, CPack component or setup package ever names. rwn-viewer.exe
  # (what setup embeds) never has them, whatever this option says; the root
  # CMakeLists.txt refuses to configure packaging if it ever did.
  if(RWN_VIEWER_PROCESS_PROBES)
    add_executable(rwn-viewer-probes WIN32 main.cpp d3d11_renderer.cpp ${_viewer_entry_sources})
    if(MINGW)
      target_sources(rwn-viewer-probes PRIVATE "${PROJECT_SOURCE_DIR}/platform/windows/src/system32_dependent_loads.cpp")
      target_link_options(rwn-viewer-probes PRIVATE -municode)
    elseif(MSVC)
      target_link_options(rwn-viewer-probes PRIVATE /DEPENDENTLOADFLAG:0x800)
    endif()
    target_link_libraries(rwn-viewer-probes PRIVATE
      rwn::desktop rwn::host rwn::platform_windows
      d3d11 dxgi gdi32 iphlpapi shell32 user32 advapi32 bcrypt windowscodecs winhttp rwn_project_options)
    target_compile_definitions(rwn-viewer-probes PRIVATE LANPILOT_PROCESS_PROBES)
  endif()
endif()

# Final fix wave follow-up (M5): the rwn-viewer.exe that setup embeds and the
# install rules ship never carries the probes that start other programs,
# whatever RWN_VIEWER_PROCESS_PROBES says (those live in the test-only
# rwn-viewer-probes.exe). Each probe flag must be an unknown argument (64)
# and must print nothing of its probe.
#   cmake -DVIEWER=<rwn-viewer.exe> -P viewer_without_probes.cmake
if(NOT VIEWER)
  message(FATAL_ERROR "VIEWER is required")
endif()
set(_missing "${CMAKE_CURRENT_BINARY_DIR}/viewer-without-probes-missing")
foreach(_probe
    "--check-installed-runtime"
    "--check-app-mac-connect;${_missing}/LanPilot.exe;${_missing}")
  execute_process(COMMAND "${VIEWER}" ${_probe}
    RESULT_VARIABLE _code OUTPUT_VARIABLE _out ERROR_VARIABLE _err TIMEOUT 30)
  list(GET _probe 0 _flag)
  if(NOT _code EQUAL 64 OR _out MATCHES "installed_runtime|app_mac_connect")
    message(FATAL_ERROR "rwn-viewer still answers ${_flag}: exit ${_code} ${_out}${_err}")
  endif()
endforeach()
message("viewer_without_probes=PASS")

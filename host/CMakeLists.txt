# Platform-free host policy. No source in this library includes a Windows
# header except the one atomic-replace backend selected below, which is only
# compiled on Windows; every other build (macOS CI) uses the POSIX backend.
add_library(rwn_host
  src/consent_wire.cpp
  src/host_service_core.cpp
  src/json_file.cpp
  src/session_policy.cpp
  src/trust_registry.cpp
)
if(WIN32)
  target_sources(rwn_host PRIVATE src/atomic_file_windows.cpp)
  # The protected DACL of a file saved in the host data directory.
  target_link_libraries(rwn_host PRIVATE advapi32)
else()
  target_sources(rwn_host PRIVATE src/atomic_file_posix.cpp)
endif()
target_include_directories(rwn_host PUBLIC include)
# rwn::desktop supplies the ReverseControlType enum named in
# session_policy.hpp. It is the cross-platform wire library already built on
# every CI platform; rwn_host only uses its header.
target_link_libraries(rwn_host
  PUBLIC rwn::desktop rwn::transport
  PRIVATE rwn::core rwn_project_options)
add_library(rwn::host ALIAS rwn_host)

# Platform-free host policy. No source in this library includes a Windows
# header except the one atomic-replace backend selected below, which is only
# compiled on Windows; every other build (macOS CI) uses the POSIX backend.
add_library(rwn_host
  src/trust_registry.cpp
)
if(WIN32)
  target_sources(rwn_host PRIVATE src/atomic_file_windows.cpp)
else()
  target_sources(rwn_host PRIVATE src/atomic_file_posix.cpp)
endif()
target_include_directories(rwn_host PUBLIC include)
target_link_libraries(rwn_host
  PUBLIC rwn::transport
  PRIVATE rwn::core rwn_project_options)
add_library(rwn::host ALIAS rwn_host)

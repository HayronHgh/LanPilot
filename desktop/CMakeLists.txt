add_library(rwn_desktop
  src/desktop.cpp
  src/hybrid_visual.cpp
  src/lz4_block.cpp
  src/byte_packer.cpp
  src/pixel_batch.cpp
  src/coding_cost.cpp
  src/visual_flow.cpp
  src/activity_mode.cpp
  src/progressive_patcher.cpp
  src/move_finder.cpp
  src/visual_evidence.cpp
  src/visual_trace.cpp
)

target_include_directories(rwn_desktop PUBLIC include)
target_link_libraries(rwn_desktop
  PUBLIC rwn::core rwn::protocol rwn::transport
  PRIVATE rwn_project_options
)
add_library(rwn::desktop ALIAS rwn_desktop)

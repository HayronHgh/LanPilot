# lanpilot_system32_only(<program>): the program takes no DLL from the folder
# it runs from, which may be one its user can write to (an installed runtime)
# or one where anything was put (a downloads folder).
#
# Windows looks for a DLL there first, unless it is one Windows keeps for
# itself, like kernel32. A program can ask for System32 only: for what it
# imports (DependentLoadFlags) and, once it runs, for everything
# (src/system32_only.cpp). Neither covers what an imported DLL needs in turn
# while the program is still being started: secur32 brings sspicli, ncrypt
# brings ntasn1, d3d11 brings dxgi. So a DLL that Windows does not keep for
# itself is loaded late, when one of its functions is first called.
# tests/dependent_load_flags.ps1 checks the programs as they were built.
set(LANPILOT_LATE_DLLS bcrypt crypt32 d3d11 dnsapi dxgi iphlpapi mfplat ncrypt secur32 tbs winhttp wtsapi32)

if(MINGW)
  # GNU ld has no /DELAYLOAD. dlltool makes import libraries that do the same;
  # these have the names of the usual ones and are looked for before them.
  set(LANPILOT_LATE_LIBRARIES "${PROJECT_BINARY_DIR}/late-dlls")
  file(MAKE_DIRECTORY "${LANPILOT_LATE_LIBRARIES}")
  foreach(_dll IN LISTS LANPILOT_LATE_DLLS)
    execute_process(COMMAND "${CMAKE_CXX_COMPILER}" "-print-file-name=lib${_dll}.a"
      OUTPUT_VARIABLE _usual OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
    if("${_usual}" IS_NEWER_THAN "${LANPILOT_LATE_LIBRARIES}/lib${_dll}.a")
      execute_process(COMMAND "${CMAKE_NM}" -g --defined-only "${_usual}"
        OUTPUT_VARIABLE _symbols ERROR_QUIET COMMAND_ERROR_IS_FATAL ANY)
      string(REGEX MATCHALL " T [A-Za-z_][A-Za-z0-9_]*" _functions "${_symbols}")
      list(TRANSFORM _functions REPLACE "^ T " "")
      list(REMOVE_DUPLICATES _functions)
      list(JOIN _functions "\n" _functions)
      file(WRITE "${LANPILOT_LATE_LIBRARIES}/${_dll}.def" "LIBRARY ${_dll}.dll\nEXPORTS\n${_functions}\n")
      execute_process(COMMAND "${CMAKE_DLLTOOL}" -d "${_dll}.def" -y "${_dll}.new"
        WORKING_DIRECTORY "${LANPILOT_LATE_LIBRARIES}" COMMAND_ERROR_IS_FATAL ANY)
      file(RENAME "${LANPILOT_LATE_LIBRARIES}/${_dll}.new" "${LANPILOT_LATE_LIBRARIES}/lib${_dll}.a")
    endif()
  endforeach()
endif()

function(lanpilot_system32_only program)
  target_sources(${program} PRIVATE "${PROJECT_SOURCE_DIR}/platform/windows/src/system32_only.cpp")
  if(MSVC)
    list(TRANSFORM LANPILOT_LATE_DLLS REPLACE "(.+)" "/DELAYLOAD:\\1.dll" OUTPUT_VARIABLE _late)
    # LNK4199: not every program uses every one of them.
    target_link_options(${program} PRIVATE /DEPENDENTLOADFLAG:0x800 ${_late} /IGNORE:4199)
  elseif(MINGW)
    target_link_directories(${program} BEFORE PRIVATE "${LANPILOT_LATE_LIBRARIES}")
    # Asked for by name: the libraries that need it come after delayimp.
    target_link_options(${program} PRIVATE -Wl,-u,__delayLoadHelper2)
  endif()
  target_link_libraries(${program} PRIVATE delayimp)
endfunction()

# NetMuxor is a Go program; CMake drives the Go toolchain so the
# usual configure/build/install flow works:
#
#   cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
#   cmake --build build
#   sudo cmake --install build          # -> /usr/local/bin/netmuxor
#
# The default install prefix on Unix is /usr/local, so the binary
# lands in /usr/local/bin. Override with -DCMAKE_INSTALL_PREFIX=...
# (and DESTDIR is honoured for staged installs).

cmake_minimum_required(VERSION 3.16)

project(netmuxor
  VERSION 0.3.0
  DESCRIPTION "Headscale/Tailscale userspace muxer (multiple tsnet nodes, one SOCKS5 + HTTP/PAC proxy)"
  HOMEPAGE_URL "https://github.com/NetMuxor/NetMuxor"
  LANGUAGES NONE
)

# No compiled language is enabled, so GNUInstallDirs cannot infer the
# libdir from a target architecture; we ship no libraries, pin it.
if(NOT DEFINED CMAKE_INSTALL_LIBDIR)
  set(CMAKE_INSTALL_LIBDIR lib)
endif()
include(GNUInstallDirs)

# ---------------------------------------------------------------- Go ---
find_program(GO_EXECUTABLE NAMES go
  DOC "Path to the Go toolchain")
if(NOT GO_EXECUTABLE)
  message(FATAL_ERROR
    "Go toolchain not found in PATH. Install Go (see go.mod for the "
    "required version) or pass -DGO_EXECUTABLE=/path/to/go.")
endif()

execute_process(
  COMMAND "${GO_EXECUTABLE}" version
  OUTPUT_VARIABLE GO_VERSION_OUTPUT
  OUTPUT_STRIP_TRAILING_WHITESPACE
)
message(STATUS "Found Go: ${GO_EXECUTABLE} (${GO_VERSION_OUTPUT})")

# ------------------------------------------------------------- options ---
option(NETMUXOR_BUILD_TESTS "Register the Go test suite with CTest" ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
  message(STATUS "No build type specified; defaulting to Release")
endif()

# --------------------------------------------------------------- build ---
file(GLOB_RECURSE NETMUXOR_GO_SOURCES CONFIGURE_DEPENDS
  "${CMAKE_CURRENT_SOURCE_DIR}/cmd/*.go"
  "${CMAKE_CURRENT_SOURCE_DIR}/internal/*.go"
)

# Under bin/ so the output file does not collide with the custom
# target of the same name in the build root (circular dependency).
set(NETMUXOR_BINARY "${CMAKE_CURRENT_BINARY_DIR}/bin/netmuxor${CMAKE_EXECUTABLE_SUFFIX}")

set(GO_BUILD_FLAGS -trimpath)
if(NOT CMAKE_BUILD_TYPE STREQUAL "Debug")
  list(APPEND GO_BUILD_FLAGS "-ldflags=-s -w -X main.version=${PROJECT_VERSION}")
else()
  list(APPEND GO_BUILD_FLAGS "-ldflags=-X main.version=${PROJECT_VERSION}")
endif()

add_custom_command(
  OUTPUT "${NETMUXOR_BINARY}"
  COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/bin"
  COMMAND "${CMAKE_COMMAND}" -E env CGO_ENABLED=0
          "${GO_EXECUTABLE}" build ${GO_BUILD_FLAGS}
          -o "${NETMUXOR_BINARY}" ./cmd/netmuxor
  DEPENDS ${NETMUXOR_GO_SOURCES}
          "${CMAKE_CURRENT_SOURCE_DIR}/go.mod"
          "${CMAKE_CURRENT_SOURCE_DIR}/go.sum"
  WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
  COMMENT "Building netmuxor ${PROJECT_VERSION} with Go"
  VERBATIM
)

add_custom_target(netmuxor ALL DEPENDS "${NETMUXOR_BINARY}")

# --------------------------------------------------------------- tests ---
if(NETMUXOR_BUILD_TESTS)
  enable_testing()
  add_test(
    NAME go-tests
    COMMAND "${GO_EXECUTABLE}" test ./...
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
  )
endif()

# ------------------------------------------------------------- install ---
install(PROGRAMS "${NETMUXOR_BINARY}"
  DESTINATION "${CMAKE_INSTALL_BINDIR}"
)

install(FILES README.md LICENSE
  DESTINATION "${CMAKE_INSTALL_DOCDIR}"
)

install(FILES config.example.toml
  DESTINATION "${CMAKE_INSTALL_DATADIR}/netmuxor/examples"
)

# ----------------------------------------------------------- uninstall ---
if(NOT TARGET uninstall)
  configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/cmake_uninstall.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/cmake_uninstall.cmake"
    IMMEDIATE @ONLY
  )
  add_custom_target(uninstall
    COMMAND "${CMAKE_COMMAND}" -P "${CMAKE_CURRENT_BINARY_DIR}/cmake_uninstall.cmake"
    COMMENT "Uninstalling netmuxor"
  )
endif()

message(STATUS "Install prefix: ${CMAKE_INSTALL_PREFIX} (binary -> ${CMAKE_INSTALL_FULL_BINDIR}/netmuxor)")

cmake_minimum_required(VERSION 3.28)
project(syncthing_client LANGUAGES CXX ASM)
include(SymbianApp)

# Protocol library (platform-independent, unit + integration tested on host)
# plus the Symbian UI/WLAN/TLS glue.
symbian_add_executable(syncthing_client
  app.cc
  direct_client.cc
  proto/sha256.cc
  proto/deviceid.cc
  proto/lz4block.cc
  proto/bep.cc
  proto/session.cc)

set(SYMBIAN_ENABLE_ABSEIL_STATUS ON CACHE BOOL "Required by this app" FORCE)
set(SYMBIAN_ENABLE_TIMER_TASKS ON CACHE BOOL "Required by this app" FORCE)
if(NOT TARGET Symbian::AbseilStatusOr OR NOT TARGET Symbian::Stackless OR
   NOT EXISTS "${SYMBIAN_SDK_PREFIX}/cmake/modern_cpp.h")
  message(FATAL_ERROR
    "This app requires modern C++, Abseil Status and timer tasks; "
    "update the SDK")
endif()

# Runtime note: AbseilStatusOr owns the SDK's "streams" runtime profile and
# EUser/fiber imports (SymbianAbseil.cmake); linking Symbian::Threads here
# would drag in the incompatible "default" runtime (SymbianPic.cmake refuses
# mixed profiles). WorkerExecutor/EventExecutor come from the streams runtime.
target_link_libraries(syncthing_client PRIVATE
  Symbian::WindowServer
  Symbian::Gdi
  Symbian::AbseilStatusOr
  Symbian::Stackless
  Symbian::Connectivity  # native socket support
  Symbian::Tls           # esock/insock + vendored Mbed TLS 1.3
  Symbian::Storage)      # File Server access for the shared folder

# Symbian::Tls includes the SDK's error-reporting OS entropy provider.
# Leave mbedtls_hardware_poll to that library.
add_library(syncthing_commdb SHARED IMPORTED)
set_target_properties(syncthing_commdb PROPERTIES IMPORTED_LOCATION
  "${SYMBIAN_SDK_PREFIX}/proxies/commdb/commdb.dso")
target_link_libraries(syncthing_client PRIVATE syncthing_commdb)

# Direct TLS uses the exact Mbed TLS port configuration used for its archives.
set_source_files_properties(direct_client.cc PROPERTIES COMPILE_OPTIONS "-idirafter;${SYMBIAN_SDK_PREFIX}/include/native")
set_source_files_properties(direct_client.cc PROPERTIES COMPILE_DEFINITIONS
  "MBEDTLS_STATIC;MBEDTLS_USER_CONFIG_FILE=\"symbian_mbedtls/config.h\";MBEDTLS_SSL_PROTO_TLS1_3;SYMBIAN_MBEDTLS_GUEST=1")
target_compile_definitions(syncthing_client PRIVATE
  SYMBIAN_ENABLE_ABSEIL_STATUS=1 SYMBIAN_ENABLE_TIMER_TASKS=1)

target_include_directories(syncthing_client PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")

set(modern_cpp "${SYMBIAN_SDK_PREFIX}/cmake/modern_cpp.h")
target_compile_options(syncthing_client PRIVATE
  "$<$<COMPILE_LANGUAGE:CXX>:SHELL:-include \"${modern_cpp}\">")


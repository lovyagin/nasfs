cmake_minimum_required(VERSION 3.16)
option(NASFS_DOCS_ONLY "Configure only the Doxygen documentation" OFF)
if(NASFS_DOCS_ONLY)
  set(nasfs_languages NONE)
else()
  set(nasfs_languages C)
endif()
project(nasfs VERSION 0.1.0 LANGUAGES ${nasfs_languages})

if(NASFS_DOCS_ONLY)
  include(docs/Docs.cmake)
  return()
endif()

include(GNUInstallDirs)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_compile_definitions(_POSIX_C_SOURCE=200809L _FILE_OFFSET_BITS=64)

option(ENABLE_DEBUG "Enable debug build" OFF)
option(NASFS_INSTALL_SYSTEMD "Install the systemd unit" ON)
option(NASFS_ENABLE_SANITIZERS
       "Enable address and undefined behavior sanitizers" OFF)
set(NASFS_SYSTEMD_UNIT_DIR "${CMAKE_INSTALL_LIBDIR}/systemd/system"
    CACHE PATH "Directory for installing systemd service units")

if(ENABLE_DEBUG)
  set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -g -O0 -DDEBUG")
else()
  set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -O3")
endif()

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -Wpedantic")

if(NASFS_ENABLE_SANITIZERS)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  else()
    message(FATAL_ERROR "Sanitizers are only supported with Clang or GCC")
  endif()
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(UV REQUIRED libuv)
pkg_check_modules(OQS REQUIRED liboqs)
pkg_check_modules(SODIUM REQUIRED libsodium)
pkg_check_modules(OPENSSL REQUIRED openssl)
pkg_check_modules(SQLITE REQUIRED IMPORTED_TARGET sqlite3>=3.38)

set(NASFS_BINDIR "${CMAKE_INSTALL_FULL_BINDIR}")
set(NASFS_SYSCONFDIR "${CMAKE_INSTALL_FULL_SYSCONFDIR}/nasfs")
set(NASFS_LOCALSTATEDIR "${CMAKE_INSTALL_FULL_LOCALSTATEDIR}")
set(NASFS_DATADIR "${CMAKE_INSTALL_FULL_DATADIR}")

configure_file(server/config/nasfs.conf.in ${CMAKE_CURRENT_BINARY_DIR}/nasfs.conf
               @ONLY)

configure_file(utils/nasfsctl.in ${CMAKE_CURRENT_BINARY_DIR}/nasfsctl @ONLY)
configure_file(systemd/nasfs.service.in ${CMAKE_CURRENT_BINARY_DIR}/nasfs.service
               @ONLY)

set(blake3_sources
  vendor/blake3/blake3.c
  vendor/blake3/blake3_dispatch.c
  vendor/blake3/blake3_portable.c
)
set(blake3_definitions
  BLAKE3_NO_SSE2 BLAKE3_NO_SSE41 BLAKE3_NO_AVX2 BLAKE3_NO_AVX512
  BLAKE3_USE_NEON=0
)

add_library(nasfs_common STATIC
  ${blake3_sources}
  common/src/protocol.c
  common/src/version.c
  common/src/handshake.c
  common/src/auth.c
  common/src/ecc.c
  common/src/crypto_engine.c
  common/src/pake.c
)
target_compile_definitions(nasfs_common PRIVATE ${blake3_definitions})
target_include_directories(nasfs_common PRIVATE vendor/blake3)
target_include_directories(nasfs_common PUBLIC
  common/include
  ${UV_INCLUDE_DIRS}
  ${OQS_INCLUDE_DIRS}
  ${SODIUM_INCLUDE_DIRS}
  ${OPENSSL_INCLUDE_DIRS}
)
target_link_directories(nasfs_common PUBLIC
  ${UV_LIBRARY_DIRS}
  ${OQS_LIBRARY_DIRS}
  ${SODIUM_LIBRARY_DIRS}
  ${OPENSSL_LIBRARY_DIRS}
)
target_compile_options(nasfs_common PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(nasfs_common PUBLIC
  ${UV_LIBRARIES}
  ${OQS_LIBRARIES}
  ${SODIUM_LIBRARIES}
  ${OPENSSL_LIBRARIES}
)

add_executable(nasfs_server
  server/src/main.c
  server/src/config/config.c
  server/src/logging/log.c
  server/src/network/session.c
  server/src/storage.c
  server/src/version_store.c
  server/src/file_service.c
  server/src/utils/daemon.c
  server/src/utils/pid_file.c
  server/src/utils/signal_handler.c
)
target_include_directories(nasfs_server PRIVATE server/include common/include)
target_compile_options(nasfs_server PRIVATE -Wall -Wextra -Wpedantic)
target_link_directories(nasfs_server PRIVATE
  ${UV_LIBRARY_DIRS}
  ${OQS_LIBRARY_DIRS}
  ${SODIUM_LIBRARY_DIRS}
  ${OPENSSL_LIBRARY_DIRS}
)
target_link_libraries(nasfs_server PRIVATE nasfs_common PkgConfig::SQLITE ${OPENSSL_LIBRARIES})

add_library(nasfs_client_api STATIC
  client/src/client.c
  client/src/read_cache.c
  client/src/read_cache_lru.c
  client/src/read_cache_2q.c
)
target_include_directories(nasfs_client_api PUBLIC client/include)
target_compile_options(nasfs_client_api PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(nasfs_client_api PUBLIC nasfs_common)

add_executable(nasfs_client client/src/main.c)
target_compile_options(nasfs_client PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(nasfs_client PRIVATE nasfs_client_api)

enable_testing()

add_executable(test_handshake tests/test_handshake.c)
target_include_directories(test_handshake PRIVATE common/include)
target_compile_options(test_handshake PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(test_handshake PRIVATE nasfs_common)

add_executable(test_config tests/test_config.c server/src/config/config.c)
target_include_directories(test_config PRIVATE server/include common/include)
target_compile_options(test_config PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(test_config PRIVATE nasfs_common)

add_executable(test_auth tests/test_auth.c)
target_include_directories(test_auth PRIVATE common/include)
target_compile_options(test_auth PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(test_auth PRIVATE nasfs_common)

add_executable(test_encryption tests/test_encryption.c)
target_include_directories(test_encryption PRIVATE common/include)
target_compile_options(test_encryption PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(test_encryption PRIVATE nasfs_common)

add_executable(test_ecc tests/test_ecc.c)
target_include_directories(test_ecc PRIVATE common/include)
target_compile_options(test_ecc PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(test_ecc PRIVATE nasfs_common)

add_executable(test_pake tests/test_pake.c)
target_include_directories(test_pake PRIVATE common/include)
target_compile_options(test_pake PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(test_pake PRIVATE nasfs_common)

add_executable(test_read_session tests/test_read_session.c)
target_compile_options(test_read_session PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(test_read_session PRIVATE nasfs_client_api)

add_executable(benchmark_read_cache tests/benchmark_read_cache.c)
target_compile_options(benchmark_read_cache PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(benchmark_read_cache PRIVATE nasfs_client_api)

add_executable(benchmark tests/benchmark.c)
target_include_directories(benchmark PRIVATE common/include)
target_compile_options(benchmark PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(benchmark PRIVATE nasfs_common)

add_executable(nasfs_optimizer utils/nasfs_optimizer.c)
target_include_directories(nasfs_optimizer PRIVATE
    ${UV_INCLUDE_DIRS} ${SODIUM_INCLUDE_DIRS} ${OPENSSL_INCLUDE_DIRS})
target_link_directories(nasfs_optimizer PRIVATE
    ${UV_LIBRARY_DIRS} ${SODIUM_LIBRARY_DIRS} ${OPENSSL_LIBRARY_DIRS})
target_link_libraries(nasfs_optimizer PRIVATE
    ${UV_LIBRARIES} ${SODIUM_LIBRARIES} ${OPENSSL_LIBRARIES})

add_test(NAME unit_handshake COMMAND test_handshake)
add_test(NAME unit_config COMMAND test_config)
add_test(NAME unit_auth COMMAND test_auth)
add_test(NAME unit_encryption COMMAND test_encryption)
add_test(NAME unit_ecc COMMAND test_ecc)
add_test(NAME unit_pake COMMAND test_pake)
add_test(NAME integration_e2e COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_end_to_end.sh)
set_tests_properties(
  integration_e2e
  PROPERTIES
  TIMEOUT 60
  ENVIRONMENT
    "NASFS_SERVER_BIN=$<TARGET_FILE:nasfs_server>;NASFS_CLIENT_BIN=$<TARGET_FILE:nasfs_client>"
)

add_test(NAME integration_encryption COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_file_encryption.sh)
set_tests_properties(
  integration_encryption
  PROPERTIES
  TIMEOUT 150
  ENVIRONMENT
    "NASFS_SERVER_BIN=$<TARGET_FILE:nasfs_server>;NASFS_CLIENT_BIN=$<TARGET_FILE:nasfs_client>"
)

add_test(NAME integration_lifecycle COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_lifecycle.sh)
set_tests_properties(
  integration_lifecycle
  PROPERTIES
  TIMEOUT 30
  ENVIRONMENT
    "NASFS_SERVER_BIN=$<TARGET_FILE:nasfs_server>;NASFS_CLIENT_BIN=$<TARGET_FILE:nasfs_client>"
)

add_test(NAME integration_read_session COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_read_session.sh)
set_tests_properties(
  integration_read_session
  PROPERTIES
  TIMEOUT 30
  ENVIRONMENT
    "NASFS_SERVER_BIN=$<TARGET_FILE:nasfs_server>;NASFS_CLIENT_BIN=$<TARGET_FILE:nasfs_client>;NASFS_SESSION_TEST_BIN=$<TARGET_FILE:test_read_session>"
)

install(TARGETS nasfs_server nasfs_client
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(PROGRAMS ${CMAKE_CURRENT_BINARY_DIR}/nasfsctl
  DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(FILES ${CMAKE_CURRENT_BINARY_DIR}/nasfs.conf
  DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/nasfs
)

if(NASFS_INSTALL_SYSTEMD)
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/nasfs.service
    DESTINATION ${NASFS_SYSTEMD_UNIT_DIR}
  )
endif()

install(DIRECTORY DESTINATION ${CMAKE_INSTALL_LOCALSTATEDIR}/run/nasfs)
install(DIRECTORY DESTINATION ${CMAKE_INSTALL_LOCALSTATEDIR}/log/nasfs)

install(DIRECTORY DESTINATION ${CMAKE_INSTALL_DATADIR}/nasfs/storage)

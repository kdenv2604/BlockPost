# SPDX-License-Identifier: MIT
cmake_minimum_required(VERSION 3.25)
project(BlockPostTls VERSION 4.0.0 LANGUAGES C)

include(CTest)
include(CheckPIESupported)

set(BLOCKPOST_OPENSSL_PREFIX "" CACHE PATH "Install prefix from build-openssl.py")
option(BLOCKPOST_BUILD_FUZZERS "Build Clang libFuzzer parser targets" OFF)
if(NOT IS_DIRECTORY "${BLOCKPOST_OPENSSL_PREFIX}")
    message(FATAL_ERROR "Set BLOCKPOST_OPENSSL_PREFIX to the verified private OpenSSL installation.")
endif()
file(REAL_PATH "${BLOCKPOST_OPENSSL_PREFIX}" openssl_prefix)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/openssl-source.json" openssl_lock)
file(READ "${openssl_prefix}/blockpost-openssl-provenance.json" openssl_provenance)
foreach(field IN ITEMS version sha256 signing_fingerprint)
    string(JSON locked GET "${openssl_lock}" "${field}")
    string(JSON built GET "${openssl_provenance}" "${field}")
    if(NOT locked STREQUAL built)
        message(FATAL_ERROR "Private OpenSSL provenance does not match the source lock (${field}).")
    endif()
endforeach()
string(JSON option_count LENGTH "${openssl_provenance}" configure_options)
set(configure_options)
if(option_count GREATER 0)
    math(EXPR last_option "${option_count} - 1")
    foreach(index RANGE ${last_option})
        string(JSON option GET "${openssl_provenance}" configure_options ${index})
        list(APPEND configure_options "${option}")
    endforeach()
endif()
if(NOT "no-shared" IN_LIST configure_options OR NOT "no-dso" IN_LIST configure_options)
    message(FATAL_ERROR "The private OpenSSL must be built with no-shared and no-dso.")
endif()

string(JSON openssl_version GET "${openssl_lock}" version)
set(OPENSSL_ROOT_DIR "${openssl_prefix}")
set(OPENSSL_USE_STATIC_LIBS TRUE)
if(MSVC)
    set(OPENSSL_MSVC_STATIC_RT TRUE)
endif()
find_package(OpenSSL ${openssl_version} EXACT REQUIRED COMPONENTS SSL Crypto)

# FindOpenSSL may search system locations when the private prefix is incomplete.
# Validate each candidate path, including multi-configuration MSVC builds.
file(REAL_PATH "${OPENSSL_INCLUDE_DIR}" openssl_include)
cmake_path(IS_PREFIX openssl_prefix "${openssl_include}" NORMALIZE private_include)
if(NOT private_include)
    message(FATAL_ERROR "OpenSSL headers are outside the verified prefix.")
endif()
foreach(library IN ITEMS OpenSSL::SSL OpenSSL::Crypto)
    get_target_property(configurations "${library}" IMPORTED_CONFIGURATIONS)
    set(locations IMPORTED_LOCATION)
    if(configurations)
        foreach(configuration IN LISTS configurations)
            list(APPEND locations "IMPORTED_LOCATION_${configuration}")
        endforeach()
    endif()
    set(found_location FALSE)
    foreach(location IN LISTS locations)
        get_target_property(library_path "${library}" "${location}")
        if(library_path)
            file(REAL_PATH "${library_path}" resolved_library)
            cmake_path(IS_PREFIX openssl_prefix "${resolved_library}" NORMALIZE private_library)
            if(NOT private_library OR NOT resolved_library MATCHES "\\.(a|lib)$")
                message(FATAL_ERROR "${library} is not a private static archive.")
            endif()
            set(found_location TRUE)
        endif()
    endforeach()
    if(NOT found_location)
        message(FATAL_ERROR "No private archive location found for ${library}.")
    endif()
endforeach()

# Передаём проверенные заголовки через -I, чтобы Clang не выбрал системный OpenSSL.
set_property(TARGET OpenSSL::SSL OpenSSL::Crypto PROPERTY SYSTEM FALSE)

find_package(Git REQUIRED)
execute_process(
    COMMAND "${GIT_EXECUTABLE}" rev-parse --verify HEAD
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    OUTPUT_VARIABLE revision OUTPUT_STRIP_TRAILING_WHITESPACE
    COMMAND_ERROR_IS_FATAL ANY
)
execute_process(
    COMMAND "${GIT_EXECUTABLE}" status --porcelain --untracked-files=normal
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    OUTPUT_VARIABLE edited OUTPUT_STRIP_TRAILING_WHITESPACE
    COMMAND_ERROR_IS_FATAL ANY
)
if(edited)
    string(APPEND revision "-dirty")
endif()

string(REPLACE "." ";" version_parts "${openssl_version}")
list(GET version_parts 0 openssl_major)
list(GET version_parts 1 openssl_minor)
list(GET version_parts 2 openssl_patch)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED TRUE)
set(CMAKE_C_EXTENSIONS FALSE)

add_library(blockpost_tls_options INTERFACE)
if(MSVC)
    # OpenSSL с no-shared на VC использует статическую библиотеку времени исполнения.
    set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreaded)
    target_compile_options(blockpost_tls_options INTERFACE /utf-8 /W4 /WX /GS /sdl /guard:cf)
    target_link_options(blockpost_tls_options INTERFACE /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /guard:cf /Brepro)
    find_program(dependency_tool NAMES dumpbin REQUIRED)
elseif(CMAKE_SYSTEM_NAME MATCHES "^(Linux|FreeBSD)$" AND
       CMAKE_C_COMPILER_ID MATCHES "^(GNU|Clang)$")
    check_pie_supported(LANGUAGES C)
    if(NOT CMAKE_C_LINK_PIE_SUPPORTED)
        message(FATAL_ERROR "A compiler and linker with PIE support are required.")
    endif()
    set(CMAKE_POSITION_INDEPENDENT_CODE TRUE)
    target_compile_options(blockpost_tls_options INTERFACE -Wall -Wextra -Wconversion -Werror -fstack-protector-strong)
    target_compile_definitions(blockpost_tls_options INTERFACE "$<$<CONFIG:Release>:_FORTIFY_SOURCE=3>")
    target_link_options(blockpost_tls_options INTERFACE -Wl,-z,relro,-z,now -Wl,--build-id=none)
    find_program(dependency_tool NAMES ldd REQUIRED)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin" AND CMAKE_C_COMPILER_ID STREQUAL "AppleClang")
    set(CMAKE_POSITION_INDEPENDENT_CODE TRUE)
    target_compile_options(blockpost_tls_options INTERFACE -Wall -Wextra -Wconversion -Werror -fstack-protector-strong)
    target_link_options(blockpost_tls_options INTERFACE -Wl,-dead_strip)
    find_program(dependency_tool NAMES otool REQUIRED)
else()
    message(FATAL_ERROR "Use MSVC on Windows, GCC/Clang on Linux or FreeBSD, or AppleClang on macOS.")
endif()

add_library(blockpost_tls_core STATIC
    src/tls-profile.c
    src/tls-cert-policy.c
    src/tls-stream.c
    src/tls-relay.c
    src/identity-input.c
    src/dual-auth.c
    src/dual-keys.c
    src/inner-channel.c
    src/inner-command.c
    src/inner-identity.c
    src/net-socket.c
    src/peer-header.c
    src/quic-stream.c
    src/root-binding.c
    src/root-command.c
    src/stdio-bridge.c
    src/transport-identity.c
    src/transport-quic.c
    src/transport-quic-server.c
    src/transport-tcp.c
    src/transport-wss.c
    src/wss-http.c
)
target_include_directories(blockpost_tls_core PUBLIC src)
find_package(Threads REQUIRED)
target_link_libraries(blockpost_tls_core PUBLIC
    blockpost_tls_options OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
if(WIN32)
    target_link_libraries(blockpost_tls_core PUBLIC ws2_32)
endif()

add_executable(BlockPost.Quic src/main.c)
target_compile_definitions(BlockPost.Quic PRIVATE
    BP_RELEASE_VERSION="${PROJECT_VERSION}"
    BP_REVISION="${revision}"
    BP_OPENSSL_MAJOR=${openssl_major}
    BP_OPENSSL_MINOR=${openssl_minor}
    BP_OPENSSL_PATCH=${openssl_patch}
)
target_link_libraries(BlockPost.Quic PRIVATE blockpost_tls_core)

if(BUILD_TESTING)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    add_executable(tls_profile_check
        tests/tls-profile-check.c
        tests/tls-test-fixture.c
        tests/tls-stream-check.c
        tests/ca-bundle-check.c)
    target_link_libraries(tls_profile_check PRIVATE blockpost_tls_core)
    add_executable(tls_identity_input_check tests/identity-input-check.c)
    target_link_libraries(tls_identity_input_check PRIVATE blockpost_tls_core)
    add_executable(tls_peer_header_check tests/peer-header-check.c)
    target_link_libraries(tls_peer_header_check PRIVATE blockpost_tls_core)
    add_executable(tls_relay_check tests/tls-relay-check.c tests/tls-test-fixture.c)
    target_link_libraries(tls_relay_check PRIVATE blockpost_tls_core)
    add_executable(tls_net_socket_check tests/net-socket-check.c)
    target_link_libraries(tls_net_socket_check PRIVATE blockpost_tls_core)
    add_executable(tls_stdio_bridge_check tests/stdio-bridge-check.c)
    target_link_libraries(tls_stdio_bridge_check PRIVATE blockpost_tls_core)
    add_executable(tls_inner_channel_check tests/inner-channel-check.c)
    target_link_libraries(tls_inner_channel_check PRIVATE blockpost_tls_core)
    add_executable(tls_wss_http_check tests/wss-http-check.c)
    target_link_libraries(tls_wss_http_check PRIVATE blockpost_tls_core)
    add_test(NAME tls_profile_and_loopback COMMAND tls_profile_check)
    add_test(NAME tls_identity_input COMMAND tls_identity_input_check)
    add_test(NAME tls_peer_header COMMAND tls_peer_header_check)
    add_test(NAME tls_relay COMMAND tls_relay_check)
    add_test(NAME tls_net_socket COMMAND "${Python3_EXECUTABLE}" -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/local_unix.py"
        $<TARGET_FILE:tls_net_socket_check>)
    add_test(NAME tls_tcp_commands COMMAND "${Python3_EXECUTABLE}" -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/tcp-commands.py"
        $<TARGET_FILE:BlockPost.Quic> $<TARGET_FILE:tls_profile_check>)
    add_test(NAME tls_quic_commands COMMAND "${Python3_EXECUTABLE}" -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/tcp-commands.py"
        $<TARGET_FILE:BlockPost.Quic> $<TARGET_FILE:tls_profile_check> quic)
    add_test(NAME tls_stdio_bridge COMMAND "${Python3_EXECUTABLE}" -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/stdio-bridge-check.py"
        $<TARGET_FILE:tls_stdio_bridge_check>)
    add_test(NAME tls_inner_channel COMMAND "${Python3_EXECUTABLE}" -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/inner-channel-check.py"
        $<TARGET_FILE:tls_inner_channel_check>)
    add_test(NAME tls_inner_commands COMMAND "${Python3_EXECUTABLE}" -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/inner-channel-check.py"
        $<TARGET_FILE:BlockPost.Quic> dual)
    add_test(NAME tls_wss_http COMMAND tls_wss_http_check)
    add_test(NAME tls_wss_commands COMMAND "${Python3_EXECUTABLE}" -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/wss-commands.py"
        $<TARGET_FILE:BlockPost.Quic> $<TARGET_FILE:tls_profile_check>)
    set_tests_properties(tls_profile_and_loopback tls_identity_input tls_peer_header
        tls_net_socket PROPERTIES TIMEOUT 20)
    # The 4 KiB half-close stress case takes about 40 seconds on FreeBSD i386.
    if(CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
        set_tests_properties(tls_relay PROPERTIES TIMEOUT 60)
    else()
        set_tests_properties(tls_relay PROPERTIES TIMEOUT 20)
    endif()
    set_tests_properties(tls_tcp_commands tls_quic_commands tls_stdio_bridge tls_inner_channel
        tls_inner_commands tls_wss_http tls_wss_commands PROPERTIES TIMEOUT 50)
    add_test(NAME tls_source_policy COMMAND "${CMAKE_COMMAND}"
        "-DSOURCE_DIRECTORY=${CMAKE_CURRENT_SOURCE_DIR}/src"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/check-source.cmake")
    add_test(NAME tls_static_link COMMAND "${CMAKE_COMMAND}"
        "-DHELPER=$<TARGET_FILE:BlockPost.Quic>"
        "-DDEPENDENCY_TOOL=${dependency_tool}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/check-linkage.cmake")
    add_test(NAME tls_build_identity COMMAND "${CMAKE_COMMAND}"
        "-DHELPER=$<TARGET_FILE:BlockPost.Quic>"
        "-DEXPECTED_OPENSSL=${openssl_version}"
        "-DEXPECTED_REVISION=${revision}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/check-version.cmake")
endif()

if(BLOCKPOST_BUILD_FUZZERS)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "BLOCKPOST_BUILD_FUZZERS requires Clang with libFuzzer support.")
    endif()
    add_executable(wss_http_fuzz tests/fuzz-wss-http.c src/wss-http.c)
    target_include_directories(wss_http_fuzz PRIVATE src)
    target_link_libraries(wss_http_fuzz PRIVATE blockpost_tls_options OpenSSL::Crypto)
    target_compile_options(wss_http_fuzz PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(wss_http_fuzz PRIVATE -fsanitize=fuzzer,address,undefined)
endif()

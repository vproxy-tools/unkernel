# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
cmake_minimum_required(VERSION 3.24)

if(WIN32)
    project(libunkernel LANGUAGES C ASM_MASM)
else()
    project(libunkernel LANGUAGES C ASM)
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(NOT WIN32)
    if(NOT CMAKE_BUILD_TYPE)
        set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
    endif()
    set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/${CMAKE_BUILD_TYPE}")
    set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/${CMAKE_BUILD_TYPE}")
    set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/${CMAKE_BUILD_TYPE}")
endif()

if(MSVC)
    add_compile_options($<$<COMPILE_LANGUAGE:C>:/W4> $<$<COMPILE_LANGUAGE:C>:/WX> $<$<COMPILE_LANGUAGE:C>:/utf-8>)
else()
    add_compile_options($<$<COMPILE_LANGUAGE:C>:-Wall> $<$<COMPILE_LANGUAGE:C>:-Wextra> $<$<COMPILE_LANGUAGE:C>:-Werror>)
endif()

if(WIN32)
    set(UK_ARCH_SRC arch/win64_x86_64.asm)
    set(UK_M0_REG_SRC tests/xmm_check_win64.asm)
elseif((APPLE OR CMAKE_SYSTEM_NAME STREQUAL "Linux") AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
    set(UK_ARCH_SRC arch/unix_aarch64.S)
    set(UK_M0_REG_SRC tests/registers_aarch64.S)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64")
    set(UK_ARCH_SRC arch/linux_x86_64.S)
    set(UK_M0_REG_SRC tests/xmm_check_linux_x64.S)
else()
    message(FATAL_ERROR "Unsupported native host: ${CMAKE_SYSTEM_NAME}/${CMAKE_SYSTEM_PROCESSOR}")
endif()

# Shared library: libunkernel.dll / libunkernel.so / libunkernel.dylib (zero V8 / Node / libuv dependencies)
add_library(libunkernel SHARED
    memory/arena.c
    memory/elf_loader.c
    runtime/veh.c
    runtime/vm.c
    runtime/syscall.c
    ${UK_ARCH_SRC}
)

target_compile_definitions(libunkernel PRIVATE UK_BUILD_DLL)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(UK_PID1_BIN "${CMAKE_CURRENT_BINARY_DIR}/generated/uk-pid1")
    set(UK_PID1_HDR "${CMAKE_CURRENT_BINARY_DIR}/generated/uk_pid1_bin.h")
    add_custom_command(
        OUTPUT "${UK_PID1_BIN}"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/generated"
        COMMAND "${CMAKE_C_COMPILER}"
            -O2 -s -nostdlib -static
            -fno-stack-protector -fno-asynchronous-unwind-tables
            -Wall -Wextra -Werror
            -Wl,--build-id=none -Wl,-z,max-page-size=4096 -Wl,-z,noseparate-code
            -o "${UK_PID1_BIN}"
            "${CMAKE_CURRENT_SOURCE_DIR}/runtime/pid1_helper.c"
        DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/runtime/pid1_helper.c"
        COMMENT "Building freestanding static uk-pid1 ELF"
        VERBATIM
    )
    add_custom_command(
        OUTPUT "${UK_PID1_HDR}"
        COMMAND "${CMAKE_COMMAND}"
            "-DINPUT=${UK_PID1_BIN}"
            "-DOUTPUT=${UK_PID1_HDR}"
            "-DSYMBOL=uk_pid1_elf"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tools/bin2header.cmake"
        DEPENDS "${UK_PID1_BIN}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/bin2header.cmake"
        COMMENT "Embedding uk-pid1 ELF into uk_pid1_bin.h"
        VERBATIM
    )
    set(UK_KWBOX_BIN "${CMAKE_CURRENT_BINARY_DIR}/generated/uk-kwbox")
    set(UK_KWBOX_HDR "${CMAKE_CURRENT_BINARY_DIR}/generated/uk_kwbox_bin.h")
    set(UK_KWBOX_SRC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../guest/src")
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
        set(UK_ZIG_TARGET "aarch64-linux-musl")
    else()
        set(UK_ZIG_TARGET "x86_64-linux-musl")
    endif()
    find_program(UK_ZIG_EXE NAMES zig HINTS "$ENV{ZIG}" "$ENV{HOME}/.local/zig-0.16.0" /opt/zig)
    if(UK_ZIG_EXE)
        set(UK_KWBOX_CC "${UK_ZIG_EXE}" cc -target "${UK_ZIG_TARGET}")
    else()
        set(UK_KWBOX_CC "${CMAKE_C_COMPILER}")
    endif()
    add_custom_command(
        OUTPUT "${UK_KWBOX_BIN}"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/generated/kwbox"
        COMMAND ${UK_KWBOX_CC} -static -O2 -DKWBOX_NATIVE_ONLY -c "${UK_KWBOX_SRC_DIR}/kwbox.c" -o "${CMAKE_CURRENT_BINARY_DIR}/generated/kwbox/kwbox.o"
        COMMAND ${UK_KWBOX_CC} -static -O2 -DKWBOX_NATIVE_ONLY -c "${UK_KWBOX_SRC_DIR}/kwinit.c" -o "${CMAKE_CURRENT_BINARY_DIR}/generated/kwbox/kwinit.o"
        COMMAND ${UK_KWBOX_CC} -static -O2 -DKWBOX_NATIVE_ONLY -Dmain=kwtty_main -c "${UK_KWBOX_SRC_DIR}/kwtty.c" -o "${CMAKE_CURRENT_BINARY_DIR}/generated/kwbox/kwtty.o"
        COMMAND ${UK_KWBOX_CC} -static -O2 -DKWBOX_NATIVE_ONLY -Dmain=kw9p_main -c "${UK_KWBOX_SRC_DIR}/kw9p.c" -o "${CMAKE_CURRENT_BINARY_DIR}/generated/kwbox/kw9p.o"
        COMMAND ${UK_KWBOX_CC} -static -O2 -DKWBOX_NATIVE_ONLY -Dmain=kwnetns_main -c "${UK_KWBOX_SRC_DIR}/kwnetns.c" -o "${CMAKE_CURRENT_BINARY_DIR}/generated/kwbox/kwnetns.o"
        COMMAND ${UK_KWBOX_CC} -static -O2 -s
            "${CMAKE_CURRENT_BINARY_DIR}/generated/kwbox/kwbox.o"
            "${CMAKE_CURRENT_BINARY_DIR}/generated/kwbox/kwinit.o"
            "${CMAKE_CURRENT_BINARY_DIR}/generated/kwbox/kwtty.o"
            "${CMAKE_CURRENT_BINARY_DIR}/generated/kwbox/kw9p.o"
            "${CMAKE_CURRENT_BINARY_DIR}/generated/kwbox/kwnetns.o"
            -o "${UK_KWBOX_BIN}"
        DEPENDS
            "${UK_KWBOX_SRC_DIR}/kwbox.c"
            "${UK_KWBOX_SRC_DIR}/kwinit.c"
            "${UK_KWBOX_SRC_DIR}/kwtty.c"
            "${UK_KWBOX_SRC_DIR}/kw9p.c"
            "${UK_KWBOX_SRC_DIR}/kwnetns.c"
            "${UK_KWBOX_SRC_DIR}/kwnetns.h"
        COMMENT "Building static Native-Only uk-kwbox ELF"
        VERBATIM
    )
    add_custom_command(
        OUTPUT "${UK_KWBOX_HDR}"
        COMMAND "${CMAKE_COMMAND}"
            "-DINPUT=${UK_KWBOX_BIN}"
            "-DOUTPUT=${UK_KWBOX_HDR}"
            "-DSYMBOL=uk_kwbox_elf"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tools/bin2header.cmake"
        DEPENDS "${UK_KWBOX_BIN}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/bin2header.cmake"
        COMMENT "Embedding uk-kwbox ELF into uk_kwbox_bin.h"
        VERBATIM
    )
    target_sources(libunkernel PRIVATE runtime/native_spawn.c "${UK_PID1_HDR}" "${UK_KWBOX_HDR}")
    target_include_directories(libunkernel PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
endif()
target_include_directories(libunkernel
    PUBLIC  "${CMAKE_CURRENT_SOURCE_DIR}/../include"
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}"
)

if(WIN32)
    target_link_libraries(libunkernel PRIVATE bcrypt Synchronization)
else()
    find_package(Threads REQUIRED)
    target_compile_options(libunkernel PRIVATE $<$<COMPILE_LANGUAGE:C>:-fvisibility=hidden>)
    target_link_libraries(libunkernel PRIVATE Threads::Threads)
endif()

set_target_properties(libunkernel PROPERTIES
    OUTPUT_NAME "libunkernel"
    PREFIX ""
)

add_subdirectory(../hosts/syscall syscall)

# M0 native verification harness
add_executable(uk_m0_test
    tests/uk_m0_test.c
    ${UK_M0_REG_SRC}
)
target_link_libraries(uk_m0_test PRIVATE libunkernel)
target_include_directories(uk_m0_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../include")
if(NOT WIN32)
    target_link_libraries(uk_m0_test PRIVATE Threads::Threads)
endif()

# M1 native kernel + kwemu + console smoke test
add_executable(uk_m1_test tests/uk_m1_test.c)
target_link_libraries(uk_m1_test PRIVATE libunkernel)
add_executable(uk_socket_test tests/uk_socket_test.c)
add_executable(uk_file_test tests/uk_file_test.c)
add_executable(uk_stop_test tests/uk_stop_test.c)
if(WIN32)
    target_link_libraries(uk_socket_test PRIVATE ws2_32 bcrypt)
    target_link_libraries(uk_stop_test PRIVATE ws2_32)
endif()
target_link_libraries(uk_socket_test PRIVATE libunkernel)
target_link_libraries(uk_file_test PRIVATE libunkernel)
target_link_libraries(uk_stop_test PRIVATE libunkernel)
add_executable(uk_irq_test tests/uk_irq_test.c)
target_link_libraries(uk_irq_test PRIVATE libunkernel)
if(NOT WIN32)
    target_link_libraries(uk_irq_test PRIVATE Threads::Threads)
    target_link_libraries(uk_socket_test PRIVATE Threads::Threads)
    target_link_libraries(uk_file_test PRIVATE Threads::Threads)
    target_link_libraries(uk_stop_test PRIVATE Threads::Threads)
endif()
if(APPLE)
    set_target_properties(uk_m0_test uk_m1_test uk_socket_test uk_file_test uk_stop_test uk_irq_test PROPERTIES BUILD_RPATH "@loader_path")
elseif(NOT WIN32)
    set_target_properties(uk_m0_test uk_m1_test uk_socket_test uk_file_test uk_stop_test uk_irq_test PROPERTIES BUILD_RPATH "$ORIGIN")
endif()

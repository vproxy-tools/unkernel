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
option(UK_DPDK "Build the optional Linux DPDK plugin and software PMD tests" OFF)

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
    memory/bpf_pool.c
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
    target_sources(libunkernel PRIVATE runtime/native_spawn.c "${UK_PID1_HDR}")
endif()

# Both launchers use the same tool set. On Linux arm64 one ELF serves
# both the native proxy and the guest AArch64 loader.
find_program(UK_ZIG_EXE NAMES zig HINTS "$ENV{ZIG}" "$ENV{HOME}/.local/zig-0.16.0" /opt/zig)
target_include_directories(libunkernel PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
function(uk_build_kwbox name arch header symbol)
    set(src "${CMAKE_CURRENT_SOURCE_DIR}/../guest/src")
    set(out "${CMAKE_CURRENT_BINARY_DIR}/generated")
    set(dir "${out}/${name}-obj")
    if(UK_ZIG_EXE)
        set(cc "${UK_ZIG_EXE}" cc -target "${arch}-linux-musl")
    else()
        set(cc "${CMAKE_C_COMPILER}")
    endif()
    set(objects)
    foreach(tool kwbox kwinit kwtty kwboot kw9p kwnetns)
        set(defs -DKWBOX_EMBEDDED)
        if(NOT tool MATCHES "^(kwbox|kwinit)$")
            list(APPEND defs "-Dmain=${tool}_main")
        endif()
        add_custom_command(
            OUTPUT "${dir}/${tool}.o"
            COMMAND "${CMAKE_COMMAND}" -E make_directory "${dir}"
            COMMAND ${cc} -static -O2 ${defs} -c "${src}/${tool}.c" -o "${dir}/${tool}.o"
            DEPENDS "${src}/${tool}.c" "${src}/kwuser.h" "${src}/kwboot.h" "${src}/kwnetns.h"
            VERBATIM)
        list(APPEND objects "${dir}/${tool}.o")
    endforeach()
    add_custom_command(
        OUTPUT "${out}/${name}"
        COMMAND ${cc} -static -O2 -s ${objects} -o "${out}/${name}"
        DEPENDS ${objects}
        VERBATIM)
    add_custom_command(
        OUTPUT "${out}/${header}"
        COMMAND "${CMAKE_COMMAND}" "-DINPUT=${out}/${name}" "-DOUTPUT=${out}/${header}"
                "-DSYMBOL=${symbol}" -P "${CMAKE_CURRENT_SOURCE_DIR}/tools/bin2header.cmake"
        DEPENDS "${out}/${name}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/bin2header.cmake"
        VERBATIM)
    target_sources(libunkernel PRIVATE "${out}/${header}")
endfunction()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
    uk_build_kwbox(uk-kwbox aarch64 uk_guest_kwbox.h uk_guest_kwbox)
    target_compile_definitions(libunkernel PRIVATE UK_GUEST_KWBOX UK_SHARED_KWBOX)
else()
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        uk_build_kwbox(uk-kwbox x86_64 uk_kwbox_bin.h uk_kwbox_elf)
    endif()
    if(UK_ZIG_EXE)
        uk_build_kwbox(uk-kwbox-a64 aarch64 uk_guest_kwbox.h uk_guest_kwbox)
        target_compile_definitions(libunkernel PRIVATE UK_GUEST_KWBOX)
    endif()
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

# Every Linux runtime can load the optional sibling plugin. Keep DPDK
# headers, compiler flags and ELF dependencies out of the runtime.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_sources(libunkernel PRIVATE dpdk/vm.c)
    target_link_libraries(libunkernel PRIVATE ${CMAKE_DL_LIBS})
endif()

if(UK_DPDK)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(FATAL_ERROR "UK_DPDK requires a Linux host")
    endif()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(DPDK REQUIRED IMPORTED_TARGET libdpdk=26.11.0)
    # libdpdk.pc does not link PMDs in shared mode. Use the matching prefix.
    find_library(UK_RING_PMD rte_net_ring PATHS ${DPDK_LIBRARY_DIRS} NO_DEFAULT_PATH NO_CACHE REQUIRED)
    include(CheckCSourceCompiles)
    set(CMAKE_REQUIRED_LIBRARIES ${UK_RING_PMD} PkgConfig::DPDK)
    unset(UK_HAVE_RING CACHE)
    check_c_source_compiles("
        #include <rte_eth_ring.h>
        #include <rte_lcore.h>
        int main(void) {
            return rte_thread_register() || rte_eth_from_rings(\"uk\", 0, 0, 0, 0, 0);
        }" UK_HAVE_RING)
    unset(CMAKE_REQUIRED_LIBRARIES)
    if(NOT UK_HAVE_RING)
        message(FATAL_ERROR "DPDK ring PMD or external lcore registration unavailable")
    endif()
    add_library(uk_dpdk STATIC dpdk/eal.c dpdk/port.c dpdk/map.c dpdk/rx.c dpdk/tx.c)
    target_include_directories(uk_dpdk PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/../include")
    set_target_properties(uk_dpdk PROPERTIES POSITION_INDEPENDENT_CODE ON C_VISIBILITY_PRESET hidden)
    target_include_directories(uk_dpdk PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(uk_dpdk PUBLIC ${UK_RING_PMD} PkgConfig::DPDK Threads::Threads)
    add_library(unkernel_dpdk MODULE dpdk/burst.c)
    target_link_libraries(unkernel_dpdk PRIVATE uk_dpdk)
    target_link_options(unkernel_dpdk PRIVATE -Wl,-z,defs)
    set_target_properties(unkernel_dpdk PROPERTIES C_VISIBILITY_PRESET hidden SKIP_BUILD_RPATH TRUE)
    add_dependencies(libunkernel unkernel_dpdk)
    add_executable(uk_dpdk_test tests/dpdk/prototype.c)
    target_link_libraries(uk_dpdk_test PRIVATE uk_dpdk)
    add_executable(uk_dpdk_tx_test tests/dpdk/tx.c)
    target_include_directories(uk_dpdk_tx_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../include")
    target_link_libraries(uk_dpdk_tx_test PRIVATE uk_dpdk)
    add_executable(uk_dpdk_topology tests/dpdk/topology.c)
    target_link_libraries(uk_dpdk_topology PRIVATE libunkernel Threads::Threads)
endif()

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
add_executable(uk_bpf_pool_test tests/uk_bpf_pool_test.c memory/bpf_pool.c)
target_include_directories(uk_bpf_pool_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(uk_bpf_pool_test PRIVATE libunkernel)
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
    target_link_libraries(uk_bpf_pool_test PRIVATE Threads::Threads)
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

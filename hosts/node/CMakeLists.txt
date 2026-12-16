# SPDX-License-Identifier: MIT
# Copyright (C) 2026 unkernel contributors
cmake_minimum_required(VERSION 3.24)
project(unkernel_node LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(NOT WIN32)
    if(NOT CMAKE_BUILD_TYPE)
        set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
    endif()
    set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/${CMAKE_BUILD_TYPE}")
    set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/${CMAKE_BUILD_TYPE}")
endif()

if(MSVC)
    add_compile_options(/W4 /WX /utf-8)
else()
    add_compile_options(-Wall -Wextra -Werror)
endif()

# Locate Node.js version and default header directories when not explicitly supplied
find_program(NODE_EXE node REQUIRED)
execute_process(
    COMMAND "${NODE_EXE}" -p "process.versions.node"
    OUTPUT_VARIABLE NODE_VERSION
    OUTPUT_STRIP_TRAILING_WHITESPACE
)

if(WIN32)
    set(_default_gyp_dir "$ENV{LOCALAPPDATA}/node-gyp/Cache/${NODE_VERSION}")
    set(NODE_INCLUDE_DIR "${_default_gyp_dir}/include/node" CACHE PATH "Node.js N-API/libuv include directory")
    set(NODE_LIB "${_default_gyp_dir}/x64/node.lib" CACHE FILEPATH "Node.js import library (node.lib)")
else()
    execute_process(
        COMMAND "${NODE_EXE}" -p "require('path').resolve(process.execPath, '..', '..', 'include', 'node')"
        OUTPUT_VARIABLE _node_prefix_inc
        OUTPUT_STRIP_TRAILING_WHITESPACE
    )
    set(_default_gyp_inc "$ENV{HOME}/.cache/node-gyp/${NODE_VERSION}/include/node")
    if(EXISTS "${_node_prefix_inc}/node_api.h")
        set(_default_node_inc "${_node_prefix_inc}")
    else()
        set(_default_node_inc "${_default_gyp_inc}")
    endif()
    set(NODE_INCLUDE_DIR "${_default_node_inc}" CACHE PATH "Node.js N-API/libuv include directory")
endif()

if(NOT EXISTS "${NODE_INCLUDE_DIR}/node_api.h")
    message(FATAL_ERROR "node_api.h not found in NODE_INCLUDE_DIR=${NODE_INCLUDE_DIR}. Set -DNODE_INCLUDE_DIR=... or run node-gyp install.")
endif()

if(WIN32)
    set(LIBUNKERNEL_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../native/build/win64/Release" CACHE PATH "Directory containing libunkernel import library and DLL")
    set(LIBUNKERNEL_LIB "${LIBUNKERNEL_DIR}/libunkernel.lib")
    set(LIBUNKERNEL_DLL "${LIBUNKERNEL_DIR}/libunkernel.dll")
    if(NOT EXISTS "${LIBUNKERNEL_LIB}")
        message(FATAL_ERROR "libunkernel.lib not found at ${LIBUNKERNEL_LIB}. Build native/ first.")
    endif()
    if(NOT EXISTS "${NODE_LIB}")
        message(FATAL_ERROR "node.lib not found at ${NODE_LIB}. Set -DNODE_LIB=...")
    endif()
else()
    set(LIBUNKERNEL_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../native/build/unix/${CMAKE_BUILD_TYPE}" CACHE PATH "Directory containing libunkernel shared library")
    if(APPLE)
        set(LIBUNKERNEL_SO "${LIBUNKERNEL_DIR}/libunkernel.dylib")
    else()
        set(LIBUNKERNEL_SO "${LIBUNKERNEL_DIR}/libunkernel.so")
    endif()
    if(NOT EXISTS "${LIBUNKERNEL_SO}")
        message(FATAL_ERROR "libunkernel shared library not found at ${LIBUNKERNEL_SO}. Build native/ first.")
    endif()
endif()

add_library(unkernel_node SHARED
    binding.c
)

target_include_directories(unkernel_node PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../../include"
    "${NODE_INCLUDE_DIR}"
)

target_compile_definitions(unkernel_node PRIVATE
    NAPI_VERSION=8
    BUILDING_NODE_EXTENSION
)

set_target_properties(unkernel_node PROPERTIES
    PREFIX ""
    SUFFIX ".node"
)

if(WIN32)
    target_link_libraries(unkernel_node PRIVATE
        "${LIBUNKERNEL_LIB}"
        "${NODE_LIB}"
    )
    if(EXISTS "${LIBUNKERNEL_DLL}")
        add_custom_command(TARGET unkernel_node POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${LIBUNKERNEL_DLL}"
                "$<TARGET_FILE_DIR:unkernel_node>/libunkernel.dll"
        )
    endif()
else()
    find_package(Threads REQUIRED)
    target_link_libraries(unkernel_node PRIVATE
        "${LIBUNKERNEL_SO}"
        Threads::Threads
    )
    if(APPLE)
        set_target_properties(unkernel_node PROPERTIES
            BUILD_RPATH "@loader_path"
            LINK_FLAGS "-undefined dynamic_lookup"
        )
        set(_so_name "libunkernel.dylib")
    else()
        set_target_properties(unkernel_node PROPERTIES
            BUILD_RPATH "$ORIGIN"
        )
        set(_so_name "libunkernel.so")
    endif()
    add_custom_command(TARGET unkernel_node POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${LIBUNKERNEL_SO}"
            "$<TARGET_FILE_DIR:unkernel_node>/${_so_name}"
    )
endif()

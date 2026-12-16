# SPDX-License-Identifier: MIT
# Copyright (C) 2026 unkernel contributors
cmake_minimum_required(VERSION 3.24)
project(unkernel_node LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(MSVC)
    add_compile_options(/W4 /WX /utf-8)
endif()

# Locate Node.js version to find node-gyp header cache when not explicitly supplied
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
    set(_default_gyp_dir "$ENV{HOME}/.cache/node-gyp/${NODE_VERSION}")
    set(NODE_INCLUDE_DIR "${_default_gyp_dir}/include/node" CACHE PATH "Node.js N-API/libuv include directory")
endif()

if(NOT EXISTS "${NODE_INCLUDE_DIR}/node_api.h")
    message(FATAL_ERROR "node_api.h not found in NODE_INCLUDE_DIR=${NODE_INCLUDE_DIR}. Set -DNODE_INCLUDE_DIR=... or run node-gyp install.")
endif()

set(LIBUNKERNEL_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../native/build/win64/Release" CACHE PATH "Directory containing libunkernel import library and DLL")
if(WIN32)
    set(LIBUNKERNEL_LIB "${LIBUNKERNEL_DIR}/libunkernel.lib")
    set(LIBUNKERNEL_DLL "${LIBUNKERNEL_DIR}/libunkernel.dll")
    if(NOT EXISTS "${LIBUNKERNEL_LIB}")
        message(FATAL_ERROR "libunkernel.lib not found at ${LIBUNKERNEL_LIB}. Build native/ first.")
    endif()
    if(NOT EXISTS "${NODE_LIB}")
        message(FATAL_ERROR "node.lib not found at ${NODE_LIB}. Set -DNODE_LIB=...")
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
endif()

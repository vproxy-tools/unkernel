# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set(host_sources table.c socket/socket.c socket/udp.c socket/tcp.c socket/event.c
    file/file.c file/worker.c)
target_sources(libunkernel PRIVATE ${host_sources})
if(WIN32)
    target_sources(libunkernel PRIVATE socket/win32.c socket/afd.c iocp.c file/win32.c)
    target_link_libraries(libunkernel PRIVATE ws2_32 iphlpapi)
    add_executable(uk_afd_test tests/afd.c ${host_sources})
    target_compile_definitions(uk_afd_test PRIVATE UK_BUILD_DLL)
    target_include_directories(uk_afd_test PRIVATE ../../include)
    target_link_libraries(uk_afd_test PRIVATE ws2_32 iphlpapi)
    set_target_properties(uk_afd_test PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
else()
    target_sources(libunkernel PRIVATE socket/posix.c file/posix.c)
    if(APPLE)
        target_sources(libunkernel PRIVATE socket/kqueue.c)
    else()
        target_sources(libunkernel PRIVATE socket/epoll.c file/ipc.c)
        # Link the provider directly to exercise the private runtime interface.
        add_executable(uk_native_file_test EXCLUDE_FROM_ALL tests/native_exec.c
            ${host_sources} socket/posix.c file/posix.c socket/epoll.c file/ipc.c)
        target_include_directories(uk_native_file_test PRIVATE ../../include)
        target_link_libraries(uk_native_file_test PRIVATE Threads::Threads)
    endif()
endif()

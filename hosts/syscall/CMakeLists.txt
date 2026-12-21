# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set(host_sources table.c socket/socket.c socket/udp.c socket/tcp.c socket/event.c
    file/file.c file/worker.c)
target_sources(libunkernel PRIVATE ${host_sources})
if(WIN32)
    target_sources(libunkernel PRIVATE socket/win32.c socket/afd.c iocp.c file/win32.c)
    target_link_libraries(libunkernel PRIVATE ws2_32 iphlpapi)
else()
    target_sources(libunkernel PRIVATE socket/posix.c file/posix.c)
    if(APPLE)
        target_sources(libunkernel PRIVATE socket/kqueue.c)
    else()
        target_sources(libunkernel PRIVATE socket/epoll.c)
    endif()
endif()

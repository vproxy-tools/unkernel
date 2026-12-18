/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "SDK/UKHost.h"
#include "host.h"

static uint64_t start(const char *resources, const char *disk, uint32_t mib, uint32_t cpus)
{
    return UKStart((char *)resources, (char *)disk, mib, cpus);
}

static int write_pty(uint64_t id, const void *bytes, int n)
{
    return UKWrite(id, (void *)bytes, n);
}

static int check(const char *resources, const char *disk, const char *mode)
{
    return UKCheck((char *)resources, (char *)disk, (char *)mode);
}

const UKHostAPI *uk_ios_api(void)
{
    static const UKHostAPI api = {
        3, start, UKStop, UKOpen, UKRead, write_pty, UKResize, UKClosePTY, check, UKWait,
    };
    return &api;
}

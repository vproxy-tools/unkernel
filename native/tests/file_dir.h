/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

static int dir_mode(void)
{
    return is_mode("readdir") || is_mode("no-readdir");
}

static void directory_fixture(const char *parent, int create)
{
    char empty[4096], link[4096];
    fixture_path(empty, parent, "empty");
    fixture_path(link, parent, "link");
#ifdef _WIN32
    /* A long leaf plus the build directory can exceed MAX_PATH. */
    WCHAR relative[4096], full[4096];
    CHECK(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, parent, -1, relative, 4096));
    DWORD len = GetFullPathNameW(relative, 4096, full, NULL);
    CHECK(len && len < 4096);
    int unc = full[0] == L'\\' && full[1] == L'\\';
    if (create) {
        CHECK(CreateDirectoryA(empty, NULL));
        CHECK(CreateSymbolicLinkA(link, "empty",
                                  SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
    } else {
        CHECK(RemoveDirectoryA(link) && RemoveDirectoryA(empty));
    }
#else
    if (create)
        CHECK(!mkdir(empty, 0700) && !symlink("empty", link));
    else
        CHECK(!unlink(link) && !rmdir(empty));
#endif
    for (unsigned i = 0; i < 102; ++i) {
        char name[145];
        if (i == 100) {
            memset(name, 'q', sizeof(name) - 1);
            name[sizeof(name) - 1] = 0;
        } else if (i == 101) {
            memcpy(name, "项目-🎵", sizeof("项目-🎵"));
        } else {
            CHECK(snprintf(name, sizeof(name), "item-%03u", i) == 8);
        }
#ifdef _WIN32
        WCHAR wide[4096], leaf[145];
        CHECK(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name, -1, leaf, 145));
        CHECK(swprintf_s(wide, 4096, L"\\\\?\\%ls%ls\\%ls", unc ? L"UNC\\" : L"",
                         unc ? full + 2 : full, leaf) > 0);
        if (create) {
            HANDLE fd = CreateFileW(wide, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
            CHECK(fd != INVALID_HANDLE_VALUE && CloseHandle(fd));
        } else {
            CHECK(DeleteFileW(wide));
        }
#else
        char path[4096];
        fixture_path(path, parent, name);
        if (create) {
            int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
            CHECK(fd >= 0 && !close(fd));
        } else {
            CHECK(!unlink(path));
        }
#endif
    }
}

/* At an otherwise empty position, supply many identities without relying
 * on the number of mounted volumes or creating thousands of disk files.
 * Replace the batch before the guest can see its completion.
 */
static void identity_batch(struct uk_file_completion *c)
{
    uint64_t index = (uint64_t)uk_a_load_i64(&fixture.dir_offset);
    if (index < 1000000 || !is_mode("readdir"))
        return;
    CHECK(c->result == 0);
    const size_t stride = sizeof(struct uk_file_dirent) + 8;
    size_t used = 0;
    while (index < 1066000 && used + stride <= fixture.dir_capacity) {
        struct uk_file_dirent entry = {
            .cookie = index + 1, .dev = UINT64_MAX - index % 257,
            .name_len = 7, .type = 8
        };
        /* Exercise both boundaries of the direct range. The remaining
         * records must all have bit 63 set, including on POSIX where
         * the host supplies that bit directly. */
        if (index == 1000000)
            entry.ino_lo = 1;
        else if (index == 1000001)
            entry.ino_lo = INT64_MAX;
#ifdef _WIN32
        else if (index < 1000005) {
            const uint64_t special[] = {0, UINT64_C(1) << 63, UINT64_MAX};
            entry.ino_lo = special[index - 1000002];
        } else {
            entry.ino_lo = 7;
            entry.ino_hi = index;
        }
#else
        else
            entry.ino_lo = (UINT64_C(1) << 63) | index;
#endif
        memcpy(fixture.dir_data + used, &entry, sizeof(entry));
        CHECK(snprintf((char *)fixture.dir_data + used + sizeof(entry), 8,
                       "%u", (unsigned)index) == 7);
        used += stride;
        ++index;
    }
    c->result = (int64_t)used;
}

/* The probe serializes getdents64, even across fork. Check each batch
 * against the starting cookie from its corresponding READDIR request. */
static void directory_batch(const unsigned char *data, size_t len)
{
    uint64_t cookie = (uint64_t)uk_a_load_i64(&fixture.dir_offset);
    CHECK(len <= fixture.dir_capacity);
    if ((is_mode("readdir") && fixture.dir_capacity == 16385 && len > UK_FILE_DIR_MIN) ||
        (len && is_mode("large") && fixture.dir_capacity == 131109) ||
        (len && is_mode("fallback") && fixture.dir_capacity == 32768))
        uk_a_inc_i32(&fixture.dir_wide);
    while (len) {
        struct uk_file_dirent entry;
        CHECK(len >= sizeof(entry));
        memcpy(&entry, data, sizeof(entry));
        CHECK(entry.cookie == ++cookie && entry.name_len && entry.name_len <= 255);
        size_t used = sizeof(entry) + entry.name_len;
        size_t size = (used + 7) & ~(size_t)7;
        CHECK(size <= len && !memchr(data + sizeof(entry), 0, entry.name_len));
        CHECK(!memchr(data + sizeof(entry), '/', entry.name_len));
        for (size_t i = used; i < size; ++i)
            CHECK(!data[i]);
        data += size;
        len -= size;
    }
    if (cookie == 106)
        uk_a_inc_i32(&fixture.dir_last);
}

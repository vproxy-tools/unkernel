/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

static int attrs_mode(void)
{
    return is_mode("attrs") || is_mode("no-chmod") || is_mode("no-chown");
}

static const char *attrs_platform(void)
{
#ifdef _WIN32
    return "windows";
#elif defined(UK_IOS)
    return "ios";
#elif defined(__APPLE__)
    return "macos";
#else
    return "linux";
#endif
}

static int64_t trace_attrs(void *ctx, uk_syscall_req_t *req)
{
    const struct uk_file_target *t = &req->args.file.target[0];
    int token = t->target_kind == UK_HOST_FILE_TARGET_TOKEN;
    int nofollow = !!(req->args.file.flags & UK_FILE_NOFOLLOW);
    CHECK(is_mode("attrs") && !(req->args.file.flags & ~UK_FILE_NOFOLLOW));
    CHECK(!req->input && !req->output && !req->len);
    /* Reject these operations at the policy boundary, before submission.
     * Every other metadata change goes to the operating system. */
    if (req->op == UK_HOST_FILE_OP_CHMOD) {
        uint32_t mode = req->args.file.mode;
        CHECK(!(mode & ~07777U));
        if (mode == 1 || mode == 2) {
            CHECK(token == (mode == 2));
            uk_a_inc_i32(&fixture.attr_denied);
            return token ? -95 : -13;
        }
        if (token)
            uk_a_inc_i32(&fixture.token_chmod);
        if (nofollow)
            uk_a_inc_i32(&fixture.nofollow_chmod);
        return test.host.file->chmod(ctx, req);
    }
    CHECK(req->op == UK_HOST_FILE_OP_CHOWN);
    uint32_t uid = req->args.file.uid, gid = req->args.file.gid;
    if (uid == 60401 && gid == UINT32_MAX && !token && !nofollow) {
        uk_a_inc_i32(&fixture.attr_denied);
        return -1;
    }
    if (uid == UINT32_MAX && gid != UINT32_MAX)
        uk_a_inc_i32(&fixture.only_gid);
    if (uid != UINT32_MAX && gid == UINT32_MAX)
        uk_a_inc_i32(&fixture.only_uid);
    if (token)
        uk_a_inc_i32(&fixture.token_chown);
    if (nofollow)
        uk_a_inc_i32(&fixture.nofollow_chown);
    return test.host.file->chown(ctx, req);
}

static void attrs_calls(void)
{
    int enabled = is_mode("attrs");
    CHECK(!!uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_CHMOD]) == enabled);
    CHECK(!!uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_CHOWN]) == enabled);
    CHECK(uk_a_load_i32(&fixture.attr_denied) == (enabled ? 3 : 0));
    if (enabled) {
        CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_CREATE]) == 2);
        CHECK(uk_a_load_i32(&fixture.token_chmod) >= 4 && uk_a_load_i32(&fixture.nofollow_chmod) >= 2);
        CHECK(uk_a_load_i32(&fixture.token_chown) >= 4 && uk_a_load_i32(&fixture.nofollow_chown) >= 3);
        CHECK(uk_a_load_i32(&fixture.only_uid) >= 3 && uk_a_load_i32(&fixture.only_gid) >= 3);
    }
}

#ifdef _WIN32
/* Read back the three little-endian Linux attributes independently of the
 * Host library's stat converter, including the actual file type bits. */
static void attrs_ea(const char *path, uint32_t mode, uint32_t uid, uint32_t gid)
{
    HANDLE fd = CreateFileA(path, FILE_READ_EA, 0, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(fd != INVALID_HANDLE_VALUE);
    LONG (NTAPI *query)(HANDLE, void *, void *, ULONG, BOOLEAN, void *, ULONG, ULONG *, BOOLEAN);
    FARPROC symbol = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryEaFile");
    CHECK(symbol);
    memcpy(&query, &symbol, sizeof(query));
    ULONG_PTR iosb[2] = {0};
    unsigned char data[4096];
    CHECK(!query(fd, iosb, data, sizeof(data), FALSE, NULL, 0, NULL, TRUE));
    CHECK(CloseHandle(fd) && iosb[1] <= sizeof(data));
    unsigned seen = 0;
    for (size_t p = 0;;) {
        uint32_t next;
        CHECK(p + 8 <= iosb[1]);
        memcpy(&next, data + p, 4);
        unsigned n = data[p + 5];
        CHECK(p + 9 + n <= iosb[1]);
        const char *keys[] = {"$LXMOD", "$LXUID", "$LXGID"};
        const uint32_t want[] = {mode, uid, gid};
        for (unsigned i = 0; i < 3; ++i) {
            if (n == 6 && !memcmp(data + p + 8, keys[i], 7)) {
                CHECK(data[p + 6] == 4 && !data[p + 7] && p + 19 <= iosb[1]);
                CHECK(!memcmp(data + p + 15, &want[i], 4));
                seen |= 1U << i;
            }
        }
        if (!next)
            break;
        CHECK(next >= 8 && next <= iosb[1] - p);
        p += next;
    }
    CHECK(seen == 7);
}
#endif

static void attrs_cleanup(void)
{
    char created[4096];
    fixture_path(created, fixture.dir, "created");
#ifdef _WIN32
    attrs_ea(fixture.moved, 0100640, 1234, 9876);
    attrs_ea(fixture.sub, 0040751, 2234, 3345);
    attrs_ea(created, 0100664, 0, 0);
    CHECK(MoveFileA(fixture.moved, fixture.file) && DeleteFileA(created));
#else
    struct stat st;
    CHECK(!stat(fixture.sub, &st) && (st.st_mode & 07777) == 0751);
    CHECK(!stat(created, &st) && (st.st_mode & 07777) == 0664);
    CHECK(!rename(fixture.moved, fixture.file) && !unlink(created));
#endif
}

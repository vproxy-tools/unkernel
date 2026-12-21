/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

static struct {
    char leaf[64], dir[4096], file[4096], sub[4096], moved[4096];
    char link[4096], payload[4096];
    uk_atomic_i32_t calls[UK_HOST_FILE_OP_RING], returned, token_chdir, token_access;
    uk_atomic_i32_t token_stat, nofollow_stat, wide_read;
    uk_atomic_i32_t injected, parent_steps, deep_opens;
    uk_atomic_i64_t inject_id;
    uk_atomic_i64_t reads[8];
    uk_atomic_i32_t dir_last;
    uk_atomic_i64_t dir_offset, dir_id;
    uk_atomic_i32_t dir_wide;
    unsigned char *dir_data;
    size_t dir_capacity;
    uk_atomic_i32_t shared_append, pos_append, attempts, written_results, data_sync, token_truncate;
    uk_atomic_i32_t attr_denied, token_chmod, token_chown, nofollow_chmod, nofollow_chown;
    uk_atomic_i32_t only_uid, only_gid;
    uk_atomic_i32_t rmdir_calls, absolute_target, noreplace, exchange;
    uint64_t deadline;
#ifdef _WIN32
    WCHAR initial[4096];
    FILETIME written;
#else
    char initial[4096];
    struct stat before;
#endif
} fixture;

static int read_mode(void)
{
    return is_mode("read") || is_mode("stat-only") || is_mode("no-read") || is_mode("no-stat");
}

static void fixture_path(char *out, const char *parent, const char *leaf)
{
    int n = snprintf(out, sizeof(fixture.dir), "%s/%s", parent, leaf);
    CHECK(n > 0 && (size_t)n < sizeof(fixture.dir));
}

#include "file_dir.h"
#include "file_write.h"
#include "file_attrs.h"
#include "file_move.h"

static int path_mode(void)
{
    return is_mode("paths") || is_mode("no-open") || is_mode("no-chdir") ||
           read_mode() || dir_mode() || write_mode() || attrs_mode() || move_mode();
}

static void fixture_read_create(void)
{
    fixture_path(fixture.link, fixture.dir, "link");
#ifdef _WIN32
    CHECK(CreateSymbolicLinkA(fixture.link, "sub",
                              SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE));
#else
    CHECK(!symlink("sub", fixture.link));
#endif
    if (!is_mode("read"))
        return;
    fixture_path(fixture.payload, fixture.dir, "payload");
    static unsigned char data[COPY_SIZE];
    for (size_t i = 0; i < sizeof(data); ++i)
        data[i] = (unsigned char)(i * 37 + (i >> 8) + (i >> 16));
#ifdef _WIN32
    HANDLE fd = CreateFileA(fixture.payload, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    DWORD n;
    CHECK(fd != INVALID_HANDLE_VALUE && WriteFile(fd, data, sizeof(data), &n, NULL));
    CHECK(n == sizeof(data) && CloseHandle(fd));
#else
    int fd = open(fixture.payload, O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(fd >= 0 && write(fd, data, sizeof(data)) == sizeof(data) && !close(fd));
#endif
}

static void fixture_create(void)
{
    memset(&fixture, 0, sizeof(fixture));
#ifdef _WIN32
    DWORD len = GetCurrentDirectoryW(4096, fixture.initial);
    CHECK(len && len < 4096);
    unsigned pid = GetCurrentProcessId();
#else
    CHECK(getcwd(fixture.initial, sizeof(fixture.initial)));
    unsigned pid = (unsigned)getpid();
#endif
    snprintf(fixture.leaf, sizeof(fixture.leaf), "kwfile-%u-%llu", pid, (unsigned long long)now_ms());
#ifdef UK_IOS
    const char *home = getenv("HOME");
    char docs[4096];
    CHECK(home && home[0] == '/');
    fixture_path(docs, home, "Documents");
    fixture_path(fixture.dir, docs, fixture.leaf);
#else
    /* The names are ASCII even under a non-ASCII working directory. */
    memcpy(fixture.dir, fixture.leaf, sizeof(fixture.leaf));
#endif
    fixture_path(fixture.file, fixture.dir, "same");
    fixture_path(fixture.sub, fixture.dir, "sub");
    fixture_path(fixture.moved, fixture.dir, "moved");
#ifdef _WIN32
    CHECK(CreateDirectoryA(fixture.dir, NULL) && CreateDirectoryA(fixture.sub, NULL));
    HANDLE fd = CreateFileA(fixture.file, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    DWORD n;
    CHECK(fd != INVALID_HANDLE_VALUE && WriteFile(fd, "host", 4, &n, NULL) && n == 4);
    CHECK(CloseHandle(fd));
    WIN32_FILE_ATTRIBUTE_DATA info;
    CHECK(GetFileAttributesExA(fixture.file, GetFileExInfoStandard, &info));
    fixture.written = info.ftLastWriteTime;
#else
    CHECK(!mkdir(fixture.dir, 0700) && !mkdir(fixture.sub, 0700));
    char drive[4096];
    fixture_path(drive, fixture.dir, "C:");
    CHECK(!mkdir(drive, 0700));
    int fd = open(fixture.file, O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(fd >= 0 && write(fd, "host", 4) == 4 && !close(fd));
    CHECK(!stat(fixture.file, &fixture.before));
#endif
    if (read_mode() || is_mode("attrs") || is_mode("loader"))
        fixture_read_create();
    if (is_mode("readdir"))
        directory_fixture(fixture.sub, 1);
    if (is_mode("copy"))
        copy_sources();
}

static void fixture_check(int held)
{
    char data[8];
#ifdef _WIN32
    WCHAR current[4096];
    DWORD len = GetCurrentDirectoryW(4096, current);
    CHECK(len && len < 4096 && !wcscmp(current, fixture.initial));
    HANDLE fd = CreateFileA(fixture.file, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (held) {
        CHECK(fd == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION);
        return;
    }
    DWORD n;
    FILETIME written;
    CHECK(fd != INVALID_HANDLE_VALUE && ReadFile(fd, data, sizeof(data), &n, NULL) && n == 4);
    CHECK(GetFileTime(fd, NULL, NULL, &written) && !CompareFileTime(&written, &fixture.written));
    CHECK(CloseHandle(fd));
#else
    (void)held;
    char current[4096];
    CHECK(getcwd(current, sizeof(current)) && !strcmp(current, fixture.initial));
    int fd = open(fixture.file, O_RDONLY);
    struct stat st;
    CHECK(fd >= 0 && !fstat(fd, &st) && read(fd, data, sizeof(data)) == 4 && !close(fd));
    CHECK(st.st_ino == fixture.before.st_ino && st.st_uid == fixture.before.st_uid &&
          st.st_gid == fixture.before.st_gid);
    CHECK(st.st_mode == (is_mode("attrs") ? (S_IFREG | 0640) : fixture.before.st_mode));
    CHECK(st.st_mtime == fixture.before.st_mtime && st.st_nlink == 1);
#endif
    CHECK(!memcmp(data, "host", 4));
}

static void fixture_remove(void)
{
    if (is_mode("no-unlink")) {
        read_output("victim", 3);
        CHECK(!memcmp(copied, "new", 3));
    }
    if (is_mode("attrs"))
        attrs_cleanup();
    fixture_check(0);
    const char *sub = is_mode("paths") || is_mode("readdir") || is_mode("copy") ? fixture.moved : fixture.sub;
    if (write_mode())
        check_outputs();
    if (is_mode("readdir"))
        directory_fixture(sub, 0);
    /* Remove only known entries created in our exclusive directory.
     * Any unexpected directory entry makes the final rmdir fail. */
#ifdef _WIN32
    if (read_mode() || is_mode("attrs") || is_mode("loader"))
        CHECK(RemoveDirectoryA(fixture.link));
    if (is_mode("read"))
        CHECK(DeleteFileA(fixture.payload));
    CHECK(DeleteFileA(fixture.file) && RemoveDirectoryA(sub) && RemoveDirectoryA(fixture.dir));
#else
    if (read_mode() || is_mode("attrs") || is_mode("loader"))
        CHECK(!unlink(fixture.link));
    if (is_mode("read"))
        CHECK(!unlink(fixture.payload));
    char drive[4096];
    fixture_path(drive, fixture.dir, "C:");
    CHECK(!rmdir(drive));
    CHECK(!unlink(fixture.file) && !rmdir(sub) && !rmdir(fixture.dir));
#endif
}

/* READ and WRITE both complete with a byte count and no inline data.
 * Remember READ IDs before submission, including early completions. */
static int take_read(uint64_t id)
{
    for (unsigned i = 0; i < 8; ++i)
        if (uk_a_cas_i64(&fixture.reads[i], (int64_t)id, 0) == (int64_t)id)
            return 1;
    return 0;
}

static int64_t trace_path(void *ctx, uk_syscall_req_t *req)
{
    const struct uk_file_target *target = &req->args.file.target[0];
    const uk_file_syscalls_t *file = test.host.file;
    CHECK(ctx == test.ctx && req->group == UK_SYSCALL_FILE && req->request_id && !req->token);
    int token = target->target_kind == UK_HOST_FILE_TARGET_TOKEN;
    if (token)
        CHECK(target->token && !target->path_len);
    else
        CHECK(target->target_kind == UK_HOST_FILE_TARGET_PATH && !target->token);
    uk_syscall_fn fn;
    switch (req->op) {
    case UK_HOST_FILE_OP_OPEN:
        CHECK(!token && !is_mode("no-open"));
        if (is_mode("paths") && target->path_len == 7 && !memcmp(target->path, "sub/./.", 7))
            uk_a_inc_i32(&fixture.deep_opens);
        CHECK(!(req->args.file.flags & UK_FILE_CREATE));
        fn = file->open;
        break;
    case UK_HOST_FILE_OP_CREATE:
        CHECK(!token && (req->args.file.flags & UK_FILE_CREATE));
        CHECK(io_size_mode() || is_mode("copy") || is_mode("append") || is_mode("write-errors") || is_mode("attrs") ||
              is_mode("move") || is_mode("no-unlink"));
        if (is_mode("attrs"))
            CHECK(req->args.file.mode == (req->args.file.flags & UK_FILE_EXCL ? 0650U : 0400U));
        fn = file->create;
        break;
    case UK_HOST_FILE_OP_CHMOD:
        if (is_mode("move")) {
            CHECK(token && req->args.file.mode == 0611);
            fn = file->chmod;
            break;
        }
        fn = trace_attrs;
        break;
    case UK_HOST_FILE_OP_CHOWN:
        fn = trace_attrs;
        break;
    case UK_HOST_FILE_OP_SYMLINK:
    case UK_HOST_FILE_OP_MKDIR:
    case UK_HOST_FILE_OP_UNLINK:
    case UK_HOST_FILE_OP_RENAME:
        fn = trace_move;
        break;
    case UK_HOST_FILE_OP_WRITE:
        CHECK(token && (io_size_mode() || is_mode("copy") || is_mode("append") || is_mode("write-errors") ||
                        is_mode("move") || is_mode("no-unlink")));
        fn = trace_write;
        break;
    case UK_HOST_FILE_OP_TRUNCATE:
        CHECK(is_mode("copy"));
        if (token)
            uk_a_inc_i32(&fixture.token_truncate);
        fn = file->truncate;
        break;
    case UK_HOST_FILE_OP_FSYNC:
        CHECK(is_mode("copy") && token);
        if (req->args.file.flags & UK_FILE_DSYNC)
            uk_a_inc_i32(&fixture.data_sync);
        fn = file->fsync;
        break;
    case UK_HOST_FILE_OP_CHDIR:
        CHECK(!is_mode("no-chdir"));
        if (is_mode("paths") && !token && target->path_len == 2 && !memcmp(target->path, "..", 2) &&
            uk_a_inc_i32(&fixture.parent_steps) == 1)
            return -116; /* Retry from the caller's dirfd, not the intermediate token. */
        if (token)
            uk_a_inc_i32(&fixture.token_chdir);
        fn = file->chdir;
        break;
    case UK_HOST_FILE_OP_CLOSE:
        CHECK(token);
        fn = file->close;
        break;
    case UK_HOST_FILE_OP_ACCESS:
        if (token)
            uk_a_inc_i32(&fixture.token_access);
        fn = file->access;
        break;
    case UK_HOST_FILE_OP_STAT:
        CHECK(req->len == sizeof(struct uk_file_stat));
        if (token)
            uk_a_inc_i32(&fixture.token_stat);
        if (req->args.file.flags & UK_FILE_NOFOLLOW) {
            uk_a_inc_i32(&fixture.nofollow_stat);
            if (is_mode("stat-only") && target->path_len == 4 &&
                !memcmp(target->path, "same", 4))
                CHECK(!uk_a_cas_i64(&fixture.inject_id, 0, (int64_t)req->request_id));
        }
        fn = file->stat;
        break;
    case UK_HOST_FILE_OP_READLINK:
        CHECK(!token && req->len && req->len <= UK_FILE_MAX_PATH);
        fn = file->readlink;
        break;
    case UK_HOST_FILE_OP_READ:
        CHECK(token && req->len && req->len <= UK_FILE_MAX_IO);
        check_io_size(req);
        CHECK(req->output && !req->input && req->file_buffer.handle && req->file_buffer.release);
        CHECK((uintptr_t)req->output - (uintptr_t)test.base <= test.size - req->len);
        for (unsigned i = 0; ; ++i) {
            CHECK(i < 8);
            if (!uk_a_cas_i64(&fixture.reads[i], 0, (int64_t)req->request_id))
                break;
        }
        if (req->args.file.offset > UINT32_MAX)
            uk_a_inc_i32(&fixture.wide_read);
        fn = file->read;
        break;
    case UK_HOST_FILE_OP_READDIR: {
        CHECK(token && req->len >= UK_FILE_DIR_MIN && req->len <= UK_FILE_MAX_IO);
        CHECK(req->output && !req->input && req->file_buffer.handle && req->file_buffer.release);
        CHECK((uintptr_t)req->output - (uintptr_t)test.base <= test.size - req->len);
        CHECK(is_mode("readdir") || io_size_mode());
        if (io_size_mode())
            CHECK(req->len <= (is_mode("large") ? COPY_SIZE : 32768));
        fixture.dir_data = req->output;
        fixture.dir_capacity = (size_t)req->len;
        CHECK(!uk_a_cas_i64(&fixture.dir_id, 0, (int64_t)req->request_id));
        int64_t old = uk_a_load_i64(&fixture.dir_offset);
        CHECK(uk_a_cas_i64(&fixture.dir_offset, old, (int64_t)req->args.file.offset) == old);
        fn = file->readdir;
        break;
    }
    default:
        CHECK(0);
        return -95;
    }
    CHECK(fn);
    int64_t rc = fn(ctx, req);
    if (rc && req->op == UK_HOST_FILE_OP_READDIR)
        CHECK(uk_a_cas_i64(&fixture.dir_id, (int64_t)req->request_id, 0) == (int64_t)req->request_id);
    if (rc && req->op == UK_HOST_FILE_OP_READ)
        CHECK(take_read(req->request_id));
    if (!rc) {
        uk_a_inc_i32(&fixture.calls[req->op]);
        uk_a_inc_i32(&test.submitted);
    }
    return rc;
}

static void release_gate(void);

/* Keep the real lookup, queue, and delivery, replacing just one wire field
 * for each matching request before publishing the guest ring entry. */
static void stat_reply(uint64_t id, void *data, struct uk_file_stat st)
{
    if (uk_a_cas_i64(&fixture.inject_id, (int64_t)id, 0) != (int64_t)id)
        return;
    switch (uk_a_inc_i32(&fixture.injected)) {
    case 1: st.size = UINT64_MAX; break;
    case 2: st.mtime_nsec = 1000000000; break;
    case 3:
    case 4:
        /* Toggle the top bit of the native file identity. */
#ifdef _WIN32
        st.ino_hi ^= UINT64_C(1) << 63;
#else
        st.ino_lo ^= UINT64_C(1) << 63;
#endif
        break;
    default: CHECK(0);
    }
    memcpy(data, &st, sizeof(st));
}

static int path_barrier(void)
{
    int all = is_mode("paths");
    int closes = uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_CLOSE]);
    if (all && !test.ack && strstr(test.log, "kwfile alias")) {
        CHECK(!closes && metric(UK_FILE_OBJECTS) == 3);
        fixture_check(1);
        CHECK(!test.gate(test.ctx, UK_FILE_BEFORE_IO));
        uk_a_xchg_i32(&test.held, 1);
    } else if (all && test.ack == 1 && strstr(test.log, "kwfile closing")) {
        if (!metric(UK_FILE_GATED) || !closes)
            return 1;
        CHECK(closes == 1 && metric(UK_FILE_CLOSING) == 1 && !metric(UK_FILE_DONE));
        fixture_check(1);
    } else if (all && test.ack == 2 && strstr(test.log, "kwfile release-close")) {
        CHECK(metric(UK_FILE_GATED) == 1 && metric(UK_FILE_CLOSING) == 1);
        release_gate();
    } else if (all && test.ack == 3 && strstr(test.log, "kwfile final")) {
        CHECK(closes == 1 && metric(UK_FILE_OBJECTS) == 2 && !metric(UK_FILE_CLOSING));
        fixture_check(0);
    } else if (((all && test.ack == 4) || ((is_mode("readdir") || is_mode("copy")) && !test.ack)) &&
               strstr(test.log, "kwfile rename")) {
        fixture_check(0);
#ifdef _WIN32
        CHECK(MoveFileA(fixture.sub, fixture.moved));
#else
        CHECK(!rename(fixture.sub, fixture.moved));
#endif
    } else if (is_mode("attrs") && !test.ack && strstr(test.log, "kwfile rename-file")) {
#ifdef _WIN32
        CHECK(MoveFileA(fixture.file, fixture.moved));
#else
        CHECK(!rename(fixture.file, fixture.moved));
#endif
    } else if (is_mode("copy") && test.ack == 1 && strstr(test.log, "kwfile delete")) {
        shared_delete();
    } else if (test.ack == (all ? 5 : is_mode("copy") ? 2 : is_mode("readdir") || is_mode("attrs")) &&
               strstr(test.log, "kwfile settled")) {
        /* Only the superblock token should remain after leaving the mount. */
        if (!fixture.deadline)
            fixture.deadline = now_ms() + 5000;
        if (metric(UK_FILE_OUTSTANDING) || metric(UK_FILE_CLOSING) ||
            metric(UK_FILE_OBJECTS) != 1 || uk_a_load_i32(&fixture.returned) != closes ||
            completed() != uk_a_load_i32(&test.submitted)) {
            if (now_ms() >= fixture.deadline) {
                fprintf(stderr, "file tokens=%d closes=%d live=%d closing=%d jobs=%d completed=%d\n",
                        uk_a_load_i32(&fixture.returned), closes, metric(UK_FILE_OBJECTS),
                        metric(UK_FILE_CLOSING), uk_a_load_i32(&test.submitted), completed());
                CHECK(0);
            }
            return 1;
        }
        if (all) {
            CHECK(uk_a_load_i32(&fixture.parent_steps) == 2);
            CHECK(uk_a_load_i32(&fixture.deep_opens) == 1);
        }
        if (io_size_mode() || is_mode("readdir"))
            CHECK(uk_a_load_i32(&fixture.dir_wide));
        if (write_mode() || is_mode("no-open"))
            check_write_calls();
        if (move_mode()) {
            move_calls();
        } else if (attrs_mode()) {
            attrs_calls();
        } else if (dir_mode()) {
            CHECK(!!uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_READDIR]) == is_mode("readdir"));
            CHECK(!!uk_a_load_i32(&fixture.dir_last) == is_mode("readdir"));
        } else if (read_mode()) {
            int data = is_mode("read") || is_mode("no-stat");
            CHECK(!!uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_STAT]) == !is_mode("no-stat"));
            CHECK(!!uk_a_load_i32(&fixture.nofollow_stat) == !is_mode("no-stat"));
            CHECK(!!uk_a_load_i32(&fixture.token_stat) == (is_mode("read") || is_mode("no-read")));
            CHECK(!!uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_READ]) == data);
            CHECK(!!uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_READLINK]) == data);
            CHECK(uk_a_load_i32(&fixture.wide_read) == (is_mode("read") ? 2 : 0));
            CHECK(uk_a_load_i32(&fixture.injected) == (is_mode("stat-only") ? 4 : 0));
        } else if (!write_mode()) {
            CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_ACCESS]) >= 2);
        }
        CHECK(!!uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_OPEN]) == (!is_mode("no-open") && !is_mode("stat-only")));
        int chdir = all || is_mode("no-open") || is_mode("readdir") || is_mode("move");
#ifdef _WIN32
        chdir |= is_mode("no-rename");
#endif
        CHECK(!!uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_CHDIR]) == chdir);
        CHECK(!all || (uk_a_load_i32(&fixture.token_chdir) && uk_a_load_i32(&fixture.token_access)));
        test.progress = 1;
    } else {
        return 0;
    }
    ++test.ack;
    test.reply = "ok\n";
    return 0;
}

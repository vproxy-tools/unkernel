/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

static int io_size_mode(void)
{
    return is_mode("large") || is_mode("fallback");
}

static int write_mode(void)
{
    return io_size_mode() || is_mode("copy") || is_mode("append") || is_mode("write-errors") ||
           is_mode("no-write") || is_mode("no-create") || is_mode("no-truncate");
}

enum { COPY_SIZE = 2 * 65536 + 37, APPEND_SIZE = 65537 };
static unsigned char copied[2 * COPY_SIZE + 1];

static void check_io_size(const uk_syscall_req_t *req)
{
    if (is_mode("large")) {
        CHECK(req->len == COPY_SIZE);
    } else if (is_mode("fallback")) {
        int index = uk_a_load_i32(&fixture.calls[req->op]);
        CHECK(index < 5 && req->args.file.offset == (uint64_t)index * 32768);
        CHECK(req->len == (index == 4 ? 37U : 32768U));
    }
}

static void copy_sources(void)
{
    static const unsigned sizes[] = {0, 257, COPY_SIZE};
    char path[4096];
    for (size_t j = 0; j < COPY_SIZE; ++j)
        copied[j] = (unsigned char)(j * 37 + (j >> 8) + (j >> 16));
    for (int i = 0; i < 3; ++i) {
        char name[] = "from0";
        name[4] += (char)i;
        fixture_path(path, fixture.dir, name);
#ifdef _WIN32
        HANDLE fd = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
        DWORD n;
        CHECK(fd != INVALID_HANDLE_VALUE && WriteFile(fd, copied, sizes[i], &n, NULL));
        CHECK(n == sizes[i] && CloseHandle(fd));
#else
        int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
        CHECK(fd >= 0 && write(fd, copied, sizes[i]) == sizes[i] && !close(fd));
#endif
    }
}

static void shared_delete(void)
{
    char path[4096];
    fixture_path(path, fixture.moved, "复制-🎵");
#ifdef _WIN32
    WCHAR wide[4096];
    CHECK(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide, 4096));
    CHECK(DeleteFileW(wide));
#else
    CHECK(!unlink(path));
#endif
}

/* Check the on-disk result after the VM and its workers have exited.
 * The extra byte catches writes beyond the expected end. */
static void read_output(const char *name, size_t size)
{
    char path[4096];
    fixture_path(path, fixture.dir, name);
    CHECK(size < sizeof(copied));
#ifdef _WIN32
    HANDLE fd = CreateFileA(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD n;
    CHECK(fd != INVALID_HANDLE_VALUE && ReadFile(fd, copied, sizeof(copied), &n, NULL));
    CHECK(n == size && CloseHandle(fd) && DeleteFileA(path));
#else
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0 && read(fd, copied, sizeof(copied)) == (ssize_t)size && !close(fd));
    CHECK(!unlink(path));
#endif
}

static void check_outputs(void)
{
    if (is_mode("copy")) {
        static const unsigned sizes[] = {0, 257, COPY_SIZE};
        for (int i = 0; i < 3; ++i) {
            char from[] = "from0", to[] = "to0";
            from[4] += (char)i;
            to[2] += (char)i;
            for (int dest = 0; dest <= 1; ++dest) {
                read_output(dest ? to : from, sizes[i]);
                for (size_t j = 0; j < sizes[i]; ++j) {
                    unsigned char byte = (unsigned char)(j * 37 + (j >> 8) + (j >> 16));
                    CHECK(copied[j] == (dest ? byte ^ 0x93 : byte));
                }
            }
        }
        read_output("scratch", 0);
    } else if (io_size_mode()) {
        size_t size = is_mode("large") ? 2 * COPY_SIZE : COPY_SIZE;
        read_output("out", size);
        for (size_t j = 0; j < size; ++j) {
            size_t i = j % COPY_SIZE;
            CHECK(copied[j] == (unsigned char)(i * 37 + (i >> 8) + (i >> 16)));
        }
    } else if (is_mode("append")) {
        read_output("out", APPEND_SIZE + 29);
        CHECK(!memcmp(copied, "ZBCDEFGHIJKLM", 13));
        for (size_t j = 13; j < APPEND_SIZE + 13; ++j)
            CHECK(copied[j] == 0x5a);
        int a = 0, b = 0;
        for (size_t j = APPEND_SIZE + 13; j < APPEND_SIZE + 29; ++j) {
            a += copied[j] == 'a';
            b += copied[j] == 'b';
        }
        CHECK(a == 8 && b == 8);
    } else if (is_mode("write-errors")) {
        read_output("out", 6);
        CHECK(!memcmp(copied, "Abc!?#", 6));
    }
}

static int64_t trace_write(void *ctx, uk_syscall_req_t *req)
{
    CHECK(req->input && !req->output && req->len && req->len <= UK_FILE_MAX_IO);
    check_io_size(req);
    CHECK(req->file_buffer.handle && req->file_buffer.release);
    CHECK((uintptr_t)req->input - (uintptr_t)test.base <= test.size - req->len);
    uint32_t flags = req->args.file.flags;
    if (flags & UK_FILE_UPDATE_POS) {
        CHECK(flags & UK_FILE_APPEND);
        int i = uk_a_inc_i32(&fixture.shared_append);
        if (is_mode("write-errors") && i <= 2)
            CHECK(!uk_a_cas_i64(&fixture.inject_id, 0, (int64_t)req->request_id));
    } else if (flags & UK_FILE_APPEND) {
        uk_a_inc_i32(&fixture.pos_append);
    }
    if (is_mode("write-errors")) {
        int i = uk_a_inc_i32(&fixture.attempts);
        if (i == 1) {
            /* Commit only the bytes reported to the guest. */
            CHECK(req->len == 6 && !memcmp(req->input, "abcdef", 6));
            uk_syscall_req_t short_req = *req;
            short_req.len = 3;
            return test.host.file->write(ctx, &short_req);
        }
        if (i == 2) {
            CHECK(req->len == 1 && req->args.file.offset == 3);
            return -28; /* Linux ENOSPC before accepting the request */
        }
    }
    return test.host.file->write(ctx, req);
}

static void write_reply(struct uk_file_completion *c)
{
    CHECK(!c->token && c->result > 0 && c->result <= UK_FILE_MAX_IO);
    uk_a_inc_i32(&fixture.written_results);
    int64_t id = (int64_t)c->request_id;
    if (is_mode("write-errors") && uk_a_cas_i64(&fixture.inject_id, id, 0) == id) {
        int n = uk_a_inc_i32(&fixture.injected);
        CHECK(!c->flags && c->result == 1 && c->end_offset == (uint64_t)(3 + n));
        c->flags = UK_FILE_END_UNKNOWN;
        c->end_offset = 0;
    }
}

static void check_write_calls(void)
{
    int creates = uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_CREATE]);
    int opens = uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_OPEN]);
    int writes = uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_WRITE]);
    int shared = uk_a_load_i32(&fixture.shared_append);
    int positional = uk_a_load_i32(&fixture.pos_append);
    CHECK(writes == uk_a_load_i32(&fixture.written_results));
    CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_TRUNCATE]) == (is_mode("copy") ? 2 : 0));
    CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_FSYNC]) == (is_mode("copy") ? 6 : 0));
    if (is_mode("copy")) {
        CHECK(opens == 8 && creates == 6 && writes >= 5 && !shared && !positional);
        CHECK(uk_a_load_i32(&fixture.data_sync) == 3 && uk_a_load_i32(&fixture.token_truncate) == 1);
    } else if (io_size_mode()) {
        int fallback = is_mode("fallback");
        CHECK(opens == 1 && creates == 1 && !shared && positional == !fallback);
        CHECK(writes == (fallback ? 5 : 2));
        CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_READ]) == (fallback ? 5 : 1));
    } else if (is_mode("append")) {
        CHECK(opens == 2 && creates == 1 && writes == 28 && shared == 21 && positional == 3);
    } else if (is_mode("write-errors")) {
        CHECK(opens == 1 && creates == 1 && writes == 5 && shared == 3 && !positional);
        CHECK(uk_a_load_i32(&fixture.injected) == 2 && uk_a_load_i32(&fixture.attempts) == 6);
    } else {
        CHECK(opens == (is_mode("no-open") ? 0 : 2) && !creates && !writes);
    }
}

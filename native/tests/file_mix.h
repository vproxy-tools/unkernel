/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

static int mixed(void) { return !strncmp(test.mode, "mix-", 4); }
static int forced_stop(void) { return is_mode("stop") || is_mode("mix-stop") || is_mode("mix-iostop"); }
static int with_fixture(void) { return path_mode() || mixed() || is_mode("inherit") || is_mode("loader"); }

static int64_t trace_mixed(void *ctx, uk_syscall_req_t *req)
{
    CHECK(ctx == test.ctx && req->group == UK_SYSCALL_FILE);
    uk_syscall_fn fn;
    switch (req->op) {
    case UK_HOST_FILE_OP_OPEN: fn = test.host.file->open; break;
    case UK_HOST_FILE_OP_CREATE: fn = test.host.file->create; break;
    case UK_HOST_FILE_OP_READ: fn = test.host.file->read; break;
    case UK_HOST_FILE_OP_WRITE: fn = test.host.file->write; break;
    case UK_HOST_FILE_OP_CLOSE: fn = test.host.file->close; break;
    case UK_HOST_FILE_OP_STAT: fn = test.host.file->stat; break;
    case UK_HOST_FILE_OP_GETCWD: fn = test.host.file->getcwd; break;
    case UK_HOST_FILE_OP_ACCESS: fn = test.host.file->access; break;
    case UK_HOST_FILE_OP_READLINK: fn = test.host.file->readlink; break;
    case UK_HOST_FILE_OP_UNLINK: fn = test.host.file->unlink; break;
    case UK_HOST_FILE_OP_READDIR: fn = test.host.file->readdir; break;
    default: CHECK(0); return -95;
    }
    /* Another CPU can observe the gated worker before fn returns. Count
     * the call before publishing the request. All submissions must succeed. */
    uk_a_inc_i32(&fixture.calls[req->op]);
    uk_a_inc_i32(&test.submitted);
    int64_t rc = fn(ctx, req);
    CHECK(!rc);
    return rc;
}

static void mixed_output(void)
{
    int receiving = is_mode("mix-recv");
    size_t size = receiving ? 4 : is_mode("mix-iostop") ? 3 : 7;
    read_output("out", size); /* exclusive reopen on Windows */
    CHECK(!memcmp(copied, receiving ? "host" : "abchost", size));
}

static void mixed_held(void)
{
    CHECK(uk_a_load_i32(&test.held) && metric(UK_FILE_GATED) == 1);
    CHECK(metric(UK_FILE_OUTSTANDING) == 1 && !metric(UK_FILE_DONE));
    CHECK(metric(UK_FILE_CLOSING) == is_mode("mix-close"));
    CHECK(metric(UK_FILE_INFLIGHT) == is_mode("mix-iostop"));
    CHECK(uk_a_load_i32(&test.submitted) == completed() + 1);
#ifdef _WIN32
    char path[4096];
    fixture_path(path, fixture.dir, "out");
    HANDLE fd = CreateFileA(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(fd == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION);
    if (is_mode("mix-iostop")) {
        CHECK(metric(UK_FILE_EARLY_PACKETS) == 1 && metric(UK_FILE_PACKETS) == 1);
    } else {
        /* Only the two independent reads can have generated packets. */
        CHECK(metric(UK_FILE_PACKETS) == (test.ack ? 2 : 0));
    }
#endif
}

static int mixed_barrier(void)
{
    int recv = is_mode("mix-recv");
    if (mixed() && !test.ack) {
        if (!strstr(test.log, "kwfile mixed-held"))
            return 0;
        if (recv) {
            if (!uk_a_load_i32(&test.would_block))
                return 1;
            CHECK(!uk_a_load_i32(&test.submitted));
        } else {
            if (!metric(UK_FILE_GATED) || (is_mode("mix-iostop") && !metric(UK_FILE_EARLY_PACKETS)))
                return 1;
            mixed_held();
        }
        CHECK(!uk_a_load_i32(&test.sent) && !uk_a_load_i32(&test.received));
    } else if (mixed() && test.ack == 1) {
        if (!strstr(test.log, "kwfile mixed-progress"))
            return 0;
        int io = is_mode("mix-iostop");
        CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_READ]) == (io ? 0 : 2));
        CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_WRITE]) == (recv || io ? 1 : 2));
        CHECK(uk_a_load_i32(&test.sent) == !recv && uk_a_load_i32(&test.received) == !recv);
        if (!recv) {
            mixed_held();
            if (forced_stop()) {
                test.progress = 1;
                return 0;
            }
            release_gate();
        }
    } else if (strstr(test.log, "kwfile settled")) {
        if (metric(UK_FILE_OUTSTANDING) || metric(UK_FILE_OBJECTS) != 1 ||
            uk_a_load_i32(&test.submitted) != completed())
            return 1;
        CHECK(test.ack == (mixed() ? 2 : 0));
        if (!is_mode("loader"))
            CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_CLOSE]) ==
                  uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_OPEN]) +
                  uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_CREATE]));
        if (mixed())
            mixed_output();
        else if (is_mode("loader")) {
            /* Failed link and library searches never publish a token.
             * One directory, three copies, two executables and libc. */
            CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_CLOSE]) == 7);
            CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_READLINK]) >= 2);
            CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_ACCESS]) >= 2);
            CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_READ]) > 0);
        } else {
            CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_OPEN]) == 4);
            CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_GETCWD]) == 0);
            CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_READ]) == 6);
        }
        test.progress = 1;
    } else {
        return 0;
    }
    ++test.ack;
    test.reply = "ok\n";
    return 0;
}

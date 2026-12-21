/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

static int move_mode(void)
{
    return is_mode("move") || is_mode("no-mkdir") || is_mode("no-unlink") || is_mode("no-rename");
}

static int64_t trace_move(void *ctx, uk_syscall_req_t *req)
{
    const struct uk_file_target *src = &req->args.file.target[0];
    const struct uk_file_target *dst = &req->args.file.target[1];
    uint32_t flags = req->args.file.flags;
    CHECK(src->target_kind == UK_HOST_FILE_TARGET_PATH && src->path && src->path_len && !src->token);
    CHECK(!req->input && !req->output && !req->len);
    if (req->op == UK_HOST_FILE_OP_SYMLINK) {
        CHECK(is_mode("move") && dst->target_kind == UK_HOST_FILE_TARGET_LINK_TEXT);
        CHECK(!dst->token && !dst->dir_token && dst->path && dst->path_len);
#ifdef _WIN32
        CHECK(flags == (UK_FILE_TYPED_LINK | (dst->path_len == 3 ? UK_FILE_DIRECTORY : 0)));
#else
        CHECK(!flags);
#endif
        return test.host.file->symlink(ctx, req);
    }
    if (req->op == UK_HOST_FILE_OP_MKDIR) {
        CHECK(is_mode("move") && !flags && !req->args.file.uid && !req->args.file.gid);
        CHECK(req->args.file.mode == (src->path_len == 5 && !memcmp(src->path, "empty", 5) ? 0700U : 0750U));
        return test.host.file->mkdir(ctx, req);
    }
    if (req->op == UK_HOST_FILE_OP_UNLINK) {
        CHECK(is_mode("move") && (!flags || flags == UK_FILE_DIRECTORY));
        if (flags)
            uk_a_inc_i32(&fixture.rmdir_calls);
        return test.host.file->unlink(ctx, req);
    }
    CHECK(req->op == UK_HOST_FILE_OP_RENAME && (is_mode("move") || is_mode("no-unlink")));
    CHECK(dst->target_kind == UK_HOST_FILE_TARGET_PATH && dst->path && dst->path_len && !dst->token);
    CHECK(dst->path != src->path && src->dir_token && dst->dir_token);
    if (dst->path_len == 7 && !memcmp(dst->path, "renamed", 7)) {
        CHECK(!flags && dst->dir_token != src->dir_token);
        uk_a_inc_i32(&fixture.absolute_target);
    }
    if (flags == UK_FILE_NOREPLACE)
        uk_a_inc_i32(&fixture.noreplace);
    else if (flags == UK_FILE_EXCHANGE)
        uk_a_inc_i32(&fixture.exchange);
    else
        CHECK(!flags);
    return test.host.file->rename(ctx, req);
}

static void move_calls(void)
{
    int full = is_mode("move");
    int renames = uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_RENAME]);
    CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_MKDIR]) == (full ? 3 : 0));
#ifdef _WIN32
    CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_SYMLINK]) == (full ? 4 : 0));
    CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_UNLINK]) == (full ? 13 : 0));
#else
    CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_SYMLINK]) == (full ? 6 : 0));
    CHECK(uk_a_load_i32(&fixture.calls[UK_HOST_FILE_OP_UNLINK]) == (full ? 14 : 0));
#endif
    CHECK(uk_a_load_i32(&fixture.rmdir_calls) == (full ? 4 : 0));
    CHECK(uk_a_load_i32(&fixture.absolute_target) == full);
    CHECK(uk_a_load_i32(&fixture.noreplace) == (full ? 2 : 0));
    if (!full) {
        CHECK(renames == is_mode("no-unlink"));
        return;
    }
#ifdef _WIN32
    /* EXCHANGE can be rejected before enqueue or by the worker. */
    CHECK(uk_a_load_i32(&fixture.exchange) == 1 && (renames == 4 || renames == 5));
#else
    CHECK(uk_a_load_i32(&fixture.exchange) == 2 && renames == 6);
#endif
}

/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Linux host only. No VM image or proxy module required. */
#include "../internal.h"
#include "../native.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "%d: %s\n", __LINE__, #expr); exit(1); } } while (0)

static struct uk_file_ring ring;
static uk_syscall_table_t table;
static void *ctx;

static void irq(void *cookie, uint32_t mask)
{
    (void)cookie;
    CHECK(mask == 1U << UK_IRQ_FILE);
}

static uint64_t submit(uk_syscall_req_t req, int error, uint32_t expected)
{
    uint32_t index = ring.state.head;
    req.group = UK_SYSCALL_FILE;
    req.size = sizeof(req);
    req.request_id = index + 1;
    uk_syscall_fn fn = req.op == UK_HOST_FILE_OP_OPEN ? table.file->open : table.file->close;
    CHECK(fn(ctx, &req) == error);
    if (error)
        return 0;
    while (host_ring_load(&ring.state.tail) == index)
        usleep(100);
    struct uk_file_completion reply = ring.entries[index].reply;
    host_ring_exchange(&ring.state.head, index + 1);
    CHECK(reply.request_id == req.request_id && !reply.result && reply.flags == expected);
    CHECK(!!reply.token == (req.op == UK_HOST_FILE_OP_OPEN));
    return reply.token;
}

static uint64_t root(uint64_t id, uint32_t policy)
{
    uk_syscall_req_t req = {.op = UK_HOST_FILE_OP_OPEN};
    req.args.file.flags = UK_FILE_DIRECTORY;
    req.args.file.target[0] = (struct uk_file_target){.target_kind = UK_HOST_FILE_TARGET_EXPORT, .token = id};
    return submit(req, 0, UK_FILE_DIRECTORY | UK_FILE_AT_ROOT | policy);
}

static uint64_t open_file(uint64_t dir, uint32_t flags, int error, uint32_t expected)
{
    uk_syscall_req_t req = {.op = UK_HOST_FILE_OP_OPEN};
    req.args.file.flags = flags;
    req.args.file.target[0] = (struct uk_file_target){
        .target_kind = UK_HOST_FILE_TARGET_PATH, .dir_token = dir, .path = "app", .path_len = 3,
    };
    return submit(req, error, expected);
}

int main(void)
{
    alarm(10);
    char path[] = "/tmp/uk-exec-XXXXXX";
    CHECK(mkdtemp(path));
    int dir = open(path, O_DIRECTORY | O_RDONLY);
    CHECK(dir >= 0);
    int original = openat(dir, "app", O_CREAT | O_EXCL | O_WRONLY, 0700);
    CHECK(original >= 0 && write(original, "A", 1) == 1 && !close(original));

    CHECK(!uk_host_syscalls_init_all(&table));
    uk_file_syscalls_t file = *table.file;
    table.file = &file;
    uk_file_export_t exports[] = {{1, path, 0}, {2, path, 3}, {3, path, 2}};
    file.exports = exports;
    file.export_count = 3;
    uk_syscall_env_t env = {.struct_size = sizeof(env), .groups = UK_SYSCALL_FILE,
        .exports = exports, .export_count = 3, .raise_irq = irq};
    exports[0].read_only = ~UK_FILE_EXPORT_MASK;
    CHECK(table.attach(&env, &ctx) == -EINVAL);
    exports[0].read_only = 0;
    void *other;
    CHECK(!table.attach(&env, &ctx) && !table.attach(&env, &other));
    ring.state.armed = 1;
    uk_syscall_req_t link = {.size = sizeof(link), .group = UK_SYSCALL_FILE,
        .op = UK_HOST_FILE_OP_RING, .output = &ring, .len = sizeof(ring)};
    CHECK(!file.ring(ctx, &link));
    uint64_t emu = root(1, 0), rx = root(2, UK_FILE_READ_ONLY | UK_FILE_NATIVE_EXEC);
    uint64_t rwx = root(3, UK_FILE_NATIVE_EXEC);
    CHECK(uk_host_native_exec_fd(&table, ctx, rx) == -EACCES);
    CHECK(uk_host_native_exec_fd(&table, ctx, open_file(emu, 0, 0, 0)) == -EACCES);
    open_file(emu, UK_FILE_NATIVE_EXEC, -EOPNOTSUPP, 0);
    open_file(rx, UK_FILE_RDWR, -EROFS, 0);
    uint64_t writable = open_file(rwx, UK_FILE_RDWR, 0, UK_FILE_NATIVE_EXEC);
    CHECK(uk_host_native_exec_fd(&table, ctx, writable) == -ETXTBSY);
    uint64_t token = open_file(rx, 0, 0, UK_FILE_NATIVE_EXEC);
    CHECK(uk_host_native_exec_fd(&table, other, token) == -EBADF);
    file.open = NULL;
    CHECK(uk_host_native_exec_fd(&table, ctx, token) == -EOPNOTSUPP);
    file.open = uk_host_file_open;
    CHECK(!fchmodat(dir, "app", 0600, 0));
    CHECK(uk_host_native_exec_fd(&table, ctx, token) == -EACCES);
    CHECK(!fchmodat(dir, "app", 0700, 0));

    int replacement = openat(dir, "new", O_CREAT | O_EXCL | O_WRONLY, 0700);
    CHECK(replacement >= 0 && write(replacement, "B", 1) == 1 && !close(replacement));
    CHECK(!renameat(dir, "new", dir, "app"));
    int fd = uk_host_native_exec_fd(&table, ctx, token);
    CHECK(fd >= 3 && fcntl(fd, F_GETFD) == FD_CLOEXEC);
    /* Duplicates share an open file description, including its offset. */
    int second = uk_host_native_exec_fd(&table, ctx, token);
    CHECK(second >= 3 && lseek(second, 1, SEEK_SET) == 1 && !close(second));
    CHECK(lseek(fd, 0, SEEK_CUR) == 1 && lseek(fd, 0, SEEK_SET) == 0);
    uk_syscall_req_t close_req = {.op = UK_HOST_FILE_OP_CLOSE};
    close_req.args.file.target[0] = (struct uk_file_target){.target_kind = UK_HOST_FILE_TARGET_TOKEN, .token = token};
    submit(close_req, 0, 0);
    CHECK(uk_host_native_exec_fd(&table, ctx, token) == -EBADF);
    table.request_stop(ctx);
    CHECK(uk_host_native_exec_fd(&table, ctx, token) == -ESHUTDOWN);
    table.detach(ctx);
    table.detach(other);
    char byte;
    CHECK(read(fd, &byte, 1) == 1 && byte == 'A' && !close(fd));
    CHECK(!unlinkat(dir, "app", 0) && !close(dir) && !rmdir(path));
    return 0;
}

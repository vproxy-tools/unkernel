/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "unkernel.h"
#include "uk_host_syscall.h"
#include "uk_native.h"
#include <errno.h>
#include <glob.h>
#include <libgen.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static uint8_t *arena;
static uint64_t size;
static char logbuf[65536];
static size_t used;
static atomic_int session = -1;
static atomic_uint calls, copies, replies, unexpected;
static atomic_uint creates, reports, continues, readers;
static _Atomic uint64_t parent_reply, child_task;
static atomic_int child_exited;
static _Atomic uint64_t cancelled_read[32];
static atomic_uint interrupted_reads;
static int threaded, early;

static void observe_request(int fd, const struct ukn_request *r)
{
    if (session < 0 && r->type == UKN_EXEC && r->id && r->task && !r->nr) {
        char link[64], target[64];
        snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
        ssize_t n = readlink(link, target, sizeof(target) - 1);
        if (n > 0) {
            target[n] = 0;
            if (!strcmp(target, "anon_inode:[unkernel]"))
                session = fd;
        }
    }
    if (threaded && fd == session && r->type == UKN_CREATE_TASK) {
        if (!r->task || !r->slot || !r->generation || r->result <= 0 || creates++)
            ++unexpected;
        child_task = r->task;
    }
    if (threaded && fd == session && r->type == UKN_HOST_RESULT) {
        if (!creates || r->slot || r->generation != 1 || r->result <= 0 || reports++)
            ++unexpected;
        parent_reply = r->id;
    }
    if (early && fd == session && r->type == UKN_EXIT && r->task == child_task)
        child_exited = 1;
    if (fd == session && r->type == UKN_SYSCALL) {
        if (r->nr != SYS_read && r->nr != SYS_write && r->nr != SYS_close &&
            r->nr != SYS_mmap &&
            !(threaded && r->nr == SYS_clone))
            ++unexpected;
        if (!r->call_id || !r->generation)
            ++unexpected;
        if (threaded && r->nr == SYS_read && r->slot < 32)
            readers |= 1U << r->slot;
        ++calls;
    }
    if (fd == session && r->type == UKN_CANCEL_SYSCALL &&
        r->nr == SYS_read && r->slot < 32 && r->result > 0)
        cancelled_read[r->slot] = r->result;
    if (fd == session && r->type == UKN_COPIED)
        ++copies;
}

static void before_response(int fd, const struct ukn_response *response)
{
    /* Force child-first ordering without adding a scheduling assumption.
     * The child only uses direct syscalls and needs no further replies. */
    if (early && fd == session && response->id == parent_reply) {
        for (int i = 0; i < 2000 && !child_exited; i++)
            usleep(1000);
        if (!child_exited)
            ++unexpected;
    }
}

static void after_response(int fd, const struct ukn_response *response)
{
    if (fd == session) {
        if (response->action == UKN_CONTINUE_REPORT)
            ++continues;
        /* A SIGKILL publishes CANCEL before wait_reply retires the request.
         * A racing guest can still complete that exact read with EINTR. */
        if (response->action == UKN_RETURN && response->result == -EINTR &&
            !response->len && !response->arg && !response->self_signal &&
            response->slot < 32 && response->id &&
            atomic_exchange(&cancelled_read[response->slot], 0) == response->id)
            ++interrupted_reads;
        ++replies;
    }
}

/* Observe the actual module traffic at the executable's libc boundary.
 * Use raw syscalls for all I/O including unrelated descriptors. */
ssize_t read(int fd, void *buf, size_t len)
{
    ssize_t rc = syscall(SYS_read, fd, buf, len);
    if (rc <= 0 || (size_t)rc % sizeof(struct ukn_request))
        return rc;
    for (size_t off = 0; off < (size_t)rc; off += sizeof(struct ukn_request)) {
        struct ukn_request r;
        memcpy(&r, (const char *)buf + off, sizeof(r));
        observe_request(fd, &r);
    }
    return rc;
}

ssize_t write(int fd, const void *buf, size_t len)
{
    if (len == sizeof(struct ukn_response)) {
        struct ukn_response response;
        memcpy(&response, buf, sizeof(response));
        before_response(fd, &response);
    }
    ssize_t rc = syscall(SYS_write, fd, buf, len);
    if (rc == sizeof(struct ukn_response)) {
        struct ukn_response response;
        memcpy(&response, buf, sizeof(response));
        after_response(fd, &response);
    }
    return rc;
}

int ioctl(int fd, unsigned long req, ...)
{
    va_list ap;
    va_start(ap, req);
    void *arg = va_arg(ap, void *);
    va_end(ap);

    if (req == UKN_EXCHANGE && arg) {
        struct ukn_exchange *ex = arg;
        if (ex->flags & UKN_EX_REPLY)
            before_response(fd, &ex->resp);
        int rc = (int)syscall(SYS_ioctl, fd, req, arg);
        if (!rc) {
            if (ex->flags & UKN_EX_REPLY)
                after_response(fd, &ex->resp);
            if (ex->out_flags & UKN_EX_GOT_REQ)
                observe_request(fd, &ex->req);
        }
        return rc;
    }
    return (int)syscall(SYS_ioctl, fd, req, arg);
}

static int is_native_stdio_child(int pid)
{
    if (pid <= 0 || waitpid(pid, NULL, WNOHANG) != 0)
        return 0;
    glob_t paths = {0};
    char path[128], dest[128];
    snprintf(path, sizeof(path), "/proc/%d/fd/*", pid);
    if (glob(path, 0, NULL, &paths))
        return 0;
    int clean = paths.gl_pathc == 3;
    unsigned int seen = 0;
    for (size_t i = 0; i < paths.gl_pathc && clean; i++) {
        const char *name = strrchr(paths.gl_pathv[i], '/');
        char *end;
        unsigned long fd = strtoul(name ? name + 1 : paths.gl_pathv[i], &end, 10);
        if (*end || fd > 2 || (seen & (1U << fd)))
            clean = 0;
        if (fd <= 2)
            seen |= 1U << fd;
        ssize_t len = readlink(paths.gl_pathv[i], dest, sizeof(dest) - 1);
        if (len < 0) {
            /* A privilege-dropped child can hide its links from a
             * container's root user without CAP_SYS_PTRACE. */
            if (errno != EACCES)
                clean = 0;
        } else {
            dest[len] = 0;
            clean = !strcmp(dest, "anon_inode:[unkernel-stdio]");
        }
    }
    if (seen != 7)
        clean = 0;
    globfree(&paths);
    return clean;
}

static int kill_launcher(void)
{
    /* Find the Native application child (skipping any uk-pid1 pidns anchor). */
    glob_t paths = {0};
    int pid = 0;
    if (!glob("/proc/self/task/*/children", 0, NULL, &paths)) {
        for (size_t i = 0; i < paths.gl_pathc && !pid; i++) {
            FILE *f = fopen(paths.gl_pathv[i], "r");
            if (f) {
                int cand = 0;
                while (fscanf(f, "%d", &cand) == 1) {
                    if (is_native_stdio_child(cand)) {
                        pid = cand;
                        break;
                    }
                }
                fclose(f);
            }
        }
    }
    globfree(&paths);
    if (pid <= 0)
        return -1;
    return kill(pid, SIGKILL);
}

static int64_t output(void *ud, uint64_t src, uint64_t len)
{
    (void)ud;
    if (src < 65536 || src > size || len > size - src)
        return -EFAULT;
    fwrite(arena + src, 1, len, stdout);
    fflush(stdout);
    if (len < sizeof(logbuf) - used) {
        memcpy(logbuf + used, arena + src, len);
        used += len;
    }
    return len;
}

static void panic_output(void *ud, uint64_t src, uint64_t len)
{
    output(ud, src, len);
}

/* Keep a session file reference in the supervisor's socket queue across
 * abrupt runtime death. The owner's exit hook must cancel the blocked
 * application without waiting for the session file to be released. */
static void crash_runtime(int socket_fd)
{
    union { struct cmsghdr hdr; char data[CMSG_SPACE(sizeof(int))]; } control = {0};
    char byte = 'x';
    struct iovec iov = { &byte, 1 };
    struct msghdr msg = {
        .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control.data,
        .msg_controllen = sizeof(control.data),
    };
    struct cmsghdr *hdr = CMSG_FIRSTHDR(&msg);
    hdr->cmsg_level = SOL_SOCKET;
    hdr->cmsg_type = SCM_RIGHTS;
    hdr->cmsg_len = CMSG_LEN(sizeof(int));
    int fd = session;
    memcpy(CMSG_DATA(hdr), &fd, sizeof(fd));
    _exit(sendmsg(socket_fd, &msg, 0) == 1 ? 77 : 1);
}

static int run_guest(char **argv, int supervisor)
{
    const char *mode = argv[4] + (threaded ? strlen("threads-") : 0);
    int stop = !strcmp(mode, "stop"), cancel = !strcmp(mode, "kill");
    int missing = !strcmp(argv[4], "missing");
    int closed = !strcmp(argv[4], "closed");
    char dir_buf[PATH_MAX], base_buf[PATH_MAX], cmdline[256];
    snprintf(dir_buf, sizeof(dir_buf), "%s", argv[3]);
    snprintf(base_buf, sizeof(base_buf), "%s", argv[3]);
    const char *dir = dirname(dir_buf);
    const char *base = basename(base_buf);
    snprintf(cmdline, sizeof(cmdline),
             "console=hvc0 rdinit=/proxy-init proxytest=%s proxyapp=/rx/%s",
             argv[4], base);
    uk_host_ops_t ops = { .console_write = output, .panic_write = panic_output };
    uk_config_t cfg = {
        .abi_version = UK_PUBLIC_ABI_VERSION,
        .nr_cpus = strstr(argv[1], "-smp.elf") ? 2 : 1,
        .memory_bytes = 512ULL << 20,
        .kernel_path = argv[1],
        .initrd_path = argv[2],
        .cmdline = cmdline,
        .ops = &ops,
    };
    uk_syscall_table_t table = {0};
    if (uk_host_syscalls_init_all(&table)) {
        fprintf(stderr, "uk_host_syscalls_init_all failed\n");
        return 1;
    }
    uk_file_syscalls_t file_ops = *table.file;
    uk_file_export_t exp = {
        .id = 1,
        .host_path = dir,
        .read_only = UK_FILE_EXPORT_READ_ONLY | UK_FILE_EXPORT_NATIVE_EXEC,
    };
    file_ops.exports = &exp;
    file_ops.export_count = 1;
    table.file = &file_ops;
    table.socket = NULL;
    char error[512];
    uk_config_t old_cfg = cfg;
    old_cfg.abi_version = UK_PUBLIC_ABI_VERSION - 1;
    if (uk_create_with_syscalls(&old_cfg, &table, error, sizeof(error)) ||
        !strstr(error, "abi_version mismatch")) {
        fprintf(stderr, "old public ABI was not rejected: %s\n", error);
        return 1;
    }
    uk_vm_t *vm = uk_create_with_syscalls(&cfg, &table, error, sizeof(error));
    if (!vm) {
        fprintf(stderr, "uk_create_with_syscalls failed %s\n", error);
        return 1;
    }
    arena = uk_arena_retain(vm, &size, NULL);
    int ok = 0, interrupted = 0;
    for (;;) {
        uk_exit_t event = uk_resume(vm);
        if (event.kind == UK_EXIT_IDLE &&
            calls >= (threaded ? 3U : 1U) &&
            (!threaded || __builtin_popcount(readers) == 2) &&
            !interrupted && (stop || cancel || supervisor >= 0)) {
            if (syscall(SYS_getpid) != getpid())
                break;
            usleep(20000);
            if (threaded && (calls != 3 || copies || replies != 2 ||
                creates != 1 || reports != 1 || continues != 1 ||
                __builtin_popcount(readers) != 2 || unexpected))
                break;
            if (supervisor >= 0)
                crash_runtime(supervisor);
            if (stop) {
                uk_request_stop(vm);
                ok = 1;
                break;
            }
            if (kill_launcher())
                break;
            interrupted = 1;
        } else if (event.kind == UK_EXIT_IDLE)
            usleep(1000);
        else if (event.kind != UK_EXIT_YIELD) {
            const char *expect = missing ? "GUEST status=127 out=[]" :
                                 early ? "GUEST status=48 out=[] err=[]" :
                                 closed ? "GUEST status=43 out=[closed] err=[]" :
                                 cancel ? "GUEST status=137 out=[]" :
                                 "GUEST status=42 out=[guest-input] err=[marker]";
            ok = event.kind == UK_EXIT_HALT && !event.exit_code && strstr(logbuf, expect);
            break;
        }
    }
    uk_destroy(vm);
    uk_arena_release(arena);
    printf("\n%s: calls=%u copies=%u replies=%u continues=%u unexpected=%u\n",
           argv[4], calls, copies, replies, continues, unexpected);
    if (waitpid(-1, NULL, WNOHANG) != -1 || errno != ECHILD || unexpected)
        return 1;
    if (early)
        return !ok || !child_exited || calls != 1 || copies || replies != 2 ||
               creates != 1 || reports != 1 || continues != 1;
    if (interrupted_reads && (!cancel || !interrupted || interrupted_reads > (threaded ? 2U : 1U)))
        return 1;
    if (threaded)
        return !ok || calls != 3 || copies > 2 || replies != 2 + copies + interrupted_reads;
    if (stop || cancel)
        return !ok || calls != 1 || copies > 1 || replies != copies + interrupted_reads;
    if (missing)
        return !ok || calls || copies || replies;
    if (closed)
        return !ok || calls != 1 || copies > 1 || replies != calls + copies;
    if (calls != 13 || copies < 1 || copies > 8 || continues != 1 ||
        replies != calls + copies + continues)
        return 1;
    return !ok;
}

int main(int argc, char **argv)
{
    if (argc != 5)
        return 2;
    threaded = !strncmp(argv[4], "threads-", strlen("threads-"));
    early = !strcmp(argv[4], "threads-early");
    if (strcmp(argv[4], "crash") && strcmp(argv[4], "threads-crash"))
        return run_guest(argv, -1);
    int pair[2], status;
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) ||
        socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair))
        return 1;
    pid_t runtime = fork();
    if (!runtime) {
        close(pair[0]);
        return run_guest(argv, pair[1]);
    }
    close(pair[1]);
    if (runtime < 0 || waitpid(runtime, &status, 0) != runtime ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 77)
        return 1;
    if (waitpid(-1, &status, 0) <= 0 || !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL)
        return 1;
    close(pair[0]);
    puts("crash: blocked child reaped with session still referenced");
    return 0;
}

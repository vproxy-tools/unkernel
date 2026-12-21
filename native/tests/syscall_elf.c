/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* A deliberately untrusted producer for the runtime ABI. No Linux changes
 * or diagnostic syscalls are required to exercise malformed requests. */
#include "uk_runtime_abi.h"

__attribute__((section(".note.unkernel"), aligned(4), used))
static const struct {
    uint32_t namesz, descsz, type;
    char name[12];
    struct uk_image_info info;
} note = {
    sizeof(UK_ELF_NOTE_NAME), sizeof(struct uk_image_info), UK_ELF_NOTE_TYPE_INFO,
    UK_ELF_NOTE_NAME, { UK_RUNTIME_ABI_VERSION, UK_DEVICE_ABI_VERSION,
#ifdef __aarch64__
    UK_ARCH_AARCH64,
#else
    UK_ARCH_X86_64,
#endif
    UK_IMG_FLAG_HOST_SOCKET | UK_IMG_FLAG_HOST_FILE | UK_IMG_FLAG_SMP, 65536, 0 }
};

static struct uk_boot_info boot;
static uint64_t cpu[2];
static uint32_t irq[2];
static uint8_t stack[65536] __attribute__((aligned(16)));
static uint8_t read_buffer[64 * 1024];
static struct uk_socket_ring net;
static struct uk_file_ring files;
static int done;

static uint64_t gpa(void *p)
{
    return (uintptr_t)p - boot.arena_base;
}

static int64_t call(unsigned id, uint32_t kind, uint64_t p, uint64_t n)
{
    struct uk_yield_req y = { .kind = kind, .basic = { p, n, 0, 0 } };
    int64_t rc = ((uk_yield_fn_t)boot.yield_entry)(cpu[id], &y);
    return y.basic.ret == rc ? rc : -999;
}

#define CHECK(expr) do { if (!(expr)) return __LINE__; } while (0)

static int bind_ring(uint32_t kind, void *req, uint64_t size, uint64_t *data, uint64_t *len,
                     struct uk_ring_state *s, uint64_t bytes)
{
#define BIND() call(0, kind, gpa(req), size)
    CHECK(BIND() == -22); /* no kick before registration */
    *len = bytes - 1;
    CHECK(BIND() == -22);
    *len = bytes;
    CHECK(BIND() == -14);
    *data = gpa(req);
    CHECK(BIND() == -14);
    *data = boot.ram_size - 8;
    CHECK(BIND() == -14);
    *data = gpa(irq) & ~7ULL;
    CHECK(BIND() == -14);
    *data = gpa(s) + 1;
    CHECK(BIND() == -22);
    *data = gpa(s);
    CHECK(BIND() == -22);
    s->armed = 1;
    s->waiting = 1;
    CHECK(BIND() == -22);
    s->waiting = 0;
    s->head = UINT32_MAX;
    CHECK(BIND() == -22);
    s->tail = s->head; /* first publication crosses the counter wrap */
    CHECK(!BIND());
    CHECK(BIND() == -16);
#undef BIND
    return 0;
}

static int register_rings(uint32_t flags)
{
    if (flags & UK_BOOT_FLAG_HOST_FILE) {
        struct uk_host_file_req f = {
            .size = sizeof(f), .action = UK_FILE_CANCEL, .request_id = 73
        };
        CHECK(call(0, UK_YIELD_HOST_FILE, gpa(&f), sizeof(f)) == -22);
        f.action = UK_FILE_RING;
        f.request_id = 0;
        return bind_ring(UK_YIELD_HOST_FILE, &f, sizeof(f), &f.data_gpa, &f.len,
                         &files.state, sizeof(files));
    }
    if (flags & UK_BOOT_FLAG_HOST_SOCKET) {
        /* CLOSE is required even when the policy disables CREATE. */
        struct uk_host_socket_req r = {.size = sizeof(r), .op = UK_HOST_SOCKET_OP_CLOSE};
        CHECK(call(0, UK_YIELD_HOST_SOCKET, gpa(&r), sizeof(r)) == -22);
        r.op = UK_HOST_SOCKET_OP_RING;
        return bind_ring(UK_YIELD_HOST_SOCKET, &r, sizeof(r), &r.data_gpa, &r.len,
                         &net.state, sizeof(net));
    }
    return 0;
}

/* These mock callbacks publish one complete batch before they return. */
static int consumed(struct uk_ring_state *s, uint32_t head)
{
    __atomic_store_n(&s->head, head, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    CHECK(!__atomic_load_n(&s->waiting, __ATOMIC_ACQUIRE));
    CHECK(!__atomic_exchange_n(&s->armed, 1, __ATOMIC_SEQ_CST));
    CHECK(head == __atomic_load_n(&s->tail, __ATOMIC_ACQUIRE));
    return 0;
}

static int file_probe(unsigned id)
{
    struct uk_host_file_req f = {
        .size = sizeof(f), .action = UK_FILE_SUBMIT,
        .op = UK_HOST_FILE_OP_GETCWD, .target[0].target_kind = UK_HOST_FILE_TARGET_TOKEN,
        .target[0].token = 0x1234567800000002ULL,
        .request_id = 73 + id, .len = UK_FILE_MAX_INLINE
    };
#define FILE_CALL() call(id, UK_YIELD_HOST_FILE, gpa(&f), sizeof(f))
    --f.size;
    CHECK(FILE_CALL() == -22);
    ++f.size;
    CHECK(call(id, UK_YIELD_HOST_FILE, UINT64_MAX, sizeof(f)) == -14);
    CHECK(call(id, UK_YIELD_HOST_FILE, boot.ram_size - 8, sizeof(f)) == -14);
    CHECK(call(id, UK_YIELD_HOST_FILE, gpa(&f), sizeof(f) - 1) == -22);
    f.op = UK_HOST_FILE_OP_RING;
    CHECK(FILE_CALL() == -95);
    f.op = UK_HOST_FILE_OP_GETCWD;
    f.target[0].token = 0;
    CHECK(FILE_CALL() == -22);
    f.target[0].token = 0x1234567800000002ULL;
    ++f.len;
    CHECK(FILE_CALL() == -22);
    --f.len;
    f.target[1].token = 1;
    CHECK(FILE_CALL() == -22);
    f.target[1].token = 0;
    CHECK(FILE_CALL() == 0);
    CHECK(__atomic_exchange_n(irq, 0, __ATOMIC_ACQ_REL) == (1U << UK_IRQ_FILE));
    uint32_t head = files.state.head;
    CHECK(__atomic_load_n(&files.state.tail, __ATOMIC_ACQUIRE) == head + 1);
    struct uk_file_completion event = files.entries[head % UK_RING_CAPACITY].reply;
    CHECK(event.request_id == 73 + id && event.result == -34 && !event.data_len);
    CHECK(!consumed(&files.state, head + 1));
    f.action = UK_FILE_CANCEL;
    f.op = f.target[0].target_kind = 0;
    f.target[0].token = 0;
    f.data_gpa = f.len = 0;
    CHECK(FILE_CALL() == -114);
    char path[] = "leaf";
    f.action = UK_FILE_SUBMIT;
    f.op = UK_HOST_FILE_OP_OPEN;
    f.target[0].target_kind = UK_HOST_FILE_TARGET_PATH;
    f.target[0].dir_token = 0x1234567800000002ULL;
    f.target[0].path_len = 4;
    CHECK(FILE_CALL() == -14);
    f.target[0].path_gpa = gpa(&f);
    CHECK(FILE_CALL() == -14);
    f.target[0].path_gpa = boot.ram_size - 3;
    CHECK(FILE_CALL() == -14);
    f.target[0].path_gpa = gpa(path);
    f.target[0].path_len++;
    CHECK(FILE_CALL() == -22);
    f.target[0].path_len--;
    f.flags = UK_FILE_TRUNCATE;
    CHECK(FILE_CALL() == -95);
    f.flags = UK_FILE_CREATE;
    CHECK(FILE_CALL() == -22);
    f.op = UK_HOST_FILE_OP_CREATE;
    CHECK(FILE_CALL() == -95);
    f.op = UK_HOST_FILE_OP_OPEN;
    f.flags = 0;
    CHECK(FILE_CALL() == -13);
    f.op = UK_HOST_FILE_OP_CHMOD;
    f.flags = UK_FILE_NOFOLLOW;
    f.mode = 010000;
    CHECK(FILE_CALL() == -22);
    f.mode = 04755;
    f.uid = UINT32_MAX;
    CHECK(FILE_CALL() == -22);
    f.uid = 0;
    CHECK(FILE_CALL() == -13);
    f.mode = f.flags = 0;
    f.op = UK_HOST_FILE_OP_MKDIR;
    f.uid = UINT32_MAX;
    CHECK(FILE_CALL() == -22);
    f.uid = 0;
    CHECK(FILE_CALL() == -95);
    f.op = UK_HOST_FILE_OP_UNLINK;
    f.flags = UK_FILE_NOREPLACE;
    CHECK(FILE_CALL() == -22);
    f.flags = UK_FILE_DIRECTORY;
    CHECK(FILE_CALL() == -95);
    f.op = UK_HOST_FILE_OP_RENAME;
    f.flags = UK_FILE_NOREPLACE;
    CHECK(FILE_CALL() == -22);
    char dest[] = "dest";
    f.target[1] = f.target[0];
    CHECK(FILE_CALL() == -14);
    f.target[1].path_gpa = boot.ram_size - 3;
    CHECK(FILE_CALL() == -14);
    f.target[1].path_gpa = gpa(&f);
    CHECK(FILE_CALL() == -14);
    f.target[1].path_gpa = gpa(dest);
    f.target[1].dir_token = 0x1234567800000001ULL;
    f.flags |= UK_FILE_EXCHANGE;
    CHECK(FILE_CALL() == -22);
    f.flags = UK_FILE_NOREPLACE;
    CHECK(FILE_CALL() == -13);
    f.op = UK_HOST_FILE_OP_SYMLINK;
    f.flags = 0;
    CHECK(FILE_CALL() == -22); /* a second path is not link text */
    f.target[1].target_kind = UK_HOST_FILE_TARGET_LINK_TEXT;
    CHECK(FILE_CALL() == -22); /* text has no directory token */
    f.target[1].dir_token = 0;
    f.target[1].path_gpa = gpa(path);
    CHECK(FILE_CALL() == -14); /* overlapping operands */
    f.target[1].path_gpa = gpa(dest);
    dest[0] = '/';
    CHECK(FILE_CALL() == -95); /* absolute text, disabled callback */
    f.flags = UK_FILE_DIRECTORY;
    CHECK(FILE_CALL() == -22);
    f.flags |= UK_FILE_TYPED_LINK;
    CHECK(FILE_CALL() == -95);
    f.target[1] = (struct uk_host_file_target){0};
    f.flags = 0;
    f.op = UK_HOST_FILE_OP_STAT;
    f.len = sizeof(struct uk_file_stat) - 1;
    CHECK(FILE_CALL() == -22);
    ++f.len;
    f.flags = UK_FILE_NOFOLLOW;
    CHECK(FILE_CALL() == -95); /* valid request, disabled slot */
    f.op = UK_HOST_FILE_OP_READLINK;
    f.flags = 0;
    f.len = UK_FILE_MAX_PATH + 1;
    CHECK(FILE_CALL() == -22);
    --f.len;
    CHECK(FILE_CALL() == -95);
    f.op = UK_HOST_FILE_OP_READ;
    CHECK(FILE_CALL() == -22); /* no path-based reads */
    f.target[0] = (struct uk_host_file_target){
        .target_kind = UK_HOST_FILE_TARGET_TOKEN, .token = 0x1234567800000001ULL
    };
    f.len = sizeof(read_buffer);
    f.offset = UINT64_MAX;
    CHECK(FILE_CALL() == -22);
    f.offset = 0x10000000dULL;
    CHECK(FILE_CALL() == -14);
    f.data_gpa = gpa(&f);
    CHECK(FILE_CALL() == -14);
    f.data_gpa = boot.ram_size - f.len + 1;
    CHECK(FILE_CALL() == -14);
    f.data_gpa = gpa(files.entries);
    CHECK(FILE_CALL() == -14);
    f.data_gpa = gpa(read_buffer);
    CHECK(FILE_CALL() == -13);
    f.op = UK_HOST_FILE_OP_READDIR;
    f.data_gpa = 0;
    CHECK(FILE_CALL() == -14);
    f.len = UK_FILE_DIR_MIN - 1;
    CHECK(FILE_CALL() == -22);
    f.len = UK_FILE_DIR_MIN + 1;
    f.data_gpa = gpa(&f);
    CHECK(FILE_CALL() == -14);
    f.data_gpa = gpa(read_buffer);
    f.offset = UINT64_MAX;
    CHECK(FILE_CALL() == -22);
    f.offset = 0;
    CHECK(FILE_CALL() == -95);
    f.op = UK_HOST_FILE_OP_WRITE;
    f.data_gpa = 0;
    f.len = 4;
    CHECK(FILE_CALL() == -14);
    f.data_gpa = gpa(&f);
    CHECK(FILE_CALL() == -14);
    f.data_gpa = boot.ram_size - 3;
    CHECK(FILE_CALL() == -14);
    f.data_gpa = gpa(path);
    f.flags = UK_FILE_UPDATE_POS;
    CHECK(FILE_CALL() == -22);
    f.flags |= UK_FILE_APPEND;
    CHECK(FILE_CALL() == -13);
    f.op = UK_HOST_FILE_OP_CHOWN;
    f.len = f.data_gpa = 0;
    f.uid = UINT32_MAX;
    f.gid = 0x80000001U;
    CHECK(FILE_CALL() == -22);
    f.flags = 0;
    f.mode = 1;
    CHECK(FILE_CALL() == -22);
    f.mode = 0;
    CHECK(FILE_CALL() == -13);
#undef FILE_CALL
    return 0;
}

static int probe(unsigned id, int enabled)
{
    if (boot.flags & UK_BOOT_FLAG_HOST_FILE)
        return file_probe(id);
    struct uk_host_socket_req r = {
        .size = sizeof(r), .op = UK_HOST_SOCKET_OP_CREATE,
        .args.value = id
    };
#define SEND() call(id, UK_YIELD_HOST_SOCKET, gpa(&r), sizeof(r))
    CHECK(call(id, UK_YIELD_HOST_FILE, 0, 0) == -95);
    CHECK(call(id, UK_YIELD_HOST_SOCKET, 0, sizeof(r)) == -14);
    CHECK(call(id, UK_YIELD_HOST_SOCKET, UINT64_MAX, sizeof(r)) == -14);
    CHECK(call(id, UK_YIELD_HOST_SOCKET, gpa(&r), sizeof(r) - 1) == -22);
    CHECK(call(id, UK_YIELD_HOST_SOCKET, boot.ram_size - sizeof(r) + 1, sizeof(r)) == -14);
    r.reserved = 1;
    CHECK(SEND() == -22);
    r.reserved = 0;
    r.op = UINT32_MAX;
    CHECK(SEND() == -95);
    const char *mode = (const char *)(boot.arena_base + boot.cmdline_gpa);
    int unavailable = *mode == 'b' ? -9 : -95;
    r.op = UK_HOST_SOCKET_OP_LISTEN;
    CHECK(SEND() == unavailable);
    r.op = UK_HOST_SOCKET_OP_ACCEPT;
    CHECK(SEND() == unavailable);
    r.op = UK_HOST_SOCKET_OP_CONNECT;
    CHECK(SEND() == unavailable);
    r.op = UK_HOST_SOCKET_OP_GETOPT;
    r.args.value = 0;
    CHECK(SEND() == unavailable);
    r.op = UK_HOST_SOCKET_OP_SETOPT;
    CHECK(SEND() == unavailable);
    r.args.value = id;
    r.op = UK_HOST_SOCKET_OP_SHUTDOWN;
    CHECK(SEND() == unavailable);
    r.op = UK_HOST_SOCKET_OP_SEND;
    r.len = 1;
    CHECK(SEND() == -14);
    r.data_gpa = gpa(&r);
    CHECK(SEND() == -14);
    r.data_gpa = boot.ram_size;
    CHECK(SEND() == -14);
    if (enabled) {
        r.data_gpa = gpa(net.entries);
        CHECK(SEND() == -14);
    }
    r.data_gpa = 0;
    r.len = 0;
    /* The builtin backend rejects a zero token even for an empty packet. */
    CHECK(SEND() == (enabled ? 0 : unavailable));
    r.data_gpa = boot.ram_size - 1;
    r.len = 1;
    CHECK(SEND() == (enabled ? 1 : unavailable));
    r.op = UK_HOST_SOCKET_OP_RECV;
    CHECK(SEND() == (enabled ? -5 : unavailable)); /* invalid copied count */
    r.len = r.data_gpa = 0;
    r.op = UK_HOST_SOCKET_OP_CREATE;
    /* A registered backend sees the malformed AF_UNSPEC request. */
    CHECK(SEND() == (enabled ? 0 : *mode == 'b' ? -97 : -95));
    CHECK(r.result.token == (enabled ? 0x100000001ULL + id : 0));
    if (enabled) {
        r.token = r.result.token;
        r.op = UK_HOST_SOCKET_OP_ARM;
        r.args.flags = UK_SOCKET_IN | UK_SOCKET_OUT;
        CHECK(SEND() == 0 && r.result.mask == UK_SOCKET_OUT && r.result.seq == 1);
        /* EAGAIN still carries a fresh readiness snapshot. Other callback
         * output, including a misleading token, must stay private. */
        r.op = UK_HOST_SOCKET_OP_RECV;
        r.args.flags = 0;
        CHECK(SEND() == -11 && r.result.seq == 2 && !r.result.mask);
        CHECK(!r.result.token && !r.result.copied && !r.result.packet_len && !r.result.value);
        CHECK(__atomic_exchange_n(irq, 0, __ATOMIC_ACQ_REL) == (1U << UK_IRQ_SOCK));
        uint32_t head = net.state.head;
        CHECK(__atomic_load_n(&net.state.tail, __ATOMIC_ACQUIRE) == head + 2);
        for (int i = 0; i < 2; ++i) {
            struct uk_host_socket_event e = net.entries[(head + i) % UK_RING_CAPACITY];
            CHECK(e.kind == UK_HOST_SOCKET_EVENT_READY && e.edges == UK_SOCKET_IN);
            CHECK(e.token == 0x100000001ULL + id + 2 * i && e.seq == 3);
        }
        CHECK(!consumed(&net.state, head + 2));
    }
    return 0;
}

static int expect_calls;
static int check_mapping(void)
{
    for (unsigned op = UK_HOST_SOCKET_OP_CREATE; op <= UK_HOST_SOCKET_OP_RING; ++op) {
        struct uk_host_socket_req r = {
            .size = sizeof(r), .op = op
        };
        CHECK(call(0, UK_YIELD_HOST_SOCKET, gpa(&r), sizeof(r)) == -(int64_t)op);
    }
    char buf[3] = {0, 0, '!'};
    struct uk_host_socket_req r = {
        .size = sizeof(r), .op = UK_HOST_SOCKET_OP_GETOPT,
        .len = sizeof(buf)
    };
    r.data_gpa = gpa(&r);
    CHECK(call(0, UK_YIELD_HOST_SOCKET, gpa(&r), sizeof(r)) == -14);
    r.data_gpa = gpa(buf);
    r.len = 1ULL << 31;
    CHECK(call(0, UK_YIELD_HOST_SOCKET, gpa(&r), sizeof(r)) == -22);
    r.len = sizeof(buf);
    --r.size;
    CHECK(call(0, UK_YIELD_HOST_SOCKET, gpa(&r), sizeof(r)) == -22);
    ++r.size;
    r.args.flags = 1U << 30;
    CHECK(call(0, UK_YIELD_HOST_SOCKET, gpa(&r), sizeof(r)) == -22);
    r.args.flags = 0;
    r.args.value = 1;
    CHECK(call(0, UK_YIELD_HOST_SOCKET, gpa(&r), sizeof(r)) == -22);
    r.args.value = 0;
    r.args.option = 1;
    CHECK(call(0, UK_YIELD_HOST_SOCKET, gpa(&r), sizeof(r)) == -5);
    r.args.option = 0;
    CHECK(!call(0, UK_YIELD_HOST_SOCKET, gpa(&r), sizeof(r)));
    CHECK(r.result.copied == 2 && buf[0] == 'o' && buf[1] == 'k' && buf[2] == '!');
    r.op = UK_HOST_SOCKET_OP_SETOPT;
    CHECK(call(0, UK_YIELD_HOST_SOCKET, gpa(&r), sizeof(r)) == -13);
    return 0;
}

static void secondary(void *unused)
{
    (void)unused;
    if (*(const char *)(boot.arena_base + boot.cmdline_gpa) == 's') {
        struct uk_host_socket_req r = {
            .size = sizeof(r), .op = UK_HOST_SOCKET_OP_CREATE
        };
        call(1, UK_YIELD_HOST_SOCKET, gpa(&r), sizeof(r));
        __builtin_trap();
    }
    int rc = probe(1, expect_calls);
    __atomic_store_n(&done, rc ? rc : -1, __ATOMIC_RELEASE);
    for (;;)
        call(1, UK_YIELD_SLICE, 0, 0);
}

static int run(void)
{
    const char *mode = (const char *)(boot.arena_base + boot.cmdline_gpa);
    expect_calls = *mode == 'y';
    uint32_t flags = boot.flags & (UK_BOOT_FLAG_HOST_SOCKET | UK_BOOT_FLAG_HOST_FILE);
    CHECK(flags == (*mode == 'n' || *mode == 'i' || *mode == 'a' ? 0 :
                    *mode == 'f' ? UK_BOOT_FLAG_HOST_FILE : UK_BOOT_FLAG_HOST_SOCKET));
    struct uk_kernel_reg reg = { .host_irqs_gpa = gpa(irq) + 1,
                                 .secondary_entry_va = (uintptr_t)secondary };
    CHECK(call(0, UK_YIELD_REGISTER, gpa(&reg), 0) == -14);
    reg.host_irqs_gpa--;
    CHECK(call(0, UK_YIELD_REGISTER, gpa(&reg), 0) == 0);
    int rc = register_rings(flags);
    if (rc)
        return rc;
    if (*mode == 'p') {
        call(0, UK_YIELD_IDLE, UINT64_MAX, 0);
        return 0;
    }
    if (*mode == 'i') {
        /* First inject between the kernel's empty check and the runtime's
         * recheck. The second idle must reach the host with no deadline. */
        call(0, UK_YIELD_SLICE, 0, 0);
        call(0, UK_YIELD_IDLE, UINT64_MAX, 0);
        CHECK(__atomic_exchange_n(irq, 0, __ATOMIC_ACQ_REL) == (1U << UK_IRQ_SOCK));
        call(0, UK_YIELD_SLICE, 0, 0);
        call(0, UK_YIELD_IDLE, UINT64_MAX, 0);
        CHECK(__atomic_exchange_n(irq, 0, __ATOMIC_ACQ_REL) == (1U << UK_IRQ_SOCK));
        return 0;
    }
    if (*mode == 'm')
        return check_mapping();
    if (*mode == 'a') {
        struct uk_host_socket_req r = {
            .size = sizeof(r), .op = UK_HOST_SOCKET_OP_ACCEPT
        };
        CHECK(call(0, UK_YIELD_HOST_SOCKET, gpa(&r), sizeof(r)) == -95);
        return 0;
    }
    if (*mode == 'e')
        call(0, UINT32_MAX, 0, 0);
    rc = *mode == 's' ? 0 : probe(0, expect_calls);
    if (rc)
        return rc;
    CHECK(!irq[0]);
    if (boot.nr_cpus == 2) {
        struct uk_cpu_start_arg arg = {
            .cpu = 1, .stack_top_va = (uintptr_t)(stack + sizeof(stack)),
            .vcpu_slot_gpa = gpa(&cpu[1]), .irq_word_gpa = gpa(&irq[1])
        };
        CHECK(call(0, UK_YIELD_CPU_START, gpa(&arg), 0) == 0);
        if (*mode == 's')
            call(0, UK_YIELD_IDLE, UINT64_MAX, 0);
        while (!(rc = __atomic_load_n(&done, __ATOMIC_ACQUIRE)))
            call(0, UK_YIELD_SLICE, 0, 0);
        return rc == -1 ? 0 : rc;
    }
    return 0;
}

__attribute__((section(".text._start"), noreturn))
void _start(const struct uk_boot_info *info)
{
    boot = *info;
    cpu[0] = boot.host_vcpu;
    call(0, UK_YIELD_HALT, run(), 0);
    __builtin_trap();
}

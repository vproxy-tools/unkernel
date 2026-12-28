/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Linux native application transport. Task indices never name shared pages. */
#pragma once

#include <linux/ioctl.h>
#include <linux/types.h>
#ifdef __KERNEL__
#include <linux/string.h>
#else
#include <string.h>
#endif

#define UKN_VERSION 22U
#define UKN_MAX_TASKS 262144U
#define UKN_MAX_CPUS 64U
struct ukn_config {
    __u32 version, task_limit, queue_limit, reserved;
};

struct ukn_memory {
    __u64 pool_bytes, private_bytes, peak_private_bytes;
};

/* Detached private tmpfs, argument is MiB, returns a CLOEXEC root fd. */
#define UKN_TMPFS _IO('U', 0xa6)
#define UKN_CREATE _IOW('U', 0x90, struct ukn_config) /* returns a session fd */
#define UKN_TRANSFER _IOW('U', 0x91, struct ukn_transfer) /* direct user-buffer slice transfer */
#define UKN_PAUSE_SUBMISSIONS _IO('U', 0x92) /* session owner, 0/1 for queue tests */
#define UKN_FAIL_NEXT_ALLOC _IO('U', 0x93) /* session owner, one-shot test failure */
#define UKN_FAIL_REQUEST 1U
#define UKN_FAIL_BIND 2U
#define UKN_MEMORY _IOR('U', 0x94, struct ukn_memory)
#define UKN_EXCHANGE _IOWR('U', 0x95, struct ukn_exchange)
#define UKN_PROVIDE_EXEC _IOW('U', 0x96, struct ukn_provide_exec)
#define UKN_REGISTER_RING _IOW('U', 0x97, struct ukn_ring_config)
#define UKN_RING_WAIT _IOWR('U', 0x98, struct ukn_ring_wait)
#define UKN_WAKE_VCPU _IO('U', 0x99)
#define UKN_RING_COMMIT _IOW('U', 0x9a, __u32)
#define UKN_SET_PID1_IMAGE _IOW('U', 0x9b, struct ukn_pid1_image)
#define UKN_LAUNCH_NATIVE  _IOW('U', 0x9c, struct ukn_launch_native)
#define UKN_SPAWN_NEXT     _IOWR('U', 0x9d, struct ukn_spawn_task)
#define UKN_SPAWN_ANCHOR   _IOWR('U', 0x9e, struct ukn_spawn_task)
#define UKN_SPAWN_CHILD    _IOWR('U', 0x9f, struct ukn_spawn_task)
#define UKN_SPAWN_SETUP    _IOW('U', 0xa0, __u64)
#define UKN_SPAWN_COMPLETE _IOW('U', 0xa1, struct ukn_spawn_done)
#define UKN_SET_ROOTFS      _IOW('U', 0xa2, struct ukn_rootfs)
#define UKN_STAGE_MMAP      _IOW('U', 0xa3, struct ukn_stage_mmap)
#define UKN_STAGE_RING      _IOW('U', 0xa8, struct ukn_stage_ring)
#define UKN_SET_KWBOX_IMAGE _IOW('U', 0xa4, struct ukn_pid1_image)
#define UKN_STAGE_MEMFD     _IOWR('U', 0xa5, struct ukn_stage_memfd)
/* One additional shared library search directory for native processes.
 * The owner passes a directory FD, never a host path from guest memory.
 */
struct ukn_native_lib {
    __s32 dir_fd; /* -1 excludes target from automatic host library lookup */
    __u32 reserved;
    __u64 target; /* absolute directory name in the native loader's view */
};
#define UKN_ADD_NATIVE_LIB _IOW('U', 0xa7, struct ukn_native_lib)
#define UKN_OPEN_LIBRARY 1 /* open request result: matched a registered library */

/* Deprecated ioctl numbers 0x81, 0x83, 0x85, 0x87, 0x88, 0x8c must not be reused. */
#define UKN_STOP       _IO('U', 0x82)
#define UKN_BIND_SLOT  _IOW('U', 0x84, struct ukn_bind)
#define UKN_SLOT_STATE _IOWR('U', 0x86, __u32) /* slot -> free (0), bound (1), exec (2) */
#define UKN_STAGE_EXEC _IOW('U', 0x8a, struct ukn_stage_exec)
#define UKN_SIGNAL     _IOW('U', 0x8e, struct ukn_signal)

struct ukn_provide_exec {
    __u64 task, id;
    __u32 slot, generation;
    __s32 fd; /* >= 0: executable FD in caller process; < 0: -errno rejection */
    __u32 reserved;
};

#define UKN_SIGNAL_FORCE 1U /* SIGKILL by stable task or waiter id */
struct ukn_signal {
    __u64 task;
    __u32 sig, flags;
    __s32 sender_pid;
    __u32 reserved;
};

struct ukn_bind {
    __u32 slot, generation, streams;
    __s32 image_fd;
};

#define UKN_STREAM(fd) (1U << (fd)) /* Guest FD 0, 1 or 2 is open */
#define UKN_STREAMS_MASK (UKN_STREAM(0) | UKN_STREAM(1) | UKN_STREAM(2))

#define UKN_X86_64  1U
#define UKN_AARCH64 2U
#define UKN_DATA_SIZE 65536U
#define UKN_PAGE_SIZE 4096U
#define UKN_SLOT_SIZE (UKN_PAGE_SIZE + UKN_DATA_SIZE)
#define UKN_WINDOW_SIZE UKN_SLOT_SIZE
#define UKN_IRQ 17U
#define UKN_EXIT_GROUP 1U /* UKN_EXIT.nr: result is the group exit code */

/* Only canonical interpreter names for the executable's ABI. Ordinary
 * shared objects cannot be selected as a program interpreter. */
static inline int ukn_interpreter(unsigned int arch, const char *path)
{
    if (arch == UKN_X86_64)
        return !strcmp(path, "/lib64/ld-linux-x86-64.so.2") ||
               !strcmp(path, "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2") ||
               !strcmp(path, "/lib/ld-musl-x86_64.so.1");
    if (arch == UKN_AARCH64)
        return !strcmp(path, "/lib/ld-linux-aarch64.so.1") ||
               !strcmp(path, "/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1") ||
               !strcmp(path, "/lib/ld-musl-aarch64.so.1");
    return 0;
}

/* Accept a shared object basename ending in .so or .so.N[.N...]. */
static inline int ukn_shared_object(const char *name)
{
    const char *so = strstr(name, ".so");

    if (!so || so == name)
        return 0;
    for (so += 3; *so; ) {
        if (*so++ != '.' || *so < '0' || *so > '9')
            return 0;
        while (*so >= '0' && *so <= '9')
            so++;
    }
    return 1;
}

/* The Guest checks the requested name. The Host repeats this check on
 * both its immutable snapshot and the resolved, pinned file. Restrict
 * search to the system library directories, never the caller's cwd. */
static inline int ukn_runtime_path(unsigned int arch, const char *path)
{
    const char *gnu, *musl;

    if (arch != UKN_X86_64 && arch != UKN_AARCH64)
        return 0;
    if (!strcmp(path, "/etc/ld.so.cache") || ukn_interpreter(arch, path))
        return 1;
    if (!strncmp(path, "/usr/", 5))
        path += 4;
    if (!strncmp(path, "/lib/", 5))
        path += 5;
    else if (!strncmp(path, "/lib64/", 7))
        path += 7;
    else
        return 0;
    gnu = arch == UKN_X86_64 ? "x86_64-linux-gnu/" : "aarch64-linux-gnu/";
    musl = arch == UKN_X86_64 ? "x86_64-linux-musl/" : "aarch64-linux-musl/";
    if (!strncmp(path, gnu, strlen(gnu)))
        path += strlen(gnu);
    else if (!strncmp(path, musl, strlen(musl)))
        path += strlen(musl);
    if (strchr(path, '/'))
        return 0;
    if (!strcmp(path, arch == UKN_X86_64 ? "ld-linux-x86-64.so.2" : "ld-linux-aarch64.so.1"))
        return 1;
    return !strncmp(path, "lib", 3) && ukn_shared_object(path + 3);
}

enum ukn_event {
    UKN_EXEC = 1, UKN_SYSCALL, UKN_COPIED, UKN_EXIT,
    UKN_LAUNCH_FAILED, /* runtime only, no binding, result = -errno */
    UKN_CREATE_TASK,   /* child slot, result = Host TID */
    UKN_HOST_RESULT,   /* parent slot, result = Host syscall return value */
    UKN_CANCEL_SYSCALL, /* notification, result = interrupted request id */
    UKN_FAULT,          /* req.map_id, result = absolute file byte offset */
    UKN_DROP_MAP,       /* asynchronous, result = map token, no task */
    UKN_STAGED,         /* runtime only, same task and id, result = 0 or -errno */
    UKN_EMU_WAIT,       /* child installed the waiter, nr = exec syscall, result = 0 */
    UKN_RESOLVE_EXEC,   /* nr = Guest FD to validate (:rx) and provide via UKN_PROVIDE_EXEC */
};

/* Guest -> runtime. The packed bytes contain argc then envc NUL-terminated
 * strings in order, without native pointers or a trailing sentinel. */
#define UKN_ARG_MAX (2U * 1024 * 1024)
#define UKN_EXEC_LAUNCH  1U
#define UKN_EXEC_REPLACE 2U
#define UKN_EXEC_RESOLVE 3U
struct ukn_exec {
    __u64 token, strings_gpa;
    __u32 slot, generation, argc, envc, bytes, kind;
    union {
        struct {
            __u32 streams, target_pid;     /* Guest task_tgid_vnr(current) */
            __u64 blocked, ignored;        /* Linux signal bitmaps for the initial launcher */
            __u64 guest_pidns_id;          /* Guest task_active_pid_ns(current)->ns.inum */
        } launch;
        struct {
            __u64 task, id;
            __u32 arch, nr;
        } replace;
    };
};

/* For execve and execveat, SYSCALL.result is the total input length, or
 * -errno. The first UKN_DATA_SIZE bytes start with this header followed by
 * the pathname (including NUL) and packed argument/environment strings.
 * Each EXEC_MORE asks for the next chunk of the original snapshot. */
struct ukn_exec_input {
    __s32 dirfd;
    __u32 flags, path_bytes, argc, envc, bytes;
    __u64 blocked, ignored; /* preserved across a return to emulation */
};

/* Runtime -> module, only for the matching outstanding request. Both
 * fd and strings are in the session owner's context. The ioctl captures
 * the authorized file and the final strings after Guest shebang handling. */
struct ukn_stage_exec {
    __u64 task, id, strings;
    __u32 slot, generation, fd, argc, envc, bytes;
};

/* EXEC, CREATE_TASK and EXIT are notifications. EXIT carries Linux wait status.
 * For fork/vfork/clone/clone3, SYSCALL.result is the validated legacy
 * clone flags (including the exit signal) or -errno. For kill targeting
 * a waiting child, result is the stable task ID, args[0] target slot,
 * args[1] the signal and args[2] target generation.
 * For vector I/O it is the byte capacity of the captured iovecs or -errno.
 * Open calls report 0 on valid snapshot (or -errno) and carry prefix + path
 * length (including NUL) in input_len. openat2 prefixes a 24-byte open_how.
 * Other path calls place names at 0 and PATH_MAX in argument order and
 * utimensat places two optional timespecs at 2 * PATH_MAX. NULL is
 * indicated by a zero argument. For copy_file_range and splice the first
 * two s64 values are offsets for arguments 1 and 3, in that order.
 * For splice, positive result bits 0 and 1 flag unreadable input and
 * output offsets respectively, so the Guest can check pipe offsets first.
 * For sendfile the first s64 is the optional input offset (argument 2).
 * F_GETLK/F_SETLK/F_SETLKW carry the LP64 struct flock. A successful
 * F_GETLK returns the same layout in argument 2.
 * capget and capset input begins with the guest pid (s32). capset appends
 * two Linux capability words (effective, permitted, inheritable as u32),
 * zero-extended for v1. capget returns both words. getresuid and getresgid
 * return three u32 IDs in real, effective and saved order.
 * For close, descriptor duplication and F_SETFD, 1 denotes a registered
 * runtime source descriptor. Zero denotes a Guest descriptor.
 * SYSCALL.result reports an invalid native address range before clamping.
 * COPIED reports the accessible byte count or -errno from COPY_IN or
 * CHECK_OUT. Each round trip has a fresh id. The reservation (slot,
 * generation) predates task assignment. call_id spans continuations.
 * UKN_REQ_PULL is set iff Host populated slot metadata/data for this round. */
#define UKN_REQ_PULL 1U
/* A full scalar write frame with remaining input. Keep its storage for
 * another COPY_IN if the guest completes the entire slice. */
#define UKN_REQ_MORE_INPUT 2U
struct ukn_request {
    __u64 id, task, call_id;
    __u32 slot, generation;
    __s64 result;
    __u8 type, arch, flags, pad;
    __u32 nr;
    union {
        struct {
            __u32 prepared, input_len;
        };
        __u64 map_id;
    };
};

/* Keep the socket address separate from send/receive payloads. Preserve
 * the full result length even for a caller with a smaller address buffer. */
struct ukn_sock {
    __s32 addrlen;
    __u8 addr[128];
};

/* Wait calls use a relative timeout. Only the host changes the caller's
 * signal mask. ppoll and pselect6 return the remaining interval here. */
struct ukn_wait {
    __s64 sec, nsec;
    __u32 timed, pad;
};

/* Native tasks and their host always use the same epoll_event ABI. */
struct ukn_epoll_event {
    __u32 events;
#ifndef __x86_64__
    __u32 pad;
#endif
    __u64 data;
} __attribute__((packed));

#define UKN_POLL_MAX   (UKN_DATA_SIZE / 8U)
#define UKN_SELECT_MAX 65536U
#define UKN_EPOLL_MAX  (UKN_DATA_SIZE / (unsigned int)sizeof(struct ukn_epoll_event))

static inline int ukn_poll_bytes(__u64 nfds, __u32 *bytes)
{
    if (nfds > UKN_POLL_MAX)
        return 0;
    *bytes = (__u32)nfds * 8U;
    return 1;
}

static inline int ukn_select_bytes(__s32 count, __u32 *set_bytes, __u32 *total_bytes)
{
    __u32 b;

    if (count < 0 || (__u32)count > UKN_SELECT_MAX)
        return 0;
    b = (((__u32)count + 63U) / 64U) * 8U;
    if (set_bytes)
        *set_bytes = b;
    if (total_bytes)
        *total_bytes = b * 3U;
    return 1;
}

static inline int ukn_epoll_bytes(__s32 count, __u32 user_stride,
                                  __u32 *clamped, __u32 *wire_bytes)
{
    __u32 c;

    if (count <= 0 || !user_stride || (__u32)count > 0x7fffffffU / user_stride)
        return 0;
    c = (__u32)count;
    if (c > UKN_EPOLL_MAX)
        c = UKN_EPOLL_MAX;
    if (clamped)
        *clamped = c;
    if (wire_bytes)
        *wire_bytes = c * (__u32)sizeof(struct ukn_epoll_event);
    return 1;
}

/* One message at a time, with the Guest holding the socket for the entire
 * batch. The Host keeps the original iovecs private. A missing msg_name
 * has addrlen -1. size is the total iovec capacity, result the return
 * length (possibly larger with MSG_TRUNC), copied the actual output. */
struct ukn_msg {
    struct ukn_wait timeout;
    __u64 size;
    __s64 result;
    __u32 flags, copied, control_len;
    __s32 addrlen;
    __u8 addr[128], control[2048];
};

/* Direct user-buffer slice transfer [offset, offset + len) of a slot
 * between kernel private storage and user buffer addr.
 * Invariant: len <= UKN_DATA_SIZE and offset + len <= UKN_SLOT_SIZE. */
#define UKN_PULL 1U /* Host request -> Guest */
#define UKN_PUSH 2U /* Guest -> Host request */
struct ukn_transfer {
    __u64 id, task, call_id;
    __u64 addr;
    __u32 slot, generation, direction, offset;
    __u32 len, reserved;
};

struct ukn_slot {
    __u64 args[6];
    union {
        struct ukn_sock sock;
        struct ukn_wait wait;
        struct ukn_msg msg;
        struct ukn_config config;
    };
    __u8 reserved[UKN_PAGE_SIZE - 6 * 8 - sizeof(struct ukn_msg)];
    __u8 data[UKN_DATA_SIZE];
};

/* Prepared scalar calls use only the arguments and socket address.
 * Include the same prefix on both sides, including on short receives. */
static inline unsigned int ukn_metadata_size(const struct ukn_request *req)
{
    return req->prepared ? __builtin_offsetof(struct ukn_slot, sock) + sizeof(struct ukn_sock) :
                           __builtin_offsetof(struct ukn_slot, reserved);
}

enum ukn_action {
    UKN_RETURN = 1, UKN_COPY_IN, UKN_CHECK_OUT,
    UKN_CONTINUE_REPORT, /* clone: arg = child slot. File lifecycle: arg = 0. */
    UKN_INSTALL_FD, /* reserve Guest placeholder(s) and report number(s) before publication */
    UKN_COPY_ADDR, /* accept: write back the peer address before publishing its FD */
    UKN_MSG_IN,  /* arg = index. HOST_RESULT supplies accessible bytes or -errno */
    UKN_MSG_OUT, /* arg = index. HOST_RESULT confirms writeback or gives -errno */
    UKN_PAIR_OUT, /* HOST_RESULT confirms socketpair/pipe numbers or gives -errno */
    UKN_EXEC_MORE, /* result = byte offset. HOST_RESULT gives the next chunk length. */
    UKN_SWITCH_EMU, /* Request Host confirmation to switch from Native to EMU. */
    UKN_DELEGATE_SESSION, /* Approve UKN_CREATE and delegate real Host session FD */
    /* Scalar read/pread64: copy one full slot to the caller and check the
     * next slice. COPIED reports the next accessible length (possibly 0),
     * or -EFAULT if the preceding copy itself failed. RETURN ends the read
     * with the final slice, and the host adds the completed prefix. */
    UKN_READ_MORE,
    UKN_CHECK_EMU, /* Drain exiting Host peers. HOST_RESULT returns 0 or -errno. */
};

/* COPY_IN reads len bytes from args[arg] into slot.data. CHECK_OUT faults
 * in the destination without modifying it. RETURN copies len bytes back
 * to args[arg] first, then returns result. Vector I/O uses arg 1 and the
 * saved segments in order. Stat and ioctl output use RETURN directly.
 * File mmap returns a positive token and arg = 1 for a noexec mapping.
 * FAULT transfers a single page to the nested request's private buffer.
 * EMU_WAIT returns the final Linux wait status of the emulated group. */
struct ukn_response {
    __u64 id;
    __s64 result;
    __u32 action, arg, len, slot;
    __u32 generation; /* child reservation for clone, zero otherwise */
    __u8 self_signal; /* UKN_RETURN only: signal for the calling Host thread */
    __u8 reserved[3];
};

/* Combined reply + push + recv + inline-pull ioctl (ABI v9). */
#define UKN_EX_REPLY       (1U << 0)
#define UKN_EX_RECV        (1U << 1)
#define UKN_EX_NONBLOCK    (1U << 2)
#define UKN_EX_PUSH_DATA   (1U << 3)
#define UKN_EX_PULL_INLINE (1U << 4)
#define UKN_EX_FLAGS_MASK  (UKN_EX_REPLY | UKN_EX_RECV | UKN_EX_NONBLOCK | \
                            UKN_EX_PUSH_DATA | UKN_EX_PULL_INLINE)

#define UKN_EX_GOT_REQ     (1U << 0)
#define UKN_EX_PULLED      (1U << 1)
#define UKN_EX_STOPPED     (1U << 2)

struct ukn_exchange {
    __u32 flags, out_flags;
    struct ukn_response resp;
    __u64 push_addr;
    __u32 push_offset, push_len;
    struct ukn_request req;
    __u64 pull_addr;
    __u32 pull_cap, pull_offset, pull_len, reserved;
};

/* Guest -> Runtime yield argument for UK_YIELD_NATIVE_REPLY. */
#define UKN_REPLY_DEFER      (1U << 0)
#define UKN_REPLY_POOL_VALID (1U << 1)
#define UKN_REPLY_POOL_SHIFT 8U
#define UKN_REPLY_POOL_MASK  0xffU

/* Special a2 flags for UK_YIELD_NATIVE_TAKE_FRAME when a1 is not a copy GPA. */
#define UKN_TAKE_ZERO_COPY   (1U << 30)
#define UKN_TAKE_RELEASE     (1U << 31)

struct ukn_reply_arg {
    struct ukn_response resp;
    __u64 task, call_id;
    __u64 push_gpa;
    __u32 generation, push_offset, push_len, flags;
};

/* Arena shared lock-free ring (Stage 2: zero transport-thread hot path). */
#define UKN_RING_VERSION      1U
#define UKN_RING_SLOTS        8U
#define UKN_RING_SQ_SIZE      16U
#define UKN_RING_SQ_MASK      (UKN_RING_SQ_SIZE - 1U)
#define UKN_RING_TOTAL_SIZE   (UKN_PAGE_SIZE + UKN_RING_SLOTS * UKN_SLOT_SIZE)

#define UKN_RING_F_STOPPED    (1U << 0)

#define UKN_RSLOT_FREE        0U
#define UKN_RSLOT_GUEST_READY 1U
#define UKN_RSLOT_GUEST_BUSY  2U
#define UKN_RSLOT_REPLY_READY 3U

struct ukn_ring_slot_meta {
    __u32 state;
    __u32 pull_off;
    __u32 pull_len;
    __u32 push_off;
    __u32 push_len;
    __u32 app_sleeping;
    __u64 req_id;
    struct ukn_request req;   /* 56 B */
    struct ukn_response resp; /* 40 B */
}; /* 128 B */

struct ukn_ring_ctrl {
    __u32 version;
    __u32 flags;
    __u32 sq_head;
    __u32 sq_tail;
    __u32 vcpu_sleeping;
    __u32 legacy_pending;
    __u32 poll_ns;            /* Stage 3 adaptive halt_poll hint */
    __u32 reserved[9];
    __u32 sq_ring[UKN_RING_SQ_SIZE];
    struct ukn_ring_slot_meta slots[UKN_RING_SLOTS];
}; /* fits inside 1 page (UKN_PAGE_SIZE) */

struct ukn_ring_config {
    __u64 ring_addr;
    __u64 ring_bytes;
    __u64 irq_word_addr;
    __u32 irq_mask;
    __u32 flags;
};

#define UKN_RWAIT_RING_SQ     (1U << 0)
#define UKN_RWAIT_IRQ         (1U << 1)
#define UKN_RWAIT_STOPPED     (1U << 2)

struct ukn_ring_wait {
    __s64 timeout_ns;
    __u32 out_flags;
    __u32 reserved;
};

/* Flat Level-1 PIDNS + U0 Spawner protocol (ABI v13). */
#define UKN_SETUP_PID1_FD  (~0ULL)
#define UKN_PID1_MAGIC     0x554B5031U /* "UKP1" */

struct ukn_pid1_image {
    __u64 addr;
    __u32 len, reserved;
};

struct ukn_launch_native {
    __u64 guest_pidns_id, strings;
    __u64 blocked, ignored;
    __u32 slot, generation, streams, target_pid;
    __u32 argc, envc, bytes;
    __s32 exe_fd;
};

#define UKN_SPAWN_OP_ANCHOR    1U
#define UKN_SPAWN_OP_CHILD     2U
#define UKN_SPAWN_OP_TAKEOVER  3U
#define UKN_SPAWN_OP_REAP      4U

#define UKN_SPAWN_F_NEW_PIDNS  (1U << 0) /* target_pid == 1 creates new Level-1 pidns */

struct ukn_spawn_task {
    __u64 work_id, pns_id;
    __u64 blocked, ignored;
    __u64 strings_buf;
    __u32 strings_cap;
    __u32 op, target_pid, argc, envc, bytes;
    __s32 exe_fd;
    __s32 reap_pid;
    __u32 flags, reserved;
};

struct ukn_spawn_done {
    __u64 work_id;
    __s32 error;
    __u32 reserved;
};

/* Native-Only rootfs isolation & zero-fault kwfilefs mmap backing (ABI v14). */
#define UKN_ROOTFS_F_RDONLY      (1U << 1)
#define UKN_TOKEN_KWBOX          (~0ULL)
#define UKN_LAUNCH_KWBOX         (-2)
#define UKN_MEMFD_MAX_SIZE       (64U * 1024U * 1024U)
#define UKN_MEMFD_HANDLE_BASE    0x40000000U
#define UKN_MEMFD_MAX_SLOTS      64U
#define UKN_MEMFD_F_DROP         (1U << 0)

struct ukn_stage_memfd {
    __u64 addr;
    __u32 len, flags;
    __u32 handle, reserved;
};

struct ukn_rootfs {
    __s32 dir_fd;
    __u32 flags;
};

#define UKN_MMAP_F_NOEXEC      (1U << 0)
#define UKN_MMAP_F_HOST_BACKED (1U << 1)
#define UKN_MMAP_F_SHARED_WRITE (1U << 2) /* staging only, requires an existing O_RDWR handle */
#define UKN_MMAP_F_RING         (1U << 3)
#define UKN_MMAP_F_PAGES        (1U << 4) /* linear queue or array data */
#define UKN_MMAP_F_UMEM         (1U << 5) /* linear /dev/kwumem extent */
#define UKN_MMAP_F_USER_PRODUCER (1U << 6) /* reverse write permissions for UKN_MMAP_F_RING */
#define UKN_MMAP_F_LINEAR       (UKN_MMAP_F_PAGES | UKN_MMAP_F_UMEM)

/* For XDP_UMEM_REG the host replaces the address with the mapping
 * token and stores this byte offset in ukn_sock.addr.
 */
struct ukn_umem_range {
    __u64 offset;
};

struct ukn_stage_ring {
    __u64 task, id;
    __u32 slot, generation;
    __u64 positions;
    __u32 ring_size, flags;
};

struct ukn_stage_mmap {
    __u64 task, id;
    __u32 slot, generation;
    __s32 fd;
    __u32 flags;
};

/* Packed mount(2) payload header at slot->data[0..31], followed by NUL-terminated
 * strings (source, target, fstype, data) in order; len == 0 means NULL pointer.
 */
struct ukn_mount_hdr {
    __u64 flags;
    __u32 src_len, tgt_len, type_len, data_len;
    __u32 reserved[2];
};

/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once
#include "uk_device_req.h"

/* Wire values are independent of native errno, address families and flags. */
#define UK_SYSCALL_SOCKET 1U
#define UK_SYSCALL_FILE   2U
#define UK_IRQ_SOCK       15U
#define UK_IRQ_FILE       16U
#define UK_UDP_MAX_DATA 65536U
#define UK_SOCKET_MAX_EVENTS 64U
/* Only metadata uses inline data. Shared READ/WRITE/READDIR views
 * are limited by the signed byte count returned by native workers. */
#define UK_FILE_MAX_INLINE (UK_FILE_MAX_PATH + 1U)
#define UK_FILE_MAX_IO 0x7fffffffU
#define UK_FILE_MAX_PATH 4095U

/* Independent of native and guest O_* bit assignments. */
#define UK_FILE_DIRECTORY  0x001U
#define UK_FILE_NOFOLLOW   0x002U
#define UK_FILE_NONBLOCK   0x004U
#define UK_FILE_WRITE      0x008U
#define UK_FILE_RDWR       0x010U
#define UK_FILE_TRUNCATE   0x020U
#define UK_FILE_APPEND     0x040U
#define UK_FILE_EXCL       0x080U
#define UK_FILE_CREATE     0x100U
#define UK_FILE_SYNC       0x200U
#define UK_FILE_DSYNC      0x400U
#define UK_FILE_EACCESS    0x800U
#define UK_FILE_UPDATE_POS 0x1000U /* append must return its own end_offset */
#define UK_FILE_END_UNKNOWN 0x2000U /* written, but the end position was lost */
#define UK_FILE_NOREPLACE   0x4000U
#define UK_FILE_EXCHANGE    0x8000U
#define UK_FILE_AT_ROOT     0x10000U /* DIRECTORY completion */
#define UK_FILE_READ_ONLY   0x20000U /* export policy */

/* Windows export requests a resolved target type for SYMLINK. */
#define UK_FILE_TYPED_LINK  0x40000U
#define UK_FILE_NATIVE_EXEC 0x80000U /* OPEN completion, export permits native exec */
#define UK_FILE_LIMIT      0x100000U /* WRITE/TRUNCATE/FALLOCATE carries limit */
#define UK_FILE_LIMIT_EXCEEDED 0x200000U /* completion: Guest RLIMIT_FSIZE failed */
#define UK_FILE_RETRY_INPUT 0x400000U /* append: no write; prepare up to end_offset */

/* FALLOCATE uses offset and input_len for the byte range, with no payload. */
#define UK_FILE_PUNCH_HOLE 0x800000U /* deallocate while keeping file size */

enum uk_host_file_target_kind {
    UK_HOST_FILE_TARGET_PATH = 1,
    UK_HOST_FILE_TARGET_TOKEN = 2,
    UK_HOST_FILE_TARGET_EXPORT = 3,
    UK_HOST_FILE_TARGET_LINK_TEXT = 4 /* SYMLINK target[1], no directory token */
};

enum uk_host_file_op {
    UK_HOST_FILE_OP_OPEN = 1, UK_HOST_FILE_OP_CREATE, UK_HOST_FILE_OP_CLOSE,
    UK_HOST_FILE_OP_READ, UK_HOST_FILE_OP_WRITE, UK_HOST_FILE_OP_TRUNCATE,
    UK_HOST_FILE_OP_FSYNC, UK_HOST_FILE_OP_READDIR, UK_HOST_FILE_OP_STAT,
    UK_HOST_FILE_OP_READLINK, UK_HOST_FILE_OP_ACCESS, UK_HOST_FILE_OP_CHMOD,
    UK_HOST_FILE_OP_CHOWN, UK_HOST_FILE_OP_MKDIR, UK_HOST_FILE_OP_UNLINK,
    UK_HOST_FILE_OP_RENAME, UK_HOST_FILE_OP_CHDIR, UK_HOST_FILE_OP_GETCWD,
    UK_HOST_FILE_OP_SYMLINK, UK_HOST_FILE_OP_RING, UK_HOST_FILE_OP_CANCEL,
    UK_HOST_FILE_OP_LINK, UK_HOST_FILE_OP_STATFS, UK_HOST_FILE_OP_UTIMENS,
    UK_HOST_FILE_OP_FALLOCATE
};

#define UK_FILE_UTIME_NOW  0x3fffffffU
#define UK_FILE_UTIME_OMIT 0x3ffffffeU

struct uk_file_statfs {
    uint64_t type, bsize, blocks, bfree, bavail;
    uint64_t files, ffree, namelen, frsize, flags;
};
UK_STATIC_ASSERT(sizeof(struct uk_file_statfs) == 80, "file statfs ABI");

struct uk_file_utimens {
    int64_t atime_sec, atime_nsec;
    int64_t mtime_sec, mtime_nsec;
};
UK_STATIC_ASSERT(sizeof(struct uk_file_utimens) == 32, "file utimens ABI");

/* File records consist of a header followed by data_len valid inline bytes.
 * READ, WRITE and READDIR use the submitted buffer and return only result, with
 * data_len == 0. Append may also return end_offset and flags. */
struct uk_file_completion {
    uint64_t request_id;
    int64_t result;
    uint64_t token, end_offset;
    uint32_t data_len, flags;
};
UK_STATIC_ASSERT(sizeof(struct uk_file_completion) == 40, "file completion ABI");

/* STAT replies carry basic Linux metadata and optionally a birth time.
 * Keep the whole host identity until the kernel assigns a guest inode. */
#define UK_FILE_STAT_BASIC 0x07ffU
#define UK_FILE_STAT_BTIME 0x0800U
struct uk_file_stat {
    uint64_t dev, ino_lo, ino_hi, size, blocks;
    int64_t atime, mtime, ctime, btime;
    uint32_t atime_nsec, mtime_nsec, ctime_nsec, btime_nsec;
    uint32_t mode, uid, gid, nlink, blksize, mask;
};
UK_STATIC_ASSERT(sizeof(struct uk_file_stat) == 112, "file stat ABI");

/* READDIR returns bytes of whole records, or zero at EOF. Each header
 * precedes name_len bytes without a NUL and zero padding to 8 bytes.
 * cookie is the next position in this open directory, type is Linux DT_*.
 */
#define UK_FILE_DIR_MIN 4096U
struct uk_file_dirent {
    uint64_t cookie, dev, ino_lo, ino_hi;
    uint32_t name_len, type;
};
UK_STATIC_ASSERT(sizeof(struct uk_file_dirent) == 40, "directory entry ABI");

/* CREATE initializes asynchronously. ARM carries the interest mask. */
/* GETOPT/SETOPT use Linux optval bytes in output/input, even for integers.
 * flags and value must be zero. GETOPT returns the byte count in copied. */
#define UK_SOCKET_IN         0x0001U
#define UK_SOCKET_OUT        0x0004U
#define UK_SOCKET_ERR        0x0008U
#define UK_SOCKET_HUP        0x0010U
#define UK_SOCKET_RDHUP      0x2000U
#define UK_SOCKET_CLOSE_PENDING 1

enum uk_host_socket_op {
    UK_HOST_SOCKET_OP_CREATE = 1, UK_HOST_SOCKET_OP_ACCEPT, UK_HOST_SOCKET_OP_CLOSE,
    UK_HOST_SOCKET_OP_BIND, UK_HOST_SOCKET_OP_LISTEN, UK_HOST_SOCKET_OP_CONNECT,
    UK_HOST_SOCKET_OP_GETNAME, UK_HOST_SOCKET_OP_SHUTDOWN, UK_HOST_SOCKET_OP_SEND,
    UK_HOST_SOCKET_OP_RECV, UK_HOST_SOCKET_OP_READABLE_BYTES, UK_HOST_SOCKET_OP_GETOPT,
    UK_HOST_SOCKET_OP_SETOPT, UK_HOST_SOCKET_OP_ARM, UK_HOST_SOCKET_OP_RING
};

enum uk_host_socket_event_kind {
    UK_HOST_SOCKET_EVENT_READY = 1,
    UK_HOST_SOCKET_EVENT_CLOSE_DONE = 2,
    UK_HOST_SOCKET_EVENT_INIT = 3
};

struct uk_host_socket_event {
    uint32_t kind, mask;
    uint64_t token, seq;
    uint32_t edges, reserved;
};

/* One producer (serialized by the group lock), one guest work item.
 * head and tail are monotonically increasing modulo 2^32. Each side
 * publishes its own counter with release and reads the other with acquire.
 * armed requests a new IRQ. waiting requests a space notification from
 * the guest if the producer ran out of room. Both use store/recheck. */
#define UK_RING_CAPACITY 64U
struct uk_ring_state {
    uint32_t head, tail, waiting, armed;
};

#ifdef __KERNEL__
/* The host can run in parallel even with a UP guest. Use native atomic
 * operations, not barriers that compile away when CONFIG_SMP is off.
 * Publish the consumed prefix, arm, then recheck both the producer's
 * space request and its tail. One side must see the other's update. */
static inline bool uk_ring_release(struct uk_ring_state *state, uint32_t head)
{
	__atomic_store_n(&state->head, head, __ATOMIC_RELEASE);
	__atomic_exchange_n(&state->armed, 1, __ATOMIC_SEQ_CST);
	return __atomic_load_n(&state->waiting, __ATOMIC_ACQUIRE);
}

static inline uint32_t uk_ring_tail(const struct uk_ring_state *state)
{
	return __atomic_load_n(&state->tail, __ATOMIC_ACQUIRE);
}
#endif

struct uk_file_record {
    struct uk_file_completion reply;
    uint8_t data[UK_FILE_MAX_INLINE];
};

struct uk_file_ring {
    struct uk_ring_state state;
    struct uk_file_record entries[UK_RING_CAPACITY];
};

struct uk_socket_ring {
    struct uk_ring_state state;
    struct uk_host_socket_event entries[UK_RING_CAPACITY];
};

UK_STATIC_ASSERT(sizeof(struct uk_ring_state) == 16, "completion ring counters");
UK_STATIC_ASSERT(sizeof(struct uk_file_record) == 4136, "file ring record");
UK_STATIC_ASSERT(offsetof(struct uk_socket_ring, entries) == 16, "socket ring records");
UK_STATIC_ASSERT(offsetof(struct uk_file_ring, entries) == 16, "file ring records");

struct uk_socket_address {
    uint16_t family, port; /* port and address bytes in network byte order */
    uint32_t scope;
    uint8_t address[16];
};

struct uk_socket_args {
    struct uk_socket_address addr;
    uint32_t type, protocol, flags, option;
    int64_t value;
};

struct uk_socket_result {
    struct uk_socket_address addr;
    uint64_t token, seq;
    uint32_t mask, copied, packet_len;
    int64_t value;
};

UK_STATIC_ASSERT(sizeof(struct uk_host_socket_event) == 32, "socket event ABI");
UK_STATIC_ASSERT(sizeof(struct uk_socket_args) == 48, "socket arguments ABI");
UK_STATIC_ASSERT(sizeof(struct uk_socket_result) == 64, "socket result ABI");

/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"
#include "../iocp.h"
#include <winternl.h>
#include <winioctl.h>
#include <stdlib.h>
#include <wchar.h>
#include <string.h>

#define FILE_SHARING (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
#define DIRECTORY_ACCESS (FILE_READ_ATTRIBUTES | FILE_TRAVERSE)

static int dos_error(DWORD error)
{
    switch (error) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_DRIVE:
    case ERROR_DELETE_PENDING: return -2;
    case ERROR_INVALID_HANDLE: return -9;
    case ERROR_OUTOFMEMORY:
    case ERROR_NOT_ENOUGH_MEMORY: return -12;
    case ERROR_ACCESS_DENIED:
    case ERROR_PRIVILEGE_NOT_HELD:
    case ERROR_SHARING_VIOLATION: return -13;
    case ERROR_FILE_EXISTS:
    case ERROR_ALREADY_EXISTS: return -17;
    case ERROR_NOT_SAME_DEVICE: return -18;
    case ERROR_DIR_NOT_EMPTY: return -39;
    case ERROR_FILE_TOO_LARGE: return -27;
    case ERROR_HANDLE_DISK_FULL:
    case ERROR_DISK_FULL: return -28;
    case ERROR_DISK_QUOTA_EXCEEDED: return -122;
    case ERROR_DIRECTORY: return -20;
    case ERROR_INVALID_NAME:
    case ERROR_INVALID_PARAMETER: return -22;
    case ERROR_TOO_MANY_OPEN_FILES: return -24;
    case ERROR_WRITE_PROTECT: return -30;
    case ERROR_INSUFFICIENT_BUFFER:
    case ERROR_FILENAME_EXCED_RANGE: return -36;
    case ERROR_CANT_RESOLVE_FILENAME: return -40;
    case ERROR_NO_UNICODE_TRANSLATION: return -84;
    case ERROR_OPERATION_ABORTED: return -125;
    case ERROR_LOCK_VIOLATION: return -11;
    case ERROR_NOT_FOUND: return -2;
    case ERROR_JOURNAL_NOT_ACTIVE:
    case ERROR_JOURNAL_DELETE_IN_PROGRESS:
    case ERROR_EAS_NOT_SUPPORTED:
    case ERROR_NOT_SUPPORTED:
    case ERROR_INVALID_FUNCTION: return -95;
    default: return -5;
    }
}

static int file_error(void)
{
    return dos_error(GetLastError());
}

static bool drive_path(const WCHAR *p)
{
    return ((p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z')) &&
           p[1] == L':' && p[2] == L'\\';
}

int file_open_root(const char *source, HANDLE *out)
{
    WCHAR path[UK_FILE_MAX_INLINE];
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, source, -1, path, ARRAYSIZE(path)))
        return file_error();
    HANDLE dir = CreateFileW(path, DIRECTORY_ACCESS, FILE_SHARING,
                             NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (dir == INVALID_HANDLE_VALUE)
        return file_error();
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(dir, &info)) {
        int rc = file_error();
        CloseHandle(dir);
        return rc;
    }
    if (!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        CloseHandle(dir);
        return -20;
    }
    *out = dir;
    return 0;
}

int file_getcwd(HANDLE fd, char *path)
{
    WCHAR wide[UK_FILE_MAX_PATH + 5]; /* Four extra characters for the DOS prefix. */
    DWORD n = GetFinalPathNameByHandleW(fd, wide, UK_FILE_MAX_PATH + 5,
                                        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (!n)
        return file_error();
    if (n >= UK_FILE_MAX_PATH + 5)
        return -36;
    if (wcsncmp(wide, L"\\\\?\\", 4) || !drive_path(wide + 4))
        return -95;
    for (DWORD i = 4; i < n; ++i)
        if (wide[i] == L'\\')
            wide[i] = L'/';
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide + 4, -1,
                             path, UK_FILE_MAX_PATH + 1, NULL, NULL))
        return file_error();
    return 0;
}

int file_close(HANDLE fd)
{
    return CloseHandle(fd) ? 0 : file_error();
}

/* Reject DOS device aliases even with extensions. */
static bool device_name(const WCHAR *p, size_t n)
{
    size_t stem = 0;
    while (stem < n && p[stem] != L'.')
        ++stem;
    while (stem && p[stem - 1] == L' ')
        --stem;
    if (stem == 3)
        return !_wcsnicmp(p, L"CON", 3) || !_wcsnicmp(p, L"AUX", 3) ||
               !_wcsnicmp(p, L"NUL", 3) || !_wcsnicmp(p, L"PRN", 3);
    if (stem == 4 && (!_wcsnicmp(p, L"COM", 3) || !_wcsnicmp(p, L"LPT", 3)))
        return (p[3] >= L'0' && p[3] <= L'9') || p[3] == 0xb9 || p[3] == 0xb2 || p[3] == 0xb3;
    return (stem == 6 && (!_wcsnicmp(p, L"CONIN$", 6) || !_wcsnicmp(p, L"CLOCK$", 6))) ||
           (stem == 7 && !_wcsnicmp(p, L"CONOUT$", 7));
}

static int path_name(struct file_queue *q, const char *path, WCHAR *name, bool *trailing)
{
    (void)q;
    WCHAR *dst = name;
    WCHAR decoded[UK_FILE_MAX_PATH + 1];
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, decoded, ARRAYSIZE(decoded)))
        return file_error();
    if (wcschr(decoded, L':'))
        return -95;
    WCHAR *first = dst;
    const WCHAR *p = decoded;
    *trailing = true;
    while (*p) {
        size_t n = wcscspn(p, L"/");
        if (n && !(n == 1 && *p == L'.')) {
            if (device_name(p, n))
                return -95;
            if (dst != first)
                *dst++ = L'\\';
            memcpy(dst, p, n * sizeof(WCHAR));
            dst += n;
            *trailing = p[n] != 0;
        }
        p += n;
        if (*p)
            ++p;
    }
    *dst = 0;
    return 0;
}

/* FILE_FULL_EA_INFORMATION. Each little-endian value immediately follows
 * its NUL-terminated name and is not DWORD aligned. */
struct linux_ea {
    ULONG next;
    BYTE flags, name_len;
    USHORT value_len;
    char name[7];
    BYTE value[4], padding;
};
UK_STATIC_ASSERT(sizeof(struct linux_ea) == 20, "EA record alignment");

struct creation {
    ULONG disposition;
    bool link;
    struct linux_ea attrs[3];
};

static void put_ea(struct linux_ea *attrs, unsigned index, const char *name, uint32_t value)
{
    struct linux_ea *ea = &attrs[index];
    if (index)
        attrs[index - 1].next = sizeof(*ea);
    ea->name_len = 6;
    ea->value_len = 4;
    memcpy(ea->name, name, sizeof(ea->name));
    memcpy(ea->value, &value, sizeof(ea->value));
}

static void creation_attrs(struct creation *c, uint32_t mode, uint32_t uid, uint32_t gid)
{
    put_ea(c->attrs, 0, "$LXMOD", mode);
    put_ea(c->attrs, 1, "$LXUID", uid);
    put_ea(c->attrs, 2, "$LXGID", gid);
}

static int relative_open(HANDLE base, WCHAR *path, DWORD access, ULONG options,
                         struct creation *init, HANDLE *out)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    FARPROC open = GetProcAddress(nt, "NtCreateFile");
    FARPROC translate = GetProcAddress(nt, "RtlNtStatusToDosError");
    if (!open || !translate)
        return -95;
    NTSTATUS (NTAPI *create)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
                             PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    ULONG (NTAPI *error)(NTSTATUS);
    memcpy(&create, &open, sizeof(create));
    memcpy(&error, &translate, sizeof(error));
    USHORT length = (USHORT)(wcslen(path) * sizeof(WCHAR));
    UNICODE_STRING name = { length, length, path };
    OBJECT_ATTRIBUTES attrs;
    IO_STATUS_BLOCK iosb;
    InitializeObjectAttributes(&attrs, &name, OBJ_CASE_INSENSITIVE, base, NULL);
    bool link = init && init->link;
    NTSTATUS status = create(out, access, &attrs, &iosb, NULL, 0, link ? 0 : FILE_SHARING,
                             init ? init->disposition : FILE_OPEN, options,
                             init && !link ? init->attrs : NULL, init && !link ? sizeof(init->attrs) : 0);
    if (status == (NTSTATUS)0xc00000ba) /* STATUS_FILE_IS_A_DIRECTORY */
        return init && init->disposition == FILE_CREATE ? -17 : -21;
    return NT_SUCCESS(status) ? 0 : dos_error(error(status));
}

/* NtCreateFile does not resolve ".." against RootDirectory. Query the
 * actual directory's parent reference, never reconstruct a path from the
 * original spelling. Unsupported filesystems must fail this operation. */
static int parent_open(HANDLE base, DWORD access, HANDLE *out)
{
    HANDLE dir;
    int rc = relative_open(base, L"", DIRECTORY_ACCESS | SYNCHRONIZE,
                           FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, &dir);
    if (rc)
        return rc;
    union {
        USN_RECORD_V2 record;
        BYTE storage[sizeof(USN_RECORD_V2) + MAX_PATH * sizeof(WCHAR)];
    } data;
    DWORD bytes;
    rc = DeviceIoControl(dir, FSCTL_READ_FILE_USN_DATA, NULL, 0, &data, sizeof(data),
                         &bytes, NULL) ? 0 : file_error();
    CloseHandle(dir);
    if (rc)
        return rc;
    if (bytes < offsetof(USN_RECORD_V2, FileName) || data.record.MajorVersion != 2)
        return -95;
    FILE_ID_DESCRIPTOR id = { .dwSize = sizeof(id), .Type = FileIdType };
    id.FileId.QuadPart = (LONGLONG)data.record.ParentFileReferenceNumber;
    *out = OpenFileById(base, &id, access, FILE_SHARING, NULL, FILE_FLAG_BACKUP_SEMANTICS);
    return *out == INVALID_HANDLE_VALUE ? file_error() : 0;
}

enum open_kind { OPEN_DATA, OPEN_CHECK, OPEN_METADATA };

static int open_one(HANDLE base, WCHAR *name, DWORD access, bool nofollow,
                    bool synchronous, bool write_through, struct creation *init, HANDLE *out)
{
    if (base == HOST_FILE_INVALID)
        return -9;
    if (!wcscmp(name, L".."))
        return parent_open(base, access, out);
    /* An empty relative name reopens the object itself with the
     * requested access, including search access for fchdir. */
    ULONG options = synchronous ? FILE_SYNCHRONOUS_IO_NONALERT : 0;
    if (write_through)
        options |= FILE_WRITE_THROUGH;
    /* NOFOLLOW must inspect directory links before reporting EISDIR. */
    if (init && (!nofollow || init->disposition == FILE_CREATE))
        options |= FILE_NON_DIRECTORY_FILE;
    return relative_open(base, name, access,
                         options | (nofollow ? FILE_OPEN_REPARSE_POINT : 0), init, out);
}

static int properties(HANDLE fd, DWORD *attributes)
{
    if (GetFileType(fd) != FILE_TYPE_DISK)
        return -95;
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(fd, &info))
        return file_error();
    *attributes = info.dwFileAttributes;
    return 0;
}

/* The caller provides one reservation for the result. Each intermediate
 * directory gets its own reservation until the next handle is acquired. */
static int resolve(struct file_queue *q, HANDLE base, const char *path, DWORD access,
                   uint32_t flags, enum open_kind kind, struct creation *init,
                   HANDLE *out, bool *directory)
{
    WCHAR wide[UK_FILE_MAX_PATH + 8] = {0};
    bool trailing = false;
    int rc = path ? path_name(q, path, wide, &trailing) : 0;
    if (rc)
        return rc;
    if (init && trailing)
        return -21;
    WCHAR *name = wide;
    HANDLE current = base;
    for (;;) {
        WCHAR *next = wcschr(name, L'\\');
        if (next)
            *next++ = 0;
        uint64_t generation;
        if (next && (rc = host_reserve(q->ctx, 1, &generation)) != 0)
            break;
        /* Inspect every component by handle, never follow a reparse point. */
        bool allow_link = !next && !trailing && kind != OPEN_DATA && (flags & UK_FILE_NOFOLLOW);
        bool through = !next && (access & FILE_WRITE_DATA) &&
                       (flags & (UK_FILE_SYNC | UK_FILE_DSYNC));
        HANDLE fd;
        rc = open_one(current, name, next ? DIRECTORY_ACCESS : access, true,
                      !next && kind == OPEN_METADATA, through, next ? NULL : init, &fd);
        if (!rc) {
            DWORD attrs;
            rc = properties(fd, &attrs);
            if (!rc) {
                *directory = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
                if (!allow_link && (attrs & FILE_ATTRIBUTE_REPARSE_POINT))
                    rc = -40;
                else if (!*directory && (next || trailing || (flags & UK_FILE_DIRECTORY)))
                    rc = -20;
                else if (kind == OPEN_CHECK && !*directory && (access & FILE_WRITE_DATA) &&
                         (attrs & FILE_ATTRIBUTE_READONLY))
                    rc = -13;
            }
            if (rc)
                CloseHandle(fd);
        }
        if (rc || !next) {
            if (next)
                host_release(q->ctx, 1);
            if (!rc)
                *out = fd;
            break;
        }
        if (current != base) {
            CloseHandle(current);
            host_release(q->ctx, 1);
        }
        current = fd;
        name = next;
    }
    if (current != base) {
        CloseHandle(current);
        host_release(q->ctx, 1);
    }
    return rc;
}

static int set_length(HANDLE fd, uint64_t size)
{
    FILE_END_OF_FILE_INFO info;
    info.EndOfFile.QuadPart = (LONGLONG)size;
    return SetFileInformationByHandle(fd, FileEndOfFileInfo, &info, sizeof(info)) ?
           0 : file_error();
}

int file_same(HANDLE a, HANDLE b)
{
    FILE_ID_INFO first, second;
    if (!GetFileInformationByHandleEx(a, FileIdInfo, &first, sizeof(first)) ||
        !GetFileInformationByHandleEx(b, FileIdInfo, &second, sizeof(second)))
        return file_error();
    return memcmp(&first, &second, sizeof(first)) ? -116 : 0;
}

/* Only an authorized writable object may acquire an append handle.
 * ReOpenFile takes the original object even after its pathname changed. */
int file_verify_directory(struct file_queue *q, HANDLE root, const char *path, HANDLE dir)
{
    HANDLE fd;
    bool directory;
    int rc = resolve(q, root, path, DIRECTORY_ACCESS, UK_FILE_DIRECTORY, OPEN_DATA,
                     NULL, &fd, &directory);
    if (!rc) {
        rc = file_same(fd, dir);
        CloseHandle(fd);
    }
    return rc;
}

static int append_handle(struct file_object *o)
{
    DWORD flags = o->flags & (UK_FILE_SYNC | UK_FILE_DSYNC) ? FILE_FLAG_WRITE_THROUGH : 0;
    HANDLE fd = ReOpenFile(o->fd, GENERIC_WRITE | FILE_READ_ATTRIBUTES, FILE_SHARING, flags);
    if (fd == INVALID_HANDLE_VALUE)
        return file_error();
    int rc = file_same(o->fd, fd);
    if (rc)
        CloseHandle(fd);
    else
        o->append_fd = fd;
    return rc;
}

/* Keep the synchronous metadata reference even across unlink. Write EA
 * access is optional. A later mutation can retry using the live handle. */
static int retain_ea(struct file_object *o)
{
    const DWORD access = FILE_READ_ATTRIBUTES | FILE_READ_EA | SYNCHRONIZE;
    HANDLE fd;
    int rc = relative_open(o->fd, L"", access | FILE_WRITE_EA,
                           FILE_SYNCHRONOUS_IO_NONALERT, NULL, &fd);
    o->ea_writable = !rc;
    if (rc == -13 || rc == -30 || rc == -95)
        rc = relative_open(o->fd, L"", access, FILE_SYNCHRONOUS_IO_NONALERT, NULL, &fd);
    if (rc)
        return rc;
    rc = file_same(o->fd, fd);
    if (rc)
        CloseHandle(fd);
    else
        o->ea_fd = fd;
    return rc;
}

int file_close_extra(struct file_object *o)
{
    int rc = 0;
    if (o->append_fd != HOST_FILE_INVALID)
        rc = file_close(o->append_fd);
    if (o->ea_fd != HOST_FILE_INVALID) {
        int error = file_close(o->ea_fd);
        if (!rc)
            rc = error;
    }
    o->append_fd = o->ea_fd = HOST_FILE_INVALID;
    return rc;
}

int file_open(struct file_queue *q, HANDLE base, struct file_job *job, struct file_object *o)
{
    uint32_t flags = job->flags;
    DWORD access = FILE_GENERIC_READ;
    bool write = (flags & (UK_FILE_WRITE | UK_FILE_RDWR)) != 0;
    bool append = write && (flags & UK_FILE_APPEND);
    if (job->op == UK_HOST_FILE_OP_CHDIR) {
        flags |= UK_FILE_DIRECTORY;
        access = DIRECTORY_ACCESS;
    } else if (write) {
        access = FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES;
        if (flags & UK_FILE_RDWR)
            access |= FILE_GENERIC_READ;
    }
    struct creation init = {0};
    if (flags & UK_FILE_CREATE) {
        init.disposition = flags & UK_FILE_EXCL ? FILE_CREATE : FILE_OPEN_IF;
        creation_attrs(&init, 0100000 | job->mode, job->uid, job->gid);
    }
    uint64_t generation;
    unsigned extra = append ? 2 : 1;
    int rc = host_reserve(q->ctx, extra, &generation);
    if (rc)
        return rc;
    o->handles += extra;
    rc = resolve(q, base, job->path, access, flags, OPEN_DATA,
                 init.disposition ? &init : NULL, &o->fd, &o->directory);
    if (rc)
        return rc;
    rc = o->directory && (write || init.disposition) ? -21 : retain_ea(o);
    if (!rc && !o->directory) {
        if (append)
            rc = append_handle(o);
        if (!rc)
            rc = uk_iocp_associate(q->ctx, o->fd, UK_IOCP_FILE);
        /* Do not truncate an existing file until the open has passed
         * handle accounting, reparse-point, directory, append and IOCP checks. */
        if (!rc && (flags & UK_FILE_TRUNCATE))
            rc = set_length(o->fd, 0);
    }
    if (rc) {
        file_close_extra(o);
        CloseHandle(o->fd);
    }
    return rc;
}

int file_fsync(struct file_queue *q, struct file_object *o, bool data_only)
{
    (void)q;
    (void)data_only;
    return FlushFileBuffers(o->fd) ? 0 : file_error();
}

static int limit_growth(struct file_job *job, HANDLE fd, uint64_t size)
{
    if (!(job->flags & UK_FILE_LIMIT) || size <= job->limit)
        return 0;
    LARGE_INTEGER old;
    if (!GetFileSizeEx(fd, &old))
        return file_error();
    if (old.QuadPart >= 0 && (uint64_t)old.QuadPart < size) {
        job->result.flags |= UK_FILE_LIMIT_EXCEEDED;
        return -27;
    }
    return 0;
}

int file_truncate(struct file_queue *q, struct file_job *job,
                  HANDLE base, const char *path, uint64_t size)
{
    if (!path) {
        int rc = limit_growth(job, base, size);
        return rc ? rc : set_length(base, size);
    }
    uint64_t generation;
    int rc = host_reserve(q->ctx, 1, &generation);
    if (rc)
        return rc;
    HANDLE fd;
    bool directory;
    rc = resolve(q, base, path, FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                 0, OPEN_METADATA, NULL, &fd, &directory);
    if (!rc) {
        rc = limit_growth(job, fd, size);
        if (!rc)
            rc = directory ? -21 : set_length(fd, size);
        int error = file_close(fd);
        if (!rc)
            rc = error;
    }
    host_release(q->ctx, 1);
    return rc;
}

int file_access(struct file_queue *q, HANDLE base, const char *path,
                uint32_t flags, uint32_t mode)
{
    DWORD access = FILE_READ_ATTRIBUTES;
    if (mode & 4)
        access |= FILE_READ_DATA;
    if (mode & 2)
        access |= FILE_WRITE_DATA;
    if (mode & 1)
        access |= FILE_EXECUTE;
    uint64_t generation;
    int rc = host_reserve(q->ctx, 1, &generation);
    if (rc)
        return rc;
    HANDLE fd;
    bool directory;
    rc = resolve(q, base, path, access, flags, OPEN_CHECK, NULL, &fd, &directory);
    if (!rc)
        rc = file_close(fd);
    host_release(q->ctx, 1);
    return rc;
}

int file_read(struct file_queue *q, struct file_job *job, HANDLE fd)
{
    memset(&job->ov, 0, sizeof(job->ov));
    job->ov.Offset = (DWORD)job->offset;
    job->ov.OffsetHigh = (DWORD)(job->offset >> 32);
    if (!ReadFile(fd, job->data, job->capacity, NULL, &job->ov)) {
        DWORD error = GetLastError();
        if (error != ERROR_IO_PENDING)
            return error == ERROR_HANDLE_EOF ? 0 : dos_error(error);
    }
    /* Even synchronous success queues a packet. The slot stays pinned
     * until both submission and delivery have released their references. */
    file_submission_gate(q);
    return FILE_DEFERRED;
}

/* The worker holds o->io_lock across both calls. Other opens have their
 * own file pointers, so their writes cannot alter our end position. */
static int limit_write(struct file_job *job, HANDLE fd)
{
    if (!(job->flags & UK_FILE_LIMIT))
        return 0;
    LARGE_INTEGER size;
    uint64_t pos = job->offset;
    if (job->flags & UK_FILE_APPEND) {
        if (!GetFileSizeEx(fd, &size))
            return file_error();
        pos = size.QuadPart < 0 ? UINT64_MAX : (uint64_t)size.QuadPart;
    }
    if (pos >= job->limit) {
        job->result.flags |= UK_FILE_LIMIT_EXCEEDED;
        return -27;
    }
    uint64_t left = job->limit - pos;
    if (left < job->capacity) {
        job->capacity = (uint32_t)left;
    } else if (left > job->capacity && job->input_len > job->capacity &&
               (job->flags & UK_FILE_APPEND)) {
        job->result.flags |= UK_FILE_RETRY_INPUT;
        job->result.end_offset = pos;
        return -11;
    }
    return 0;
}

static int append_and_locate(struct file_queue *q, struct file_job *job)
{
    struct file_object *o = job->ref;
    if (o->append_fd == HOST_FILE_INVALID) {
        uint64_t generation;
        int rc = host_reserve(q->ctx, 1, &generation);
        if (rc)
            return rc;
        rc = append_handle(o);
        if (rc) {
            host_release(q->ctx, 1);
            return rc;
        }
        ++o->handles;
    }
    OVERLAPPED ov = {0};
    ov.Offset = ov.OffsetHigh = MAXDWORD;
    DWORD written;
    if (!WriteFile(o->append_fd, job->data, job->capacity, &written, &ov))
        return file_error();
    if (!written)
        return 0;
    file_append_gate(q, job);
    LARGE_INTEGER zero = {0}, end;
    if (!SetFilePointerEx(o->append_fd, zero, &end, FILE_CURRENT) || end.QuadPart < written)
        job->result.flags = UK_FILE_END_UNKNOWN;
    else
        job->result.end_offset = (uint64_t)end.QuadPart;
    return (int)written;
}

int file_write(struct file_queue *q, struct file_job *job, HANDLE fd)
{
    int limited = limit_write(job, fd);
    if (limited)
        return limited;
    if ((job->flags & (UK_FILE_SYNC | UK_FILE_DSYNC)) &&
        !(job->ref->flags & (UK_FILE_SYNC | UK_FILE_DSYNC)))
        return -95; /* Cannot enable write-through on an existing open. */
    if (job->flags & UK_FILE_UPDATE_POS)
        return append_and_locate(q, job);
    uint64_t offset = job->flags & UK_FILE_APPEND ? UINT64_MAX : job->offset;
    memset(&job->ov, 0, sizeof(job->ov));
    job->ov.Offset = (DWORD)offset;
    job->ov.OffsetHigh = (DWORD)(offset >> 32);
    if (!WriteFile(fd, job->data, job->capacity, NULL, &job->ov)) {
        DWORD error = GetLastError();
        if (error != ERROR_IO_PENDING)
            return dos_error(error);
    }
    file_submission_gate(q);
    return FILE_DEFERRED;
}

int file_cancel_io(struct file_queue *q, struct file_job *job)
{
    (void)q;
    return CancelIoEx(job->ref->fd, &job->ov) ? 0 : file_error();
}

static int nt_error(NTSTATUS status)
{
    FARPROC proc = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlNtStatusToDosError");
    if (!proc)
        return -5;
    ULONG (NTAPI *translate)(NTSTATUS);
    memcpy(&translate, &proc, sizeof(translate));
    return dos_error(translate(status));
}

static int io_result(const OVERLAPPED_ENTRY *entry)
{
    NTSTATUS status = (NTSTATUS)entry->Internal;
    if (NT_SUCCESS(status))
        return entry->dwNumberOfBytesTransferred <= UK_FILE_MAX_IO ?
               (int)entry->dwNumberOfBytesTransferred : -5;
    if (status == (NTSTATUS)0xc0000011) /* STATUS_END_OF_FILE */
        return 0;
    return nt_error(status);
}

bool uk_iocp_file_packet(struct file_queue *q, const OVERLAPPED_ENTRY *entry)
{
    if (!q)
        return false;
    for (unsigned c = 0; c < FILE_MAX_CHUNKS; ++c) {
        struct file_job *chunk = q->slot_chunks[c];
        if (!chunk)
            break;
        for (unsigned i = 0; i < FILE_CHUNK_SLOTS; ++i) {
            if (entry->lpOverlapped == &chunk[i].ov) {
                file_complete(q, &chunk[i], io_result(entry));
                return true;
            }
        }
    }
    return false;
}

/* Metadata handles are synchronous and never associated with the port.
 * NtQueryEaFile has no event argument to suppress an IOCP packet. A token
 * reopens the referenced object itself, even after a rename. */
static int metadata_open(struct file_queue *q, HANDLE base, const char *path,
                         uint32_t flags, DWORD access, HANDLE *out)
{
    uint64_t generation;
    int rc = host_reserve(q->ctx, 1, &generation);
    if (rc)
        return rc;
    bool directory;
    rc = resolve(q, base, path, access | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                 flags, OPEN_METADATA, NULL, out, &directory);
    if (rc)
        host_release(q->ctx, 1);
    return rc;
}

static int metadata_close(struct file_queue *q, HANDLE fd, int rc)
{
    int error = file_close(fd);
    host_release(q->ctx, 1);
    return rc < 0 || !error ? rc : error;
}

/* Offsets in a reparse record are byte offsets relative to PathBuffer.
 * A junction may supply only the NT substitute name. */
static int link_text(HANDLE fd, char *out, uint32_t capacity)
{
    struct {
        DWORD tag;
        USHORT length, reserved;
        USHORT substitute, substitute_len, print, print_len;
        WCHAR names[MAXIMUM_REPARSE_DATA_BUFFER_SIZE / sizeof(WCHAR)];
    } record;
    DWORD bytes;
    if (!DeviceIoControl(fd, FSCTL_GET_REPARSE_POINT, NULL, 0, &record,
                         sizeof(record), &bytes, NULL))
        return GetLastError() == ERROR_NOT_A_REPARSE_POINT ? -22 : file_error();
    if (bytes < 16 || record.length != bytes - 8)
        return -5;
    if (record.tag != IO_REPARSE_TAG_MOUNT_POINT && record.tag != IO_REPARSE_TAG_SYMLINK)
        return -95;
    unsigned extra = record.tag == IO_REPARSE_TAG_SYMLINK ? 4 : 0; /* Flags */
    unsigned offset = record.print_len ? record.print : record.substitute;
    unsigned length = record.print_len ? record.print_len : record.substitute_len;
    if (!length || (offset | length) & 1 || 16 + extra + offset + length > bytes)
        return -5;
    WCHAR *name = record.names + (extra + offset) / sizeof(WCHAR);
    unsigned count = length / sizeof(WCHAR);
    if (count >= 4 && (!wcsncmp(name, L"\\??\\", 4) || !wcsncmp(name, L"\\\\?\\", 4))) {
        name += 4;
        count -= 4;
    }
    for (unsigned i = 0; i < count; ++i) {
        if (!name[i])
            return -5;
        if (name[i] == L'\\')
            name[i] = L'/';
    }
    char utf8[sizeof(record.names) / sizeof(WCHAR) * 3];
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name, (int)count,
                                utf8, sizeof(utf8), NULL, NULL);
    if (!n)
        return file_error();
    if (!out)
        return n;
    if ((unsigned)n > capacity)
        n = (int)capacity;
    memcpy(out, utf8, (size_t)n);
    return n;
}

int file_readlink(struct file_queue *q, HANDLE base, const char *path,
                  char *out, uint32_t capacity)
{
    HANDLE fd;
    int rc = metadata_open(q, base, path, UK_FILE_NOFOLLOW, 0, &fd);
    return rc ? rc : metadata_close(q, fd, link_text(fd, out, capacity));
}

/* The three DrvFS fields may exist independently. Request only these
 * names, so unrelated EAs do not need to fit in our response buffer. */
static int linux_attributes(HANDLE fd, struct uk_file_stat *out)
{
    struct ea_name {
        ULONG next;
        UCHAR len;
        char name[7];
    } names[] = {
        {sizeof(struct ea_name), 6, "$LXMOD"},
        {sizeof(struct ea_name), 6, "$LXUID"},
        {0, 6, "$LXGID"}
    };
    NTSTATUS (NTAPI *query)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, BOOLEAN,
                            PVOID, ULONG, PULONG, BOOLEAN);
    FARPROC proc = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryEaFile");
    if (!proc)
        return -95;
    memcpy(&query, &proc, sizeof(query));
    union { ULONG align; BYTE data[128]; } buffer;
    IO_STATUS_BLOCK io;
    NTSTATUS status = query(fd, &io, buffer.data, sizeof(buffer.data), FALSE,
                            names, sizeof(names), NULL, TRUE);
    if (status == (NTSTATUS)0xc0000052 || /* STATUS_NO_EAS_ON_FILE */
        status == (NTSTATUS)0xc000004f)   /* STATUS_EAS_NOT_SUPPORTED */
        return 0;
    if (!NT_SUCCESS(status))
        return status == (NTSTATUS)0xc0000022 ? -13 : -5;
    if (io.Information > sizeof(buffer.data))
        return -5;
    size_t remaining = io.Information;
    BYTE *p = buffer.data;
    unsigned seen = 0;
    for (;;) {
        /* FILE_FULL_EA_INFORMATION: NextEntryOffset, flags, name length,
         * value length, NUL-terminated name and an unaligned value. */
        if (remaining < 15 || p[5] != 6 || p[14])
            return -5;
        ULONG next;
        USHORT len;
        memcpy(&next, p, sizeof(next));
        memcpy(&len, p + 6, sizeof(len));
        if ((len && len != 4) || 15U + len > remaining)
            return -5;
        unsigned field = 0;
        while (field < ARRAYSIZE(names) && memcmp(p + 8, names[field].name, 6))
            ++field;
        if (field == ARRAYSIZE(names) || (seen & (1U << field)))
            return -5;
        seen |= 1U << field;
        if (len) {
            uint32_t value;
            memcpy(&value, p + 15, sizeof(value));
            if (field == 0) {
                if ((value & ~07777U) != (out->mode & ~07777U))
                    return -5;
                out->mode = value;
            } else if (field == 1) {
                out->uid = value;
            } else {
                out->gid = value;
            }
        }
        if (!next)
            return 0;
        if (next % 4 || next < 15U + len || next >= remaining)
            return -5;
        p += next;
        remaining -= next;
    }
}

static int64_t unix_time(LARGE_INTEGER time, uint32_t *nsec)
{
    *nsec = (uint32_t)(time.QuadPart % 10000000) * 100;
    return time.QuadPart / 10000000 - 11644473600LL;
}

static int stat_info(HANDLE fd, HANDLE original, struct uk_file_stat *out)
{
    FILE_ID_INFO id;
    if (!GetFileInformationByHandleEx(fd, FileIdInfo, &id, sizeof(id)))
        return file_error();
    if (original != HOST_FILE_INVALID) {
        FILE_ID_INFO old;
        if (!GetFileInformationByHandleEx(original, FileIdInfo, &old, sizeof(old)))
            return file_error();
        if (memcmp(&old, &id, sizeof(id)))
            return -116;
    }
    FILE_STAT_INFORMATION info;
    IO_STATUS_BLOCK io;
    NTSTATUS (NTAPI *query)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS);
    FARPROC proc = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationFile");
    if (!proc)
        return -95;
    memcpy(&query, &proc, sizeof(query));
    /* FileStatInformation exposes effective rights without opening the
     * file for write or delete, which could violate another user's share. */
    if (!NT_SUCCESS(query(fd, &io, &info, sizeof(info), (FILE_INFORMATION_CLASS)68)))
        return -5;
    bool directory = (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    *out = (struct uk_file_stat){
        .dev = id.VolumeSerialNumber, .nlink = info.NumberOfLinks,
        .size = (uint64_t)info.EndOfFile.QuadPart,
        .blocks = ((uint64_t)info.AllocationSize.QuadPart + 511) / 512,
        .blksize = 4096, .mask = UK_FILE_STAT_BASIC | UK_FILE_STAT_BTIME,
        .uid = 65534, .gid = 65534, .mode = directory ? 0040000 : 0100000
    };
    memcpy(&out->ino_lo, id.FileId.Identifier, 8);
    memcpy(&out->ino_hi, id.FileId.Identifier + 8, 8);
    out->atime = unix_time(info.LastAccessTime, &out->atime_nsec);
    out->mtime = unix_time(info.LastWriteTime, &out->mtime_nsec);
    out->ctime = unix_time(info.ChangeTime, &out->ctime_nsec);
    out->btime = unix_time(info.CreationTime, &out->btime_nsec);
    if (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        int bytes = link_text(fd, NULL, 0);
        if (bytes < 0)
            return bytes;
        out->mode = 0120000;
        out->size = (uint64_t)bytes;
    }
    if (info.EffectiveAccess & FILE_READ_DATA)
        out->mode |= 0444;
    if ((info.EffectiveAccess & FILE_WRITE_DATA) &&
        (directory || !(info.FileAttributes & FILE_ATTRIBUTE_READONLY)))
        out->mode |= 0222;
    if (info.EffectiveAccess & FILE_EXECUTE)
        out->mode |= 0111;
    return linux_attributes(fd, out);
}

int file_stat(struct file_queue *q, struct file_export *exp, HANDLE base,
              const char *path, uint32_t flags, struct uk_file_stat *out,
              struct file_object *o)
{
    (void)exp;
    if (o)
        return stat_info(o->ea_fd, base, out);
    HANDLE fd;
    int rc = metadata_open(q, base, path, flags, FILE_READ_EA, &fd);
    if (rc)
        return rc;
    return metadata_close(q, fd, stat_info(fd, path ? HOST_FILE_INVALID : base, out));
}

static int write_attributes(HANDLE fd, struct linux_ea *attrs, unsigned count)
{
    if (!count)
        return 0;
    NTSTATUS (NTAPI *set)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG);
    FARPROC proc = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetEaFile");
    if (!proc)
        return -95;
    memcpy(&set, &proc, sizeof(set));
    IO_STATUS_BLOCK io;
    NTSTATUS status = set(fd, &io, attrs, (ULONG)(count * sizeof(*attrs)));
    return NT_SUCCESS(status) ? 0 : nt_error(status);
}

static int update_attributes(HANDLE fd, HANDLE original, const struct file_job *job)
{
    struct uk_file_stat info;
    int rc = stat_info(fd, original, &info);
    if (rc)
        return rc;
    struct linux_ea attrs[3] = {0};
    unsigned count = 0;
    uint32_t type = info.mode & ~07777U;
    if (job->op == UK_HOST_FILE_OP_CHMOD) {
        put_ea(attrs, count++, "$LXMOD", type | job->mode);
    } else {
        if (job->uid != UINT32_MAX)
            put_ea(attrs, count++, "$LXUID", job->uid);
        if (job->gid != UINT32_MAX)
            put_ea(attrs, count++, "$LXGID", job->gid);
        /* Linux preserves non-executable group-ID bits on chown. */
        uint32_t clear = 04000U | ((info.mode & 0010U) ? 02000U : 0U);
        if (type == 0100000 && (info.mode & clear))
            put_ea(attrs, count++, "$LXMOD", info.mode & ~clear);
    }
    return write_attributes(fd, attrs, count);
}

int file_setattr(struct file_queue *q, HANDLE base, struct file_job *job)
{
    struct file_object *o = job->path ? NULL : job->ref;
    bool retained = o && o->ea_writable;
    HANDLE fd;
    if (retained) {
        fd = o->ea_fd;
    } else {
        int rc = metadata_open(q, base, job->path, job->flags,
                               FILE_READ_EA | FILE_WRITE_EA, &fd);
        if (rc)
            return rc;
    }
    /* Serialize read/modify/write across independent opens, hard links
     * and VMs. Hash collisions only serialize unrelated worker calls. */
    static SRWLOCK locks[64];
    FILE_ID_INFO id;
    int rc;
    if (!GetFileInformationByHandleEx(fd, FileIdInfo, &id, sizeof(id))) {
        rc = file_error();
    } else {
        uint64_t hash = id.VolumeSerialNumber;
        for (unsigned i = 0; i < sizeof(id.FileId.Identifier); ++i)
            hash = hash * 33U + id.FileId.Identifier[i];
        SRWLOCK *lock = &locks[hash % ARRAYSIZE(locks)];
        AcquireSRWLockExclusive(lock);
        rc = update_attributes(fd, job->path ? HOST_FILE_INVALID : base, job);
        ReleaseSRWLockExclusive(lock);
    }
    return retained ? rc : metadata_close(q, fd, rc);
}

/* Namespace mutations act on the final name itself. Keep a trailing
 * slash as a directory requirement without following a final link, and
 * reject "." and ".." before the ordinary path parser can fold them. */
struct mutation_name {
    char path[UK_FILE_MAX_PATH + 1];
    char *leaf;
    bool trailing;
};

static int final_name(const char *path, uint32_t op, struct mutation_name *name)
{
    size_t n = strlen(path);
    while (n && path[n - 1] == '/')
        --n;
    if (!n || (n == 2 && path[1] == ':'))
        return op == UK_HOST_FILE_OP_MKDIR || op == UK_HOST_FILE_OP_SYMLINK ? -17 : -16;
    name->trailing = path[n] != 0;
    memcpy(name->path, path, n);
    name->path[n] = 0;
    char *slash = strrchr(name->path, '/');
    name->leaf = slash ? slash + 1 : name->path;
    if (strchr(name->leaf, ':'))
        return -95;
    if (!strcmp(name->leaf, ".") || !strcmp(name->leaf, "..")) {
        if (op == UK_HOST_FILE_OP_MKDIR || op == UK_HOST_FILE_OP_SYMLINK)
            return -17;
        if (op == UK_HOST_FILE_OP_RENAME)
            return -16;
        return name->leaf[1] ? -39 : -22;
    }
    return 0;
}

/* Keep the destination parent pinned through the mutation. */
static int destination(struct file_queue *q, HANDLE base, struct mutation_name *name,
                       HANDLE *parent, WCHAR *leaf)
{
    bool trailing;
    int rc = path_name(q, name->leaf, leaf, &trailing);
    if (rc)
        return rc;
    if (name->leaf == name->path) {
        *parent = base;
        return 0;
    }
    name->leaf[0] = 0; /* The parent retains its trailing slash. */
    return metadata_open(q, base, name->path, UK_FILE_DIRECTORY, FILE_TRAVERSE, parent);
}

/* Install an NTFS symlink on an exclusive handle. Keep the parent
 * pinned and never let Win32 expand the target against the host cwd.
 * A Linux absolute target is opaque text to Windows and remains rooted
 * in the guest (or WSL) namespace when read back. */
int file_symlink(struct file_queue *q, HANDLE base, struct file_job *job)
{
    struct mutation_name name;
    int rc = final_name(job->path, job->op, &name);
    if (rc)
        return rc;
    if (name.trailing)
        return -2;
    struct {
        DWORD tag;
        USHORT length, reserved;
        USHORT substitute, substitute_len, print, print_len;
        DWORD flags;
        WCHAR text[UK_FILE_MAX_PATH + 1];
    } record = { .tag = IO_REPARSE_TAG_SYMLINK, .flags = 1 }; /* SYMLINK_FLAG_RELATIVE */
    if (strchr(job->path2, '\\') || strchr(job->path2, ':'))
        return -22;
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, job->path2, -1,
                                record.text, ARRAYSIZE(record.text));
    if (!n)
        return file_error();
    if (record.text[0] != L'/') {
        for (int i = 0; i < n; ++i)
            if (record.text[i] == L'/')
                record.text[i] = L'\\';
    }
    /* Print and substitute names share the same UTF-16 bytes. */
    record.print_len = record.substitute_len = (USHORT)((n - 1) * sizeof(WCHAR));
    record.length = (USHORT)(12 + n * sizeof(WCHAR));

    HANDLE parent, fd;
    WCHAR leaf[UK_FILE_MAX_PATH + 1];
    rc = destination(q, base, &name, &parent, leaf);
    if (rc)
        return rc;
    uint64_t generation;
    rc = host_reserve(q->ctx, 1, &generation);
    if (!rc) {
        struct creation init = { .disposition = FILE_CREATE, .link = true };
        ULONG type = job->flags & UK_FILE_DIRECTORY ? FILE_DIRECTORY_FILE : FILE_NON_DIRECTORY_FILE;
        rc = relative_open(parent, leaf, GENERIC_WRITE | DELETE | SYNCHRONIZE,
                           type | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
                           &init, &fd);
        if (!rc) {
            DWORD bytes;
            if (!DeviceIoControl(fd, FSCTL_SET_REPARSE_POINT, &record, 8 + record.length,
                                 NULL, 0, &bytes, NULL)) {
                DWORD error = GetLastError();
                FILE_DISPOSITION_INFO discard = { TRUE };
                rc = error == ERROR_PRIVILEGE_NOT_HELD ? -1 : dos_error(error);
                if (!SetFileInformationByHandle(fd, FileDispositionInfo, &discard, sizeof(discard)))
                    rc = file_error();
            }
            int closed = file_close(fd);
            if (!rc)
                rc = closed;
        }
        host_release(q->ctx, 1);
    }
    return parent == base ? rc : metadata_close(q, parent, rc);
}

int file_mkdir(struct file_queue *q, HANDLE base, struct file_job *job)
{
    struct mutation_name name;
    int rc = final_name(job->path, job->op, &name);
    if (rc)
        return rc;
    HANDLE parent;
    WCHAR leaf[UK_FILE_MAX_PATH + 1];
    rc = destination(q, base, &name, &parent, leaf);
    if (rc)
        return rc;
    uint64_t generation;
    rc = host_reserve(q->ctx, 1, &generation);
    if (!rc) {
        struct creation init = { .disposition = FILE_CREATE };
        creation_attrs(&init, 0040000 | job->mode, job->uid, job->gid);
        HANDLE fd;
        rc = relative_open(parent, leaf, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                           FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT |
                           FILE_SYNCHRONOUS_IO_NONALERT, &init, &fd);
        if (!rc)
            rc = file_close(fd);
        host_release(q->ctx, 1);
    }
    return parent == base ? rc : metadata_close(q, parent, rc);
}

static int mutation_type(HANDLE fd, bool *directory)
{
    FILE_ATTRIBUTE_TAG_INFO info;
    if (!GetFileInformationByHandleEx(fd, FileAttributeTagInfo, &info, sizeof(info)))
        return file_error();
    if (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        if (info.ReparseTag != IO_REPARSE_TAG_SYMLINK &&
            info.ReparseTag != IO_REPARSE_TAG_MOUNT_POINT)
            return -95;
        *directory = false;
    } else {
        *directory = (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    }
    return 0;
}

static int mutation_source(struct file_queue *q, HANDLE base, struct file_job *job,
                           HANDLE *fd, bool *directory)
{
    struct mutation_name name;
    int rc = final_name(job->path, job->op, &name);
    if (rc)
        return rc;
    rc = metadata_open(q, base, name.path, UK_FILE_NOFOLLOW, DELETE, fd);
    if (rc)
        return rc;
    rc = mutation_type(*fd, directory);
    if (!rc && name.trailing && !*directory)
        rc = -20;
    return rc ? metadata_close(q, *fd, rc) : 0;
}

int file_unlink(struct file_queue *q, HANDLE base, struct file_job *job)
{
    HANDLE fd;
    bool directory;
    int rc = mutation_source(q, base, job, &fd, &directory);
    if (rc)
        return rc;
    if (directory != ((job->flags & UK_FILE_DIRECTORY) != 0)) {
        rc = directory ? -21 : -20;
    } else {
        FILE_DISPOSITION_INFO_EX info = {
            .Flags = FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
        };
        if (!SetFileInformationByHandle(fd, FileDispositionInfoEx, &info, sizeof(info)))
            rc = GetLastError() == ERROR_INVALID_PARAMETER ? -95 : file_error();
    }
    /* Closing this private DELETE handle retires the name. Data and EA
     * handles held by other opens continue to identify the old object. */
    return metadata_close(q, fd, rc);
}

static int rename_to(struct file_queue *q, HANDLE fd, bool directory, HANDLE parent,
                     FILE_RENAME_INFO *info, bool no_replace)
{
    FILE_ID_INFO src, dst;
    if (!GetFileInformationByHandleEx(fd, FileIdInfo, &src, sizeof(src)) ||
        !GetFileInformationByHandleEx(parent, FileIdInfo, &dst, sizeof(dst)))
        return file_error();
    if (src.VolumeSerialNumber != dst.VolumeSerialNumber)
        return -18;

    /* Recognize two names of the same object and reject type mismatches.
     * The rename itself enforces NOREPLACE atomically, even if a new
     * destination appears immediately after this check. */
    uint64_t generation;
    int rc = host_reserve(q->ctx, 1, &generation);
    if (rc)
        return rc;
    HANDLE other;
    rc = relative_open(parent, info->FileName, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                       FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT, NULL, &other);
    bool same = false;
    if (!rc) {
        bool dest_dir;
        if (no_replace) {
            rc = -17;
        } else if (!GetFileInformationByHandleEx(other, FileIdInfo, &dst, sizeof(dst))) {
            rc = file_error();
        } else {
            same = !memcmp(&src, &dst, sizeof(src));
            rc = mutation_type(other, &dest_dir);
            if (!rc && directory != dest_dir)
                rc = dest_dir ? -21 : -20;
        }
        rc = metadata_close(q, other, rc);
    } else {
        host_release(q->ctx, 1);
        if (rc == -2)
            rc = 0;
    }
    if (rc || same)
        return rc;

    /* Win32 path conversion is not used for the target. The native
     * FileRenameInformationEx takes a handle-relative UTF-16 name. */
    NTSTATUS (NTAPI *set)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS);
    FARPROC proc = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetInformationFile");
    if (!proc)
        return -95;
    memcpy(&set, &proc, sizeof(set));
    info->RootDirectory = parent;
    info->FileNameLength = (DWORD)(wcslen(info->FileName) * sizeof(WCHAR));
    info->Flags = no_replace ? 0 :
        FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS;
    IO_STATUS_BLOCK io;
    NTSTATUS status = set(fd, &io, info, (ULONG)sizeof(*info) + info->FileNameLength,
                          (FILE_INFORMATION_CLASS)65);
    if (status == (NTSTATUS)0xc0000003) /* STATUS_INVALID_INFO_CLASS */
        return -95;
    return NT_SUCCESS(status) ? 0 : nt_error(status);
}

int file_rename(struct file_queue *q, HANDLE base, HANDLE dest, struct file_job *job)
{
    if (job->flags & UK_FILE_EXCHANGE)
        return -95;
    struct mutation_name name;
    int rc = final_name(job->path2, job->op, &name);
    if (rc)
        return rc;
    HANDLE fd;
    bool directory;
    rc = mutation_source(q, base, job, &fd, &directory);
    if (rc)
        return rc;
    if (name.trailing && !directory)
        return metadata_close(q, fd, -20);
    union {
        FILE_RENAME_INFO info;
        BYTE storage[sizeof(FILE_RENAME_INFO) + (UK_FILE_MAX_PATH + 1) * sizeof(WCHAR)];
    } target = {0};
    HANDLE parent;
    rc = destination(q, dest, &name, &parent, target.info.FileName);
    if (!rc) {
        rc = rename_to(q, fd, directory, parent, &target.info, (job->flags & UK_FILE_NOREPLACE) != 0);
        if (parent != dest)
            rc = metadata_close(q, parent, rc);
    }
    return metadata_close(q, fd, rc);
}

/* The directory handle itself owns the scan, including after a rename.
 * FileIndex is not a stable offset on NTFS. The common layer counts
 * delivered names and asks for a restart before seeking backwards. */
struct dir_scan {
    FILE_ID_INFO directory;
    bool root, restart;
    unsigned dots;
    size_t pos;
    union {
        FILE_ID_EXTD_DIR_INFO first;
        BYTE bytes[8192];
    } page;
};

static int begin_scan(struct file_object *o)
{
    FILE_ID_INFO id;
    if (!GetFileInformationByHandleEx(o->fd, FileIdInfo, &id, sizeof(id)))
        return file_error();
    /* Synthesize both dots at the export boundary, including volume
     * roots where NTFS omits them. Never report a host parent's ID. */
    bool root = !file_same(o->fd, o->root->fd);
    struct dir_scan *scan = calloc(1, sizeof(*scan));
    if (!scan)
        return -12;
    scan->directory = id;
    scan->root = root;
    scan->restart = true;
    o->dir_state = scan;
    return 0;
}

int file_dir_rewind(struct file_queue *q, struct file_object *o)
{
    (void)q;
    struct dir_scan *scan = o->dir_state;
    scan->pos = scan->dots = 0;
    scan->restart = true;
    return 0;
}

int file_dir_close(struct file_queue *q, struct file_object *o)
{
    (void)q;
    free(o->dir_state);
    o->dir_state = NULL;
    return file_close(o->fd);
}

static uint32_t dir_type(const FILE_ID_EXTD_DIR_INFO *item)
{
    if (item->FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
        return item->ReparsePointTag == IO_REPARSE_TAG_SYMLINK ||
               item->ReparsePointTag == IO_REPARSE_TAG_MOUNT_POINT ? 10 : 0;
    return item->FileAttributes & FILE_ATTRIBUTE_DIRECTORY ? 4 : 8;
}

int file_dir_next(struct file_queue *q, struct file_object *o,
                  struct uk_file_dirent *entry, char *name)
{
    (void)q;
    if (!o->dir_state) {
        int rc = begin_scan(o);
        if (rc)
            return rc;
    }
    struct dir_scan *scan = o->dir_state;
    entry->dev = scan->directory.VolumeSerialNumber;
    if (scan->root && scan->dots < 2) {
        entry->type = 4;
        entry->name_len = ++scan->dots;
        memcpy(name, "..", entry->name_len);
        memcpy(&entry->ino_lo, scan->directory.FileId.Identifier, 8);
        memcpy(&entry->ino_hi, scan->directory.FileId.Identifier + 8, 8);
        return 1;
    }
    for (;;) {
        if (!scan->pos) {
            FILE_INFO_BY_HANDLE_CLASS op = scan->restart ?
                FileIdExtdDirectoryRestartInfo : FileIdExtdDirectoryInfo;
            if (!GetFileInformationByHandleEx(o->fd, op, &scan->page, sizeof(scan->page)))
                return GetLastError() == ERROR_NO_MORE_FILES ? 0 : file_error();
            scan->restart = false;
        }
        const size_t header = offsetof(FILE_ID_EXTD_DIR_INFO, FileName);
        size_t room = sizeof(scan->page) - scan->pos;
        if (room < header)
            return -5;
        const FILE_ID_EXTD_DIR_INFO *item = (const void *)(scan->page.bytes + scan->pos);
        size_t next = item->NextEntryOffset;
        size_t length = item->FileNameLength;
        if (!length || length % sizeof(WCHAR) || length > room - header ||
            (next && (next % 8 || next < header + length || next > room - header)))
            return -5;
        int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, item->FileName,
                                    (int)(length / sizeof(WCHAR)), name,
                                    UK_FILE_MAX_PATH, NULL, NULL);
        if (!n)
            return file_error();
        scan->pos = next ? scan->pos + next : 0;
        if (scan->root && ((n == 1 && name[0] == '.') || (n == 2 && !memcmp(name, "..", 2))))
            continue;
        entry->type = dir_type(item);
        entry->name_len = (uint32_t)n;
        memcpy(&entry->ino_lo, item->FileId.Identifier, 8);
        memcpy(&entry->ino_hi, item->FileId.Identifier + 8, 8);
        return 1;
    }
}

int file_link(struct file_queue *q, host_file_t base, host_file_t dest, struct file_job *job)
{
    (void)q; (void)base; (void)dest; (void)job;
    return -95;
}

int file_statfs(struct file_queue *q, host_file_t base, struct uk_file_statfs *out)
{
    (void)q; (void)base; (void)out;
    return -95;
}

int file_utimens(struct file_queue *q, host_file_t base, struct file_job *job)
{
    (void)q; (void)base; (void)job;
    return -95;
}

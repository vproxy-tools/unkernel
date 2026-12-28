/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef KWBPF_H
#define KWBPF_H

#include <linux/bpf.h>

#define CHECK(x) do { if (!(x)) { \
	printf("FAIL ebpf %s:%d: %s (errno %d)\n", __func__, __LINE__, #x, errno); \
	return -1; \
} } while (0)
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define INSN(op, dst, src, off, imm) { (op), (dst), (src), (off), (imm) }
#define EXIT_INSN INSN(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)

int bpf(enum bpf_cmd cmd, union bpf_attr *attr);
int load(enum bpf_prog_type type, const struct bpf_insn *insns, unsigned count);
int load_hook(enum bpf_prog_type type, enum bpf_attach_type hook,
	      const struct bpf_insn *insns, unsigned count);
int kwdirect_checks(int jit);
int kwhooks_checks(int jit, int native);
int execution_mode(int fd, enum bpf_prog_type type, int jit);
int kwbpf_basic_checks(int jit);
int kwmaps_checks(int jit);

#endif

/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once
#include "kwbpf.h"

#define MOV(r,v) INSN(BPF_ALU64 | BPF_MOV | BPF_K, r, 0, 0, v)
#define REG(r,s) INSN(BPF_ALU64 | BPF_MOV | BPF_X, r, s, 0, 0)
#define ADD(r,v) INSN(BPF_ALU64 | BPF_ADD | BPF_K, r, 0, 0, v)
#define CALL(fn) INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_##fn)
#define MAP(r,fd) INSN(BPF_LD | BPF_DW | BPF_IMM, r, BPF_PSEUDO_MAP_FD, 0, fd), INSN(0,0,0,0,0)
#define ST(r,o,v) INSN(BPF_ST | BPF_MEM | BPF_W, r, 0, o, v)
#define LD(r,s,o) INSN(BPF_LDX | BPF_MEM | BPF_W, r, s, o, 0)
#define STX(r,s,o) INSN(BPF_STX | BPF_MEM | BPF_W, r, s, o, 0)
#define JEQ(r,v,n) INSN(BPF_JMP | BPF_JEQ | BPF_K, r, 0, n, v)
#define KEY(k) ST(10,-4,k), REG(2,10), ADD(2,-4)
#define LOOKUP(m,k) KEY(k), MAP(1,m), CALL(map_lookup_elem)
#define HIT(m,k) LOOKUP(m,k), JEQ(0,0,2), MOV(1,1), \
	INSN(BPF_STX | BPF_W | BPF_ATOMIC, 0, 1, 0, BPF_ADD)

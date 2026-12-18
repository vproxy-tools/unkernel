/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
ENTRY(_start)

PHDRS
{
    text    PT_LOAD    FLAGS(5); /* R | X */
    rodata  PT_LOAD    FLAGS(4); /* R */
    data    PT_LOAD    FLAGS(6); /* R | W */
    dynamic PT_DYNAMIC FLAGS(6); /* R | W */
    note    PT_NOTE    FLAGS(4); /* R */
}

SECTIONS
{
    /* Leave [0x00000 .. 0x10000) empty for the NOACCESS Guard region */
    . = 0x10000;

    .text : ALIGN(CONSTANT(MAXPAGESIZE)) {
        *(.text._start)
        *(.text .text.*)
    } :text

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .note.unkernel : ALIGN(4) {
        KEEP(*(.note.unkernel))
    } :rodata :note

    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
    } :rodata

    .rela.dyn : ALIGN(8) {
        *(.rela.dyn .rela.*)
    } :rodata

    .dynsym : ALIGN(8) {
        *(.dynsym)
    } :rodata

    .dynstr : ALIGN(1) {
        *(.dynstr)
    } :rodata

    .hash : ALIGN(8) {
        *(.hash)
    } :rodata

    .gnu.hash : ALIGN(8) {
        *(.gnu.hash)
    } :rodata

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .dynamic : ALIGN(8) {
        *(.dynamic)
    } :data :dynamic

    .got : ALIGN(8) {
        *(.got .got.plt)
    } :data

    .data : ALIGN(16) {
        *(.data .data.*)
    } :data

    .bss (NOLOAD) : ALIGN(65536) {
        *(.bss .bss.* COMMON)
    } :data

    /DISCARD/ : {
        *(.comment)
        *(.eh_frame*)
        *(.note.GNU-stack)
        *(.note.gnu.property)
    }
}

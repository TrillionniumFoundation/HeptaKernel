/* SPDX-License-Identifier: GPL-2.0-only */
OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
    . = 0x100000;
    .multiboot ALIGN(4) : { KEEP(*(.multiboot)) } :text
    .text ALIGN(16) : { *(.text.boot) *(.text .text.*) } :text
    .rodata ALIGN(16) : { *(.rodata .rodata.*) } :text
    ASSERT(. < 0x120000, "collector code overlaps subject roots")
    . = 0x700000;
    .bss ALIGN(4096) (NOLOAD) : { *(.bss .bss.*) } :data
    ASSERT(. < 0x740000, "collector storage exceeds fixed harness region")
}

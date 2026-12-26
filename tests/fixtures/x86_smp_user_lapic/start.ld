/* SPDX-License-Identifier: GPL-2.0-only */
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
    . = 0x100000;
    .multiboot : { KEEP(*(.multiboot)) } :text
    .text ALIGN(16) : { *(.text.boot) *(.text .text.*) } :text
    .rodata ALIGN(16) : { *(.rodata .rodata.*) } :text
    .user ALIGN(4096) : { *(.user) } :text
    ASSERT(. < 0x200000, "text exceeds bootstrap mapping")
    .fixed 0x400000 (NOLOAD) : { *(.fixed) } :data
    ASSERT(. <= 0x500000, "bootstrap data overflow")
    .regions 0x500000 (NOLOAD) : { *(.regions) } :data
    ASSERT(. == 0x540000, "AP region size")
    /DISCARD/ : { *(.comment) *(.note*) }
}

/* SPDX-License-Identifier: GPL-2.0-only */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); }
SECTIONS {
    . = 0x410000;
    .text : { *(.text) } :text
    /DISCARD/ : { *(.eh_frame) *(.note*) *(.comment) }
}

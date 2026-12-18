/* SPDX-License-Identifier: GPL-2.0-only */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)
PHDRS { code PT_LOAD FILEHDR PHDRS FLAGS(5); data PT_LOAD FLAGS(6); stack PT_GNU_STACK FLAGS(6); }
SECTIONS {
 . = 0x400000 + SIZEOF_HEADERS;
 .text : { *(.text .text.*) } :code
 .rodata : { *(.rodata .rodata.*) } :code
 . = ALIGN(4096);
 __data_start = .;
 /* Deliberately file-backed through the final page. Linux end_data equals
    the initial unrandomized break even when CONFIG_COMPAT_BRK is enabled. */
 .data : { *(.data .data.*) *(.bss .bss.* COMMON) BYTE(0) . = ALIGN(4096); } :data
 __data_end = .;
 /DISCARD/ : { *(.note*) *(.comment) *(.eh_frame*) }
}

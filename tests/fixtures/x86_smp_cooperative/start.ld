/* SPDX-License-Identifier: GPL-2.0-only */
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
    . = 0x100000;
    .multiboot : { KEEP(*(.multiboot)) } :text
    .text ALIGN(16) : { *(.text.boot) *(.text .text.*) } :text
    .rodata ALIGN(16) : { *(.rodata .rodata.*) } :text
    ASSERT(. < 0x200000, "text exceeds first large page")
    . = 0x400000;
    .data : { *(.data .data.*) } :data
    .capture ALIGN(64) (NOLOAD) : { KEEP(*(.capture)) } :data
    capture_bytes = ADDR(.capture) + SIZEOF(.capture) - arena;
    ASSERT(ADDR(.data) == arena && ADDR(.capture) == capture_0, "capture alignment")
    .bss ALIGN(4096) (NOLOAD) : { *(.bss .bss.*) } :data
    ASSERT(. <= 0x600000, "stack overflow")
    /DISCARD/ : { *(.comment) *(.note*) }
}

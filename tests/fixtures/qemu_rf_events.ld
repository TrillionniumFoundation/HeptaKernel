/* SPDX-License-Identifier: GPL-2.0-only */
ENTRY(_start)
SECTIONS {
 . = 0x100000;
 .multiboot : { KEEP(*(.multiboot)) }
 .text : { *(.text*) }
 .rodata : { *(.rodata*) }
 .data : { *(.data*) }
 .bss : { *(.bss*) *(COMMON) }
 ASSERT(. < 0x200000, "CPU observer must fit its initial mapping")
 /DISCARD/ : { *(.eh_frame*) *(.comment) }
}

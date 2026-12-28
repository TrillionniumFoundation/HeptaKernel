/* SPDX-License-Identifier: GPL-2.0-only */
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
 . = 0x100000;
 .multiboot : { KEEP(*(.multiboot)) } :text
 .text : { *(.text.boot) *(.text*) } :text
 .rodata : { *(.rodata*) } :text
 ASSERT(. < 0x400000, "guest text overlaps strict writable floor")
 . = 0x400000;
 .data : { *(.data*) } :data
 . = ALIGN(4096);
 __bss_start = .;
 .bss : { *(.bss.bootstrap) *(.bss*) *(COMMON) } :data
 . = ALIGN(4096);
 resident_end = .;
 ASSERT(resident_end <= 0x5de000, "guest resident exceeds strict 327 bounds")
 ASSERT(stack_top - stack_bottom == 65536, "original fixed stack changed")
 /DISCARD/ : { *(.comment) *(.eh_frame) *(.note*) }
}

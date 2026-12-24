/* SPDX-License-Identifier: GPL-2.0-only */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)
PHDRS {
 boot PT_LOAD FLAGS(7);
 stack PT_LOAD FLAGS(6);
 contexts PT_LOAD FLAGS(6);
 adoption PT_LOAD FLAGS(5);
 bootstrap PT_LOAD FLAGS(6);
 protected PT_LOAD FLAGS(6);
}
SECTIONS {
 . = 0x100000;
 .multiboot : { KEEP(*(.multiboot)) } :boot
 .text.boot : { *(.text.boot) } :boot
 .data.boot : { *(.data.boot) } :boot
 ASSERT(. <= 0x200000,"boot overlaps fixed stack")
 .stack 0x200000 (NOLOAD) : { . += 0x10000; } :stack
 .contexts 0x220000 (NOLOAD) : { . += 0xd1000; } :contexts
 .text 0x300000 : { *(.text.adoption) *(.text) } :adoption
 .rodata : { *(.rodata.adoption) *(.rodata*) } :adoption
 ASSERT(. <= 0x3f0000,"adoption exceeds reserved resident text")
 .bootstrap 0x3f0000 (NOLOAD) : { . += 0x3000; } :bootstrap
 .protected 0x400000 (NOLOAD) : { . += 0x1de000; } :protected
 __kernel_end = 0x5de000;
 .hia.abi 0 : { *(.hia.abi) } :NONE
 /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}

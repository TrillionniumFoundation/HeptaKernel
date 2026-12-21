/* SPDX-License-Identifier: GPL-2.0-only */
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
  . = 0x100000;
  .multiboot : { KEEP(*(.multiboot)) } :text
  .text : { *(.text*) } :text
  .rodata : { *(.rodata*) } :text
  ASSERT(. < 0x400000, "isolated text exceeds original writable floor")
  . = 0x400000;
  .data : { *(.data*) } :data
  .bss : { *(.bss*) *(COMMON) } :data
  ASSERT(resident_end <= 0x5de000, "isolated resident exceeds strict original bound")
  ASSERT(tables >= 0x400000, "tables must be resident")
  ASSERT(stack_top < 0x5df000, "stack must remain outside workspace")
  /DISCARD/ : { *(.comment) *(.eh_frame) }
}

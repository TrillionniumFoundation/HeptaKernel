/* SPDX-License-Identifier: GPL-2.0-only */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)
PHDRS {
  text PT_LOAD FLAGS(5);
  request PT_LOAD FLAGS(6);
  tables PT_LOAD FLAGS(6);
  roots PT_LOAD FLAGS(6);
  stack PT_LOAD FLAGS(6);
  frames PT_LOAD FLAGS(6);
}
SECTIONS {
  . = 0x100000;
  .text : { KEEP(*(.multiboot)) *(.text.boot) *(.text*) *(.rodata*) } :text
  ASSERT(. <= 0x110000, "fixture/native text overlaps request")
  . = 0x110000;
  .request : { *(.request) } :request
  ASSERT(SIZEOF(.request) == 320, "request extent")
  . = 0x200000;
  .tables : { *(.tables) } :tables
  ASSERT(SIZEOF(.tables) == 24576, "table extent")
  . = 0x208000;
  .root_data : { *(.root_data) *(.data*) } :roots
  ASSERT(. < 0x300000, "observer roots overlap stack")
  . = 0x300000;
  .stack (NOLOAD) : { *(.stack) *(.bss*) *(COMMON) } :stack
  ASSERT(kernel_end == 0x350000, "actual loaded kernel end")
  . = 0xc01000;
  .frames : { *(.frames) } :frames
  ASSERT(SIZEOF(.frames) == 65536, "six spaced physical frames")
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}

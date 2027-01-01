/* SPDX-License-Identifier: GPL-2.0-only */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
  . = 0x100000;
  .multiboot : { KEEP(*(.multiboot)) } :text
  .boot : { *(.boot) } :text
  . = ALIGN(16);
  __native_start = .;
  .native : { *(.text) } :text
  __native_end = .;
  ASSERT(. < 0x1f0000, "complete native image exceeds text reservation")
  .paging 0x200000 (NOLOAD) : { *(.paging) } :data
  .state 0x210000 (NOLOAD) : { *(.state) } :data
  .output 0x211000 (NOLOAD) : { *(.output) } :data
  .history 0x212000 (NOLOAD) : { *(.history) } :data
  .observer 0x214000 (NOLOAD) : { *(.observer) } :data
  .stack 0x220000 (NOLOAD) : { *(.stack) } :data
  __kernel_end = .;
  ASSERT(__kernel_end == 0x230000, "test physical layout changed")
  /DISCARD/ : { *(.note.GNU-stack) *(.comment) }
}

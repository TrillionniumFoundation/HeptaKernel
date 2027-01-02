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
  ASSERT(. < 0x1f0000, "complete native image exceeds original text reservation")
  .paging 0x200000 (NOLOAD) : { *(.paging) } :data
  .hpet_state 0x210000 (NOLOAD) : { *(.hpet_state) } :data
  .sample 0x211000 (NOLOAD) : { *(.sample) } :data
  .hook_state 0x212000 (NOLOAD) : { *(.hook_state) } :data
  .configuration 0x213000 (NOLOAD) : { *(.configuration) } :data
  .observer 0x214000 (NOLOAD) : { *(.observer) } :data
  .initial 0x215000 (NOLOAD) : { *(.initial) } :data
  .history 0x220000 (NOLOAD) : { *(.history) } :data
  .stack 0x240000 (NOLOAD) : { *(.stack) } :data
  __kernel_end = .;
  ASSERT(__kernel_end == 0x250000, "fixed physical layout changed")
  .hia.abi 0 : { *(.hia.abi) }
  /DISCARD/ : { *(.note.GNU-stack) *(.comment) }
}

/* SPDX-License-Identifier: GPL-2.0-only */
OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
  . = 0x100000;
  __kernel_start = .;
  .multiboot ALIGN(4) : { KEEP(*(.multiboot)) } :text
  .text ALIGN(16) : { __text_start = .; *(.text.boot) *(.text .text.*) __text_end = .; } :text
  .rodata ALIGN(16) : { *(.rodata .rodata.*) } :text
  .data ALIGN(4096) : { *(.data .data.*) } :data
  .bss ALIGN(4096) (NOLOAD) : { __bss_start = .; *(.bss .bss.*) *(COMMON) __bss_end = .; } :data
  __kernel_end = .;
  ASSERT(. < 0x1000000, "sequential lifecycle fixture exceeds 16 MiB")
  /DISCARD/ : { *(.comment) *(.eh_frame) *(.note .note.*) }
}


/* SPDX-License-Identifier: GPL-2.0-only */
ENTRY(_start)
SECTIONS {
  . = 0x100000;
  __kernel_start = .;
  .multiboot : { KEEP(*(.multiboot)) }
  .text : { *(.text.boot) *(.text .text.*) }
  .rodata : { *(.rodata .rodata.*) }
  .data : { *(.data .data.*) }
  . = ALIGN(4096);
  __bss_start = .;
  .bss : { *(.bss .bss.*) *(COMMON) }
  __bss_end = .;
  /DISCARD/ : { *(.eh_frame) *(.comment) *(.note*) }
}

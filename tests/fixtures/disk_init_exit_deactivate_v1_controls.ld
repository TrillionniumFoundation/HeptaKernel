/* SPDX-License-Identifier: GPL-2.0-only */
ENTRY(_start)
PHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
  . = 0x100000; __kernel_start = .;
  .multiboot : { *(.multiboot) } :code
  .text : { *(.text*) } :code
  .rodata : { *(.rodata*) } :code
  . = ALIGN(4096);
  .data : { *(.data*) } :data
  .bss (NOLOAD) : { *(.bss*) *(COMMON) . = ALIGN(4096); } :data
  __kernel_end = .;
  ASSERT(__kernel_end <= 0x5df000, "control fixture exceeds resident bound")
  /DISCARD/ : { *(.note*) *(.comment) *(.eh_frame*) }
}

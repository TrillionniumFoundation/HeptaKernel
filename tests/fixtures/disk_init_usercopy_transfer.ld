/* SPDX-License-Identifier: GPL-2.0-only */
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS
{
  . = 0x100000;
  .multiboot : { KEEP(*(.multiboot)) } :text
  .text : { *(.text*) } :text
  .rodata : { *(.rodata*) } :text
  ASSERT(. < 0x180000, "fixture text/data overlap")
  . = 0x180000;
  .data : { *(.data*) } :data
  .bss : { *(.bss*) } :data
  ASSERT(. < 0x200000, "fixture stack/table overlap")
  . = 0x200000;
  .paging : { *(.paging) } :data
  ASSERT(SIZEOF(.paging) == 24576, "paging extent")
  . = 0x27ffe0;
  .owners : { *(.owners) } :data
  ASSERT(SIZEOF(.owners) == 65664, "guarded owners extent")
  . = 0x2affe0;
  .plan : { *(.plan) } :data
  ASSERT(SIZEOF(.plan) == 256, "guarded plan extent")
  . = 0x2bffe0;
  .stage : { *(.stage) } :data
  ASSERT(SIZEOF(.stage) == 4160, "guarded stage extent")
  . = 0x357000;
  .end_guard : { *(.end_guard) } :data
  ASSERT(. == 0x358000, "declared image end")
  /DISCARD/ : { *(.comment) *(.eh_frame*) *(.note*) }
}

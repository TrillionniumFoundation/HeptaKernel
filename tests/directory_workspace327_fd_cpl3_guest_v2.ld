/* SPDX-License-Identifier: GPL-2.0-only */
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); stack PT_LOAD FLAGS(6); data PT_LOAD FLAGS(6); snapshot PT_LOAD FLAGS(4); }
SECTIONS {
 . = 0x100000;
 .multiboot : { KEEP(*(.multiboot)) } :text
 .text : { *(.text.boot) *(.text*) } :text
 .rodata : { *(.rodata*) } :text
 ASSERT(. < 0x300000, "text and immutable directory snapshot overlap directory stack")
 . = 0x300000;
 .directory_stack (NOLOAD) : {
   directory_stack_bottom = .; . += 262144; directory_stack_top = .;
 } :stack
 . = 0x400000;
 .data : { *(.data*) } :data
 . = ALIGN(4096); __bss_start = .;
 .bss (NOLOAD) : { *(.bss.bootstrap) *(.bss*) *(COMMON) } :data
 . = ALIGN(4096); resident_end = .;
 ASSERT(resident_end <= 0x5de000, "resident crosses retained capacity fence")
 ASSERT(stack_top-stack_bottom == 65536, "original stack capacity changed")
 ASSERT(directory_stack_top-directory_stack_bottom == 262144, "directory stack capacity changed")
 .directory_snapshot 0x4000000 : { KEEP(*(.directory_snapshot)) } :snapshot
 ASSERT(ADDR(.directory_snapshot) == 0x4000000, "fixed immutable snapshot address")
 ASSERT(SIZEOF(.directory_snapshot) > 0 && SIZEOF(.directory_snapshot) <= 0x800000, "snapshot outside two managed arenas")
 .hia.abi 0 : { *(.hia.abi) } :NONE
 .hia.uabi 0 : { *(.hia.uabi) } :NONE
 /DISCARD/ : { *(.comment) *(.eh_frame*) *(.note*) }
}

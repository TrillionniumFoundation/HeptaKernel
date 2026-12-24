/* SPDX-License-Identifier: GPL-2.0-only */
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
 . = 0x100000;
 .multiboot : { KEEP(*(.multiboot)) } :text
 .text : {
   *observer.o(.text*)
   *worker.o(.text*)
   . = ALIGN(16);
   native_text_start = .;
   *bridge.o(.text*)
   . = ALIGN(16);
   default_core_text_start = .;
   *kernel-renamed.o(.text*)
   default_core_text_end = .;
   *lock-renamed.o(.text*)
   native_text_end = .;
 } :text
 .rodata : { *(.rodata*) } :text
 ASSERT(. < 0x400000, "guest text must stay below owner data")
 . = 0x400000;
 .data : { *(.data*) } :data
 .bss : { *(.bss*) *(COMMON) } :data
 ASSERT(. < 0x600000, "guest data must stay below stack guard")
 . = 0x600000;
 .stack (NOLOAD) : { *(.stack*) } :data
 ASSERT(bsp_stack_bottom == 0x601000 && bsp_stack_top == 0x641000, "BSP stack")
 ASSERT(ap_stack_bottom == 0x643000 && ap_stack_top == 0x683000, "AP stack")
 /DISCARD/ : { *(.comment) *(.eh_frame) *(.note.GNU-stack) }
}

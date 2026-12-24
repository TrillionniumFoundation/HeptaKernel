/* SPDX-License-Identifier: GPL-2.0-only */
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
 . = 0x100000;
 .multiboot : { KEEP(*(.multiboot)) } :text
 .text : {
   *observer.o(.text*)
   . = ALIGN(16);
   native_text_start = .;
   *native.o(.text*)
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
 ASSERT(stack_bottom == 0x601000, "stack lower mapping")
 ASSERT(stack_top == 0x605000, "stack top mapping")
 /DISCARD/ : { *(.comment) *(.eh_frame) *(.note.GNU-stack) }
}

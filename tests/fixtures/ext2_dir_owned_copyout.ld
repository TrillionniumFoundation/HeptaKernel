/* SPDX-License-Identifier: GPL-2.0-only */
OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
    . = 0x100000;
    .multiboot ALIGN(4) : { KEEP(*(.multiboot)) } :text
    .text ALIGN(16) : {
        *(.text.boot)
        . = ALIGN(16);
        __native_text_start = .;
        *(.text .text.*)
        __native_text_end = .;
    } :text
    .rodata ALIGN(16) : {
        __stimulus_start = .;
        *(.rodata .rodata.*)
        __stimulus_end = .;
    } :text
    ASSERT(. < 0x200000, "native text/stimulus overlaps paging")
    . = 0x200000;
    .paging : { *(.paging) } :data
    ASSERT(SIZEOF(.paging) == 24576, "six original physical paging pages")
    . = 0x220000;
    .bss (NOLOAD) : {
        __bss_start = .;
        *(.bss .bss.*) *(COMMON)
        __bss_end = .;
    } :data
    ASSERT(. < 0x27ffe0, "fixed stack/observer overlaps system root")
    ASSERT(stack_top-stack == 262144, "fixed native stack extent")
    . = 0x27ffe0;
    .system : { *(.system) } :data
    ASSERT(SIZEOF(.system) == 122944, "guarded system extent")
    . = 0x2effe0;
    .raw : { *(.raw) } :data
    ASSERT(SIZEOF(.raw) == 224, "guarded raw160 extent")
    . = 0x357000;
    .end_guard : { *(.end_guard) } :data
    ASSERT(. == 0x358000, "original declared physical kernel end")
    .hia.abi 0 : { *(.hia.abi) } :NONE
    .hia.uabi 0 : { *(.hia.uabi) } :NONE
    /DISCARD/ : { *(.comment) *(.eh_frame*) *(.note*) }
}

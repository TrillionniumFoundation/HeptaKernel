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
    .rodata ALIGN(16) : { *(.rodata .rodata.*) } :text
    .data ALIGN(4096) : { BYTE(0); *(.data .data.*) } :data
    .bss ALIGN(4096) (NOLOAD) : {
        __bss_start = .;
        *(.bss .bss.*) *(COMMON)
        __bss_end = .;
    } :data
    ASSERT(. < 0x300000, "boot/observer overlaps reserved native DMA range")
    ASSERT(stack_top - stack == 262144, "native call stack extent changed")
    .hia.abi 0 : { *(.hia.abi) } :NONE
}

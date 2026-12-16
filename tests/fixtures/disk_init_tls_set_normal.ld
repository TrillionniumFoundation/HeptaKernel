/* SPDX-License-Identifier: GPL-2.0-only
 * Fixed normal-boot fixture. No subject instruction or metadata is rewritten.
 */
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
        subject_text_begin = .;
        *(.text .text.*)
        subject_text_end = .;
    } :text
    .rodata ALIGN(16) : { *(.rodata .rodata.*) } :text
    .data ALIGN(4096) : { *(.data .data.*) } :data
    .bss ALIGN(4096) (NOLOAD) : { *(.bss .bss.*) *(COMMON) } :data
    ASSERT(. < 0x400000, "TLS coordinator fixture must remain below 4 MiB")
    .hia.abi 0 : { KEEP(*(.hia.abi)) } :NONE
    .hia.kbuf 0 : { KEEP(*(.hia.kbuf)) } :NONE
    .hia.ktls 0 : { KEEP(*(.hia.ktls)) } :NONE
    .hia.tcabi 0 : { KEEP(*(.hia.tcabi)) } :NONE
    /DISCARD/ : { *(.note.GNU-stack) }
}

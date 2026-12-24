/* SPDX-License-Identifier: GPL-2.0-only */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)
PHDRS {
 boot PT_LOAD FLAGS(7);
 stack PT_LOAD FLAGS(6);
 contexts PT_LOAD FLAGS(6);
 adoption PT_LOAD FLAGS(5);
 bootstrap PT_LOAD FLAGS(6);
 protected PT_LOAD FLAGS(6);
}
SECTIONS {
 . = 0x100000;
 .multiboot : { KEEP(*(.multiboot)) } :boot
 .text.boot : { *(.text.boot) } :boot
 .data.boot : { *(.data.boot) } :boot
 . = ALIGN(4096);
 .route_text : { *(.text.route) *route_*.o(EXCLUDE_FILE (*route_owner.o) .text) } :boot
 .route_rodata : { *(.rodata.route) } :boot
 ASSERT(. <= 0x200000,"route overlaps fixed boot stack")
 .stack 0x200000 (NOLOAD) : { . += 0x10000; } :stack
 .contexts 0x220000 (NOLOAD) : { . += 0xd1000; } :contexts
 .text 0x300000 : { *(.text.adoption) *(.text) } :adoption
 .rodata : { *(.rodata.adoption) *(.rodata*) } :adoption
 ASSERT(. <= 0x3f0000,"adoption exceeds reserved resident text")
 .bootstrap 0x3f0000 (NOLOAD) : { . += 0x3000; } :bootstrap
 .protected 0x400000 (NOLOAD) : { . += 0x1de000; } :protected
 __kernel_end = 0x5de000;
 directory_route_config = 0x43b000;
 directory_route_state = 0x43b080;
 directory_route_enable = 0x4f3100;
 captured_frame = 0x4f3108;
 directory_route_token = 0x4f3110;
 exec_fetch_context = 0x4f3200;
 system_context = 0x280000;
 directory_route_raw = 0x29e000;
 directory_route_idt = 0x260000;
 .hia.abi 0 : { *(.hia.abi) } :NONE
 /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}

/* SPDX-License-Identifier: GPL-2.0-only */
OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
    . = 0x100000;
    __kernel_start = .;
    .multiboot ALIGN(4) : { KEEP(*(.multiboot)) } :text
    .text ALIGN(16) : { *(.text.boot) *(.text .text.*) } :text
    .rodata ALIGN(16) : { *(.rodata .rodata.*) } :text
    . = MAX(ALIGN(4096), 0x400000);
    __writable_start = .;
    .data ALIGN(4096) : { *(.data .data.*) } :data
    .bss ALIGN(4096) (NOLOAD) : {
        *(.bss .bss.*) *(COMMON)
        . = ALIGN(4096);
        __kernel_end = .;
    } :data
    /* Non-allocated contract-6 documents remain in native object link order. */
    .hia.babi 0 : ALIGN(8) { KEEP(*(.hia.babi)) } :NONE
    ASSERT(__writable_start >= 0x400000, "active writable roots must exercise the expanded arena")
    ASSERT(__kernel_end <= 0x5df000, "runtime image overlaps DMA reservation")
    ASSERT(boot_top - boot_stack == 65536, "boot stack extent changed")
    ASSERT(fault_top - fault_stack == 16384, "fault stack extent changed")
    ASSERT(syscall_top - syscall_stack == 262144, "syscall stack extent changed")
    ASSERT(irq_top - irq_stack == 262144, "IRQ stack extent changed")
}

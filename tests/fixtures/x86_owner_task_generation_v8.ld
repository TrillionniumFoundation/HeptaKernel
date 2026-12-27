/* SPDX-License-Identifier: GPL-2.0-only
 * All old BSS offsets remain fixed. Owned pages and new permanent storage are
 * separately placed and checked, including legacy task-stack placeholders.
 */
OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); owner PT_LOAD FLAGS(5); }
SECTIONS {
    . = 0x100000;
    .multiboot ALIGN(4) : { KEEP(*(.multiboot)) } :text
    .text ALIGN(16) : { *(.text.boot) *(.text .text.*) } :text
    .rodata ALIGN(16) : { *(.rodata .rodata.*) } :text
    .data ALIGN(4096) : { *(.data .data.*) } :data
    .bss ALIGN(4096) (NOLOAD) : {
        *(.bss) *(.bss.owner_terminal)
        owner_v7_old_bss_end = .;
        ASSERT(. <= pml4 + 524288, "old BSS overlaps native owner slab");
        . = pml4 + 524288;
        *(.bss.owner_v7_slab)
        ASSERT(. == pml4 + 569344, "owner slab size differs");
        *(.bss.owner_v7_pool)
        ASSERT(. == pml4 + 831488, "owner page pool size differs");
        . = pml4 + 835584;
        *(.bss.owner_v7_boot)
        . = pml4 + 905216;
        *(.bss.owner_v7_control)
        . = pml4 + 974848;
        *(.bss.owner_v7_observer)
        . = pml4 + 1048576;
        *(.bss.owner_v8)
        *(COMMON)
    } :data
    ASSERT(pml4 + 524288 <= 1789952, "native v1 FS root exceeds admitted arena")
    ASSERT(. < 0x300000, "observer overlaps owner code")
    . = 0x300000;
    .owner_code : { *(.owner_code) } :owner
    ASSERT(. < 0x400000, "native owner code exceeds mapped test image")
}
